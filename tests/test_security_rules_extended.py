from copy import deepcopy
from pathlib import Path

import pytest

from app.analyzer import PolicyEngine, PreMigrationAnalyzer, RiskEngine
from app.audit import AuditLogger
from app.models.migration import AssessmentSecurityContext, MigrationCheckRequest
from app.security.baseline import configuration_digest
from app.security.profiles import load_security_profile_by_id
from app.services import CompatibilityService

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PROFILE_DIRECTORY = PROJECT_ROOT / "config" / "security_profiles"


def _analyze(payload: dict, profile_id: str = "standard"):
    profile = load_security_profile_by_id(PROFILE_DIRECTORY, profile_id)
    request = MigrationCheckRequest.model_validate(payload)
    return PreMigrationAnalyzer.default(security_profile=profile).analyze(request)


@pytest.mark.parametrize(
    ("field", "value", "rule_id"),
    [
        ("peer_identity_verified", False, "SEC-07"),
        ("management_access_restricted", False, "SEC-08"),
        ("migration_network_isolated", False, "SEC-10"),
    ],
)
def test_security_environment_rules_detect_explicit_failure(load_profile, field, value, rule_id):
    payload = deepcopy(load_profile("compatible.json"))
    payload["destination"][field] = value

    issues = _analyze(payload)

    finding = next(item for item in issues if item.rule_id == rule_id)
    assert finding.threat_ids
    assert finding.evidence[0].observed_value is value


def test_unencrypted_planned_migration_stream_is_blocked(load_profile):
    payload = deepcopy(load_profile("compatible.json"))
    payload["migration_transport"] = "native-tcp"
    payload["migration_transport_encrypted"] = False

    finding = next(item for item in _analyze(payload) if item.rule_id == "SEC-06")

    assert finding.threat_ids == ["У-02"]
    assert finding.evidence[0].field_path == "migration_transport_encrypted"


def test_hypervisor_version_rule_detects_outdated_components(load_profile):
    payload = deepcopy(load_profile("compatible.json"))
    payload["destination"]["qemu_version"] = "5.2.0"
    payload["destination"]["libvirt_version"] = "7.0.0"

    findings = [item for item in _analyze(payload) if item.rule_id == "SEC-09"]

    assert len(findings) == 2
    assert {item.evidence[0].field_path for item in findings} == {
        "destination.qemu_version",
        "destination.libvirt_version",
    }


def test_configuration_drift_compares_approved_digest(load_profile, tmp_path):
    profile = load_security_profile_by_id(PROFILE_DIRECTORY, "basic")
    service = CompatibilityService(
        analyzer=PreMigrationAnalyzer.default(security_profile=profile),
        risk_engine=RiskEngine(),
        policy_engine=PolicyEngine(profile.decisions),
        audit_logger=AuditLogger(tmp_path / "audit.jsonl"),
    )
    baseline_request = MigrationCheckRequest.model_validate(load_profile("compatible.json"))
    baseline = service.check(baseline_request)
    changed = baseline_request.model_copy(deep=True)
    changed.vm.memory_mb += 512
    changed.approved_configuration_digest = baseline.configuration_digest

    result = service.check(changed)

    finding = next(item for item in result.security_findings if item.rule_id == "SEC-11")
    assert finding.threat_ids == ["У-11"]
    assert finding.evidence[0].observed_value == result.configuration_digest
    assert finding.evidence[0].collection_source == "configuration-baseline"
    assert result.decision.value == "BLOCK"


def test_configuration_digest_is_stable_for_unordered_sets(load_profile):
    first = MigrationCheckRequest.model_validate(load_profile("compatible.json"))
    second = first.model_copy(deep=True)
    second.destination.networks = set(reversed(sorted(first.destination.networks)))
    second.destination.cpu.features = set(reversed(sorted(first.destination.cpu.features)))

    assert configuration_digest(first) == configuration_digest(second)


def test_runtime_integrity_rule_detects_invalid_audit(load_profile):
    payload = deepcopy(load_profile("compatible.json"))
    payload["security_context"] = {
        "configuration_integrity_valid": True,
        "audit_integrity_valid": False,
    }

    finding = next(item for item in _analyze(payload) if item.rule_id == "SEC-12")

    assert finding.threat_ids == ["У-10"]
    assert finding.evidence[0].field_path == "security_context.audit_integrity_valid"


def test_strict_profile_marks_missing_security_evidence_unavailable(load_profile, tmp_path):
    profile = load_security_profile_by_id(PROFILE_DIRECTORY, "strict")
    service = CompatibilityService(
        analyzer=PreMigrationAnalyzer.default(security_profile=profile),
        risk_engine=RiskEngine(),
        policy_engine=PolicyEngine(profile.decisions),
        audit_logger=AuditLogger(tmp_path / "audit.jsonl"),
    )

    result = service.check(MigrationCheckRequest.model_validate(load_profile("compatible.json")))

    assert result.status.value == "DATA_UNAVAILABLE"
    assert "migration_transport_encrypted" in result.data_gaps
    assert "security_context.audit_integrity_valid" in result.data_gaps


def test_runtime_provider_overrides_untrusted_request_context(load_profile, tmp_path):
    profile = load_security_profile_by_id(PROFILE_DIRECTORY, "strict")
    service = CompatibilityService(
        analyzer=PreMigrationAnalyzer.default(security_profile=profile),
        risk_engine=RiskEngine(),
        policy_engine=PolicyEngine(profile.decisions),
        audit_logger=AuditLogger(tmp_path / "audit.jsonl"),
        security_context_provider=lambda: AssessmentSecurityContext(
            configuration_integrity_valid=True,
            audit_integrity_valid=True,
        ),
    )
    payload = deepcopy(load_profile("compatible.json"))
    payload["security_context"] = {
        "configuration_integrity_valid": False,
        "audit_integrity_valid": False,
    }

    result = service.check(MigrationCheckRequest.model_validate(payload))

    assert "SEC-12" not in {item.rule_id for item in result.issues}
