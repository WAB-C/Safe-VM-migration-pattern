from pathlib import Path

import pytest

from app.analyzer import PolicyEngine, PreMigrationAnalyzer
from app.analyzer.risk import RiskEngine
from app.audit import AuditLogger
from app.models.migration import MigrationCheckRequest
from app.models.result import (
    CompatibilityIssue,
    EvidenceOutcome,
    RiskConfidence,
    RiskLevel,
    RuleEvidence,
    Severity,
)
from app.security.profiles import RiskModelSettings, load_security_profile_by_id
from app.services import CompatibilityService

PROFILE_DIRECTORY = Path(__file__).resolve().parents[1] / "config" / "security_profiles"


def _finding(
    rule_id: str = "TEST",
    severity: Severity = Severity.SIGNIFICANT,
    outcome: EvidenceOutcome = EvidenceOutcome.MISMATCH,
    source: str = "libvirt-inspection",
) -> CompatibilityIssue:
    return CompatibilityIssue(
        rule_id=rule_id,
        category="TEST",
        severity=severity,
        message="test finding",
        evidence=[RuleEvidence(
            field_path="test.value",
            observed_value=False,
            expected_value=True,
            comparison="equals",
            outcome=outcome,
            collection_source=source,
        )],
    )


def test_missing_evidence_increases_score_instead_of_reducing_risk():
    engine = RiskEngine()
    confirmed = _finding()
    unavailable = _finding(outcome=EvidenceOutcome.MISSING)

    confirmed_result = engine.assess([confirmed])
    unavailable_result = engine.assess([unavailable])

    assert confirmed.risk.confidence is RiskConfidence.HIGH
    assert unavailable.risk.confidence is RiskConfidence.LOW
    assert confirmed_result.score == 36
    assert unavailable_result.score == 45


def test_multiple_findings_accumulate_risk():
    engine = RiskEngine()

    assessment = engine.assess([_finding(), _finding()])

    assert assessment.score == pytest.approx(41.4)
    assert assessment.level is RiskLevel.SIGNIFICANT


def test_only_verified_profile_controls_reduce_risk():
    profile = load_security_profile_by_id(PROFILE_DIRECTORY, "standard")
    engine = RiskEngine(profile.risk_model)
    without_control = _finding("SEC-10", Severity.CRITICAL)
    with_control = _finding("SEC-10", Severity.CRITICAL)

    initial = engine.assess([without_control])
    reduced = engine.assess([with_control], {"MIGRATION_VPN"})

    assert initial.score == 80
    assert initial.level is RiskLevel.CRITICAL
    assert reduced.score == 48
    assert reduced.level is RiskLevel.SIGNIFICANT
    assert with_control.risk.applied_controls == ["MIGRATION_VPN"]
    assert with_control.risk.reduction_percent == 40


def test_unregistered_control_has_no_effect():
    profile = load_security_profile_by_id(PROFILE_DIRECTORY, "standard")
    finding = _finding("SEC-10", Severity.CRITICAL)

    assessment = RiskEngine(profile.risk_model).assess([finding], {"UNVERIFIED_CONTROL"})

    assert assessment.score == 80
    assert finding.risk.applied_controls == []


def test_json_caller_cannot_self_assert_compensating_control(load_profile, tmp_path):
    profile = load_security_profile_by_id(PROFILE_DIRECTORY, "standard")
    service = CompatibilityService(
        analyzer=PreMigrationAnalyzer.default(security_profile=profile),
        risk_engine=RiskEngine(profile.risk_model),
        policy_engine=PolicyEngine(profile.decisions),
        audit_logger=AuditLogger(tmp_path / "audit.jsonl"),
    )
    payload = load_profile("compatible.json")
    payload["destination"]["migration_network_isolated"] = False
    payload["destination"]["verified_controls"] = ["MIGRATION_VPN"]
    request = MigrationCheckRequest.model_validate(payload)

    untrusted = service.check(request, source_type="json")
    trusted = service.check(request, source_type="libvirt-inspection")
    untrusted_finding = next(item for item in untrusted.issues if item.rule_id == "SEC-10")
    trusted_finding = next(item for item in trusted.issues if item.rule_id == "SEC-10")

    assert untrusted_finding.risk.score == 90
    assert trusted_finding.risk.score == 54


def test_accumulated_overall_risk_can_block_when_components_only_warn(load_profile, tmp_path):
    class StaticAnalyzer:
        security_profile = None
        threat_catalog = None

        @staticmethod
        def analyze(request):
            return [_finding("BR-TEST"), _finding("SEC-TEST")]

    settings = RiskModelSettings(accumulation_factor=1)
    service = CompatibilityService(
        analyzer=StaticAnalyzer(),
        risk_engine=RiskEngine(settings),
        policy_engine=PolicyEngine(),
        audit_logger=AuditLogger(tmp_path / "audit.jsonl"),
    )

    result = service.check(MigrationCheckRequest.model_validate(load_profile("compatible.json")))

    assert result.technical_risk is RiskLevel.SIGNIFICANT
    assert result.security_risk is RiskLevel.SIGNIFICANT
    assert result.risk_level is RiskLevel.CRITICAL
    assert result.decision.value == "BLOCK"
