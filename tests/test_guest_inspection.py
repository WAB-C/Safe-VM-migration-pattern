from pathlib import Path

from app.analyzer import PreMigrationAnalyzer
from app.analyzer.analyzer import GuestOSInspectionRule
from app.models.migration import (
    GuestInspectionInfo,
    GuestInspectionStatus,
    GuestOSInfo,
    MigrationCheckRequest,
)
from app.models.result import Severity
from app.security import configuration_digest
from app.security.profiles import load_security_profile


def test_dynamic_guest_information_does_not_create_configuration_drift(load_profile):
    first = MigrationCheckRequest.model_validate(load_profile("compatible.json"))
    second = first.model_copy(deep=True)
    first.vm.guest_inspection = GuestInspectionInfo(
        status=GuestInspectionStatus.AVAILABLE,
        guest_agent_configured=True,
        hostname="guest",
    )
    second.vm.guest_inspection = GuestInspectionInfo(
        status=GuestInspectionStatus.UNAVAILABLE,
        guest_agent_configured=True,
        reason="temporary failure",
    )

    assert configuration_digest(first) == configuration_digest(second)


def test_standard_guest_rule_warns_only_when_inspection_was_attempted(load_profile):
    request = MigrationCheckRequest.model_validate(load_profile("compatible.json"))
    rule = GuestOSInspectionRule(require_evidence=False)

    assert rule.evaluate(request) == []
    request.vm.guest_inspection = GuestInspectionInfo(
        status=GuestInspectionStatus.UNAVAILABLE,
        guest_agent_configured=True,
        reason="agent unavailable",
    )
    findings = rule.evaluate(request)

    assert findings[0].rule_id == "SEC-13"
    assert findings[0].evidence[0].field_path == "vm.guest_inspection.status"


def test_complete_guest_identity_passes_guest_rule(load_profile):
    request = MigrationCheckRequest.model_validate(load_profile("compatible.json"))
    request.vm.guest_inspection = GuestInspectionInfo(
        status=GuestInspectionStatus.AVAILABLE,
        guest_agent_configured=True,
        hostname="guest",
        os=GuestOSInfo(
            id="ubuntu",
            version_id="24.04",
            kernel_release="6.8.0-88-generic",
        ),
    )

    assert GuestOSInspectionRule().evaluate(request) == []


def test_strict_profile_blocks_missing_guest_inventory(load_profile):
    profile = load_security_profile(Path("config/security_profiles/strict.yaml"))
    analyzer = PreMigrationAnalyzer.default(security_profile=profile)
    request = MigrationCheckRequest.model_validate(load_profile("compatible.json"))
    finding = next(item for item in analyzer.analyze(request) if item.rule_id == "SEC-13")

    assert finding.severity is Severity.CRITICAL
