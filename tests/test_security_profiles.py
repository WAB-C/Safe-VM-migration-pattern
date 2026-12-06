from copy import deepcopy
from pathlib import Path

import pytest

from app.analyzer import PreMigrationAnalyzer
from app.models.migration import MigrationCheckRequest
from app.models.result import RiskLevel, Severity
from app.security.profiles import load_security_profile_by_id

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PROFILE_DIRECTORY = PROJECT_ROOT / "config" / "security_profiles"


@pytest.mark.parametrize("profile_id", ["basic", "standard", "strict"])
def test_versioned_security_profiles_load(profile_id):
    profile = load_security_profile_by_id(PROFILE_DIRECTORY, profile_id)

    assert profile.id == profile_id
    assert profile.version
    assert len(profile.enabled_rules) >= 16
    assert set(profile.decisions) == set(RiskLevel)
    assert profile.risk_model.acceptable_max < profile.risk_model.significant_max


def test_profile_identifier_cannot_escape_profile_directory():
    with pytest.raises(ValueError, match="Invalid security profile identifier"):
        load_security_profile_by_id(PROFILE_DIRECTORY, "../strict")


def test_standard_profile_applies_resource_headroom(load_profile):
    payload = load_profile("compatible.json")
    payload["vm"]["memory_mb"] = 1000
    payload["destination"]["memory_mb"] = 1050
    request = MigrationCheckRequest.model_validate(payload)
    basic = load_security_profile_by_id(PROFILE_DIRECTORY, "basic")
    standard = load_security_profile_by_id(PROFILE_DIRECTORY, "standard")

    basic_issues = PreMigrationAnalyzer.default(security_profile=basic).analyze(request)
    standard_issues = PreMigrationAnalyzer.default(security_profile=standard).analyze(request)

    assert "BR-05" not in {item.rule_id for item in basic_issues}
    assert "BR-05" in {item.rule_id for item in standard_issues}
    memory_finding = next(item for item in standard_issues if item.rule_id == "BR-05")
    assert memory_finding.evidence[0].expected_value == 1100


def test_basic_profile_overrides_connection_finding_severity(load_profile):
    payload = deepcopy(load_profile("compatible.json"))
    payload["destination"]["connection_read_only"] = False
    profile = load_security_profile_by_id(PROFILE_DIRECTORY, "basic")
    request = MigrationCheckRequest.model_validate(payload)

    issues = PreMigrationAnalyzer.default(security_profile=profile).analyze(request)
    connection_findings = [item for item in issues if item.rule_id == "SEC-05"]

    assert connection_findings
    assert {item.severity for item in connection_findings} == {Severity.SIGNIFICANT}


def test_strict_profile_requires_complete_connection_evidence(load_profile):
    profile = load_security_profile_by_id(PROFILE_DIRECTORY, "strict")
    request = MigrationCheckRequest.model_validate(load_profile("compatible.json"))

    issues = PreMigrationAnalyzer.default(security_profile=profile).analyze(request)
    rules = {item.rule_id for item in issues}

    assert "BR-00" in {rule.id for rule in PreMigrationAnalyzer.default(security_profile=profile).rules}
    assert "SEC-05" in rules
    assert any(
        fact.outcome.value == "MISSING"
        for item in issues if item.rule_id == "SEC-05"
        for fact in item.evidence
    )
