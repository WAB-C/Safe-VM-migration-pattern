from app.analyzer.policy import PolicyEngine
from app.analyzer.risk import RiskEngine
from app.models.result import CompatibilityIssue, Decision, RiskLevel, Severity


def make_issue(severity: Severity) -> CompatibilityIssue:
    return CompatibilityIssue(rule_id="TEST", category="TEST", severity=severity, message="test")


def test_policy_allow():
    assert PolicyEngine().decide(RiskLevel.ACCEPTABLE) is Decision.ALLOW


def test_policy_block():
    assert PolicyEngine().decide(RiskLevel.CRITICAL) is Decision.BLOCK


def test_critical_overrides_warning():
    risk = RiskEngine().evaluate([make_issue(Severity.SIGNIFICANT), make_issue(Severity.CRITICAL)])
    assert risk is RiskLevel.CRITICAL
    assert PolicyEngine().decide(risk) is Decision.BLOCK
