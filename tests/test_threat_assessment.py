from pathlib import Path

from app.models.result import (
    CompatibilityIssue,
    EvidenceOutcome,
    FindingRisk,
    RiskConfidence,
    RuleEvidence,
    Severity,
    ThreatAssessmentStatus,
)
from app.security import build_threat_assessments, load_threat_catalog


def _finding(rule_id: str, outcome: EvidenceOutcome) -> CompatibilityIssue:
    return CompatibilityIssue(
        rule_id=rule_id,
        category="security",
        severity=Severity.CRITICAL,
        message="test",
        evidence=[
            RuleEvidence(
                field_path="test.field",
                observed_value=False if outcome is not EvidenceOutcome.MISSING else None,
                expected_value=True,
                comparison="equals",
                outcome=outcome,
            )
        ],
        risk=FindingRisk(
            likelihood=4,
            impact=5,
            confidence=RiskConfidence.HIGH,
            base_score=80,
            uncertainty_multiplier=1,
            score=80,
        ),
    )


def test_matrix_distinguishes_detected_partial_unassessed_and_out_of_scope():
    catalog = load_threat_catalog(Path("config/threat_catalog.yaml"))
    assessments = build_threat_assessments(
        catalog,
        [_finding("SEC-06", EvidenceOutcome.MISMATCH)],
        {"SEC-06", "SEC-07", "SEC-01"},
    )
    by_id = {item.threat_id: item for item in assessments}

    assert by_id["У-02"].status is ThreatAssessmentStatus.DETECTED
    assert by_id["У-02"].max_risk_score == 80
    assert by_id["У-02"].max_severity is Severity.CRITICAL
    assert by_id["У-02"].rule_coverage_percent == 50
    assert by_id["У-02"].evidence_completeness_percent == 50
    assert by_id["У-03"].status is ThreatAssessmentStatus.NOT_DETECTED
    assert by_id["У-03"].rule_coverage_percent == 100
    assert by_id["У-03"].evidence_completeness_percent == 100
    assert by_id["У-04"].status is ThreatAssessmentStatus.PARTIALLY_ASSESSED
    assert by_id["У-01"].status is ThreatAssessmentStatus.NOT_ASSESSED
    assert by_id["У-12"].status is ThreatAssessmentStatus.OUT_OF_SCOPE


def test_matrix_marks_missing_only_evidence_as_unavailable():
    catalog = load_threat_catalog(Path("config/threat_catalog.yaml"))
    assessments = build_threat_assessments(
        catalog,
        [_finding("SEC-07", EvidenceOutcome.MISSING)],
        {"SEC-07"},
    )
    assessment = next(item for item in assessments if item.threat_id == "У-03")

    assert assessment.status is ThreatAssessmentStatus.DATA_UNAVAILABLE
    assert assessment.triggered_rule_ids == ["SEC-07"]
    assert assessment.evidence_completeness_percent == 0
