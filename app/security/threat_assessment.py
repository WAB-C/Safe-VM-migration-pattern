from __future__ import annotations

from app.models.result import (
    CompatibilityIssue,
    EvidenceOutcome,
    Severity,
    ThreatAssessment,
    ThreatAssessmentStatus,
)
from app.security.threats import ThreatCatalog, ThreatCoverage


def build_threat_assessments(
    catalog: ThreatCatalog,
    findings: list[CompatibilityIssue],
    enabled_rule_ids: set[str],
) -> list[ThreatAssessment]:
    """Build an explicit, conservative assessment for every catalogued threat."""
    assessments: list[ThreatAssessment] = []
    for threat in catalog.threats:
        related = set(threat.related_rules)
        assessed = related & enabled_rule_ids
        linked_findings = [item for item in findings if item.rule_id in related]
        triggered = {item.rule_id for item in linked_findings}
        evidence = [fact for item in linked_findings for fact in item.evidence]
        rule_coverage = 100 * len(assessed) / len(related) if related else 0
        severity_order = {
            Severity.ACCEPTABLE: 0,
            Severity.SIGNIFICANT: 1,
            Severity.CRITICAL: 2,
        }
        max_severity = max(
            (item.severity for item in linked_findings),
            key=severity_order.get,
            default=None,
        )

        if threat.coverage is ThreatCoverage.OUT_OF_SCOPE:
            assessment_status = ThreatAssessmentStatus.OUT_OF_SCOPE
            conclusion = threat.boundary or "Угроза находится за границами предмиграционного анализа."
        elif linked_findings and evidence and all(
            fact.outcome is EvidenceOutcome.MISSING for fact in evidence
        ):
            assessment_status = ThreatAssessmentStatus.DATA_UNAVAILABLE
            conclusion = "Недостаточно данных для подтверждения или исключения предпосылок угрозы."
        elif linked_findings:
            assessment_status = ThreatAssessmentStatus.DETECTED
            conclusion = "Обнаружены признаки или предпосылки реализации угрозы."
        elif not assessed:
            assessment_status = ThreatAssessmentStatus.NOT_ASSESSED
            conclusion = "Связанные с угрозой правила не входят в выбранный профиль."
        elif assessed != related:
            assessment_status = ThreatAssessmentStatus.PARTIALLY_ASSESSED
            conclusion = "Проверена только часть связанных с угрозой условий."
        else:
            assessment_status = ThreatAssessmentStatus.NOT_DETECTED
            conclusion = "Проверяемые правилами признаки угрозы не обнаружены."

        if assessment_status is ThreatAssessmentStatus.OUT_OF_SCOPE:
            evidence_completeness = 0
        elif assessment_status is ThreatAssessmentStatus.NOT_DETECTED:
            evidence_completeness = rule_coverage
        elif evidence:
            available_evidence = sum(
                fact.outcome is not EvidenceOutcome.MISSING for fact in evidence
            )
            evidence_completeness = rule_coverage * available_evidence / len(evidence)
        elif assessment_status is ThreatAssessmentStatus.PARTIALLY_ASSESSED:
            evidence_completeness = rule_coverage
        else:
            evidence_completeness = 0

        assessments.append(
            ThreatAssessment(
                threat_id=threat.id,
                title=threat.title,
                coverage=threat.coverage.value,
                phases=[phase.value for phase in threat.phases],
                status=assessment_status,
                related_rule_ids=sorted(related),
                assessed_rule_ids=sorted(assessed),
                triggered_rule_ids=sorted(triggered),
                evidence=evidence,
                max_risk_score=max(
                    (item.risk.score for item in linked_findings if item.risk is not None),
                    default=0,
                ),
                max_severity=max_severity,
                rule_coverage_percent=round(rule_coverage, 2),
                evidence_completeness_percent=round(evidence_completeness, 2),
                conclusion=conclusion,
            )
        )
    return assessments
