from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from app.models.result import (
    CompatibilityIssue,
    EvidenceOutcome,
    FindingRisk,
    RiskConfidence,
    RiskLevel,
)
from app.security.profiles import RiskModelSettings


@dataclass(frozen=True)
class RiskAssessment:
    level: RiskLevel
    score: float


class RiskEngine:
    def __init__(self, settings: RiskModelSettings | None = None) -> None:
        self.settings = settings or RiskModelSettings()

    def assess(
        self,
        issues: Iterable[CompatibilityIssue],
        verified_controls: set[str] | None = None,
    ) -> RiskAssessment:
        findings = list(issues)
        controls = verified_controls or set()
        scores: list[float] = []
        for finding in findings:
            finding.risk = self._score_finding(finding, controls)
            scores.append(finding.risk.score)
        if not scores:
            return RiskAssessment(RiskLevel.ACCEPTABLE, 0.0)
        highest = max(scores)
        accumulated = self.settings.accumulation_factor * (sum(scores) - highest)
        score = round(min(100.0, highest + accumulated), 2)
        return RiskAssessment(self._level(score), score)

    def evaluate(self, issues: Iterable[CompatibilityIssue]) -> RiskLevel:
        """Backward-compatible shortcut for integrations that only need a level."""
        return self.assess(issues).level

    def _score_finding(self, finding: CompatibilityIssue, controls: set[str]) -> FindingRisk:
        likelihood = self.settings.rule_likelihood_overrides.get(
            finding.rule_id,
            self.settings.likelihood_by_severity[finding.severity],
        )
        impact = self.settings.rule_impact_overrides.get(
            finding.rule_id,
            self.settings.impact_by_severity[finding.severity],
        )
        confidence = self._confidence(finding)
        if confidence is RiskConfidence.LOW:
            uncertainty = self.settings.uncertainty_multiplier
        elif confidence is RiskConfidence.MEDIUM:
            uncertainty = 1 + (self.settings.uncertainty_multiplier - 1) / 2
        else:
            uncertainty = 1.0
        available_controls = self.settings.compensating_controls.get(finding.rule_id, {})
        applied_controls = sorted(controls.intersection(available_controls))
        reduction = min(
            self.settings.max_control_reduction_percent,
            sum(available_controls[item] for item in applied_controls),
        )
        base_score = likelihood * impact * 4.0
        score = min(100.0, base_score * uncertainty * (1 - reduction / 100))
        return FindingRisk(
            likelihood=likelihood,
            impact=impact,
            confidence=confidence,
            base_score=round(base_score, 2),
            uncertainty_multiplier=uncertainty,
            applied_controls=applied_controls,
            reduction_percent=reduction,
            score=round(score, 2),
        )

    @staticmethod
    def _confidence(finding: CompatibilityIssue) -> RiskConfidence:
        if any(item.outcome is EvidenceOutcome.MISSING for item in finding.evidence):
            return RiskConfidence.LOW
        if not finding.evidence or any(
            item.collection_source in {None, "json", "host-registry", "request-declaration"}
            for item in finding.evidence
        ):
            return RiskConfidence.MEDIUM
        return RiskConfidence.HIGH

    def _level(self, score: float) -> RiskLevel:
        if score <= self.settings.acceptable_max:
            return RiskLevel.ACCEPTABLE
        if score <= self.settings.significant_max:
            return RiskLevel.SIGNIFICANT
        return RiskLevel.CRITICAL
