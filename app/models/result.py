from __future__ import annotations

try:
    from enum import StrEnum
except ImportError:  # Python 3.10 on the Ubuntu 22.04 test bench.
    from enum import Enum

    class StrEnum(str, Enum):
        """Minimal compatibility implementation for string-valued enums."""

        def __str__(self) -> str:
            return self.value

from datetime import datetime
from typing import Any

from pydantic import Field

from app.models.common import CanonicalModel
from app.models.signature import DigitalSignature
from app.models.vulnerability import VulnerabilityAssessment


class Severity(StrEnum):
    ACCEPTABLE = "ACCEPTABLE"
    SIGNIFICANT = "SIGNIFICANT"
    CRITICAL = "CRITICAL"


class RiskLevel(StrEnum):
    ACCEPTABLE = "ACCEPTABLE"
    SIGNIFICANT = "SIGNIFICANT"
    CRITICAL = "CRITICAL"


class RiskConfidence(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class Decision(StrEnum):
    ALLOW = "ALLOW"
    ALLOW_WITH_WARNING = "ALLOW_WITH_WARNING"
    BLOCK = "BLOCK"


class AssessmentStatus(StrEnum):
    COMPLETE = "COMPLETE"
    DATA_UNAVAILABLE = "DATA_UNAVAILABLE"
    COLLECTION_ERROR = "COLLECTION_ERROR"


class EvidenceOutcome(StrEnum):
    OBSERVED = "OBSERVED"
    MISMATCH = "MISMATCH"
    MISSING = "MISSING"


class ThreatAssessmentStatus(StrEnum):
    DETECTED = "DETECTED"
    NOT_DETECTED = "NOT_DETECTED"
    PARTIALLY_ASSESSED = "PARTIALLY_ASSESSED"
    DATA_UNAVAILABLE = "DATA_UNAVAILABLE"
    NOT_ASSESSED = "NOT_ASSESSED"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"


class RuleEvidence(CanonicalModel):
    """A machine-readable fact that explains why a rule produced a finding."""

    field_path: str
    observed_value: Any = None
    expected_value: Any = None
    comparison: str
    outcome: EvidenceOutcome
    collection_source: str | None = None
    observed_at: datetime | None = None


class FindingRisk(CanonicalModel):
    likelihood: int = Field(ge=1, le=5)
    impact: int = Field(ge=1, le=5)
    confidence: RiskConfidence
    base_score: float = Field(ge=0, le=100)
    uncertainty_multiplier: float = Field(ge=1, le=2)
    applied_controls: list[str] = Field(default_factory=list)
    reduction_percent: int = Field(default=0, ge=0, le=100)
    score: float = Field(ge=0, le=100)


class CompatibilityIssue(CanonicalModel):
    rule_id: str
    category: str
    severity: Severity
    message: str
    remediation: str | None = None
    evidence: list[RuleEvidence] = Field(default_factory=list)
    threat_ids: list[str] = Field(default_factory=list)
    risk: FindingRisk | None = None


class ThreatAssessment(CanonicalModel):
    threat_id: str
    title: str
    coverage: str
    phases: list[str] = Field(default_factory=list)
    status: ThreatAssessmentStatus
    related_rule_ids: list[str] = Field(default_factory=list)
    assessed_rule_ids: list[str] = Field(default_factory=list)
    triggered_rule_ids: list[str] = Field(default_factory=list)
    evidence: list[RuleEvidence] = Field(default_factory=list)
    max_risk_score: float = Field(default=0, ge=0, le=100)
    max_severity: Severity | None = None
    rule_coverage_percent: float = Field(default=0, ge=0, le=100)
    evidence_completeness_percent: float = Field(default=0, ge=0, le=100)
    conclusion: str


class CompatibilityResult(CanonicalModel):
    migration_id: str
    correlation_id: str | None = None
    rule_set_version: str = "kvm-mvp-1"
    security_profile_id: str | None = None
    security_profile_version: str | None = None
    threat_catalog_version: str | None = None
    vulnerability_catalog_version: str | None = None
    configuration_digest: str | None = None
    decision: Decision
    risk_level: RiskLevel
    technical_risk: RiskLevel = RiskLevel.ACCEPTABLE
    security_risk: RiskLevel = RiskLevel.ACCEPTABLE
    risk_score: float = Field(default=0, ge=0, le=100)
    technical_risk_score: float = Field(default=0, ge=0, le=100)
    security_risk_score: float = Field(default=0, ge=0, le=100)
    security_decision: Decision = Decision.ALLOW
    compatibility: bool
    status: AssessmentStatus = AssessmentStatus.COMPLETE
    data_gaps: list[str] = Field(default_factory=list)
    issues: list[CompatibilityIssue] = Field(default_factory=list)
    technical_issues: list[CompatibilityIssue] = Field(default_factory=list)
    security_findings: list[CompatibilityIssue] = Field(default_factory=list)
    threat_assessments: list[ThreatAssessment] = Field(default_factory=list)
    vulnerability_assessments: list[VulnerabilityAssessment] = Field(default_factory=list)
    signature: DigitalSignature | None = None
