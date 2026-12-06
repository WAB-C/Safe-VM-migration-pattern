from __future__ import annotations

import re
from pathlib import Path

import yaml
from pydantic import Field, model_validator

from app.models.common import CanonicalModel
from app.models.result import Decision, RiskLevel, Severity


class ProfileThresholds(CanonicalModel):
    memory_headroom_percent: int = Field(default=0, ge=0, le=100)
    storage_headroom_percent: int = Field(default=0, ge=0, le=100)
    allowed_connection_transports: set[str] = Field(
        default_factory=lambda: {"local", "ssh", "tls"}
    )
    require_read_only_evidence: bool = False
    require_transport_evidence: bool = False
    require_peer_identity_evidence: bool = False
    require_management_restriction_evidence: bool = False
    require_network_isolation_evidence: bool = False
    require_integrity_evidence: bool = False
    require_version_evidence: bool = False
    require_guest_inspection: bool = False
    required_trust_level: str | None = None
    minimum_qemu_version: str | None = None
    minimum_libvirt_version: str | None = None


class RiskModelSettings(CanonicalModel):
    acceptable_max: float = Field(default=24, ge=0, le=100)
    significant_max: float = Field(default=59, ge=0, le=100)
    accumulation_factor: float = Field(default=0.15, ge=0, le=1)
    uncertainty_multiplier: float = Field(default=1.25, ge=1, le=2)
    max_control_reduction_percent: int = Field(default=60, ge=0, le=90)
    likelihood_by_severity: dict[Severity, int] = Field(default_factory=lambda: {
        Severity.ACCEPTABLE: 1,
        Severity.SIGNIFICANT: 3,
        Severity.CRITICAL: 4,
    })
    impact_by_severity: dict[Severity, int] = Field(default_factory=lambda: {
        Severity.ACCEPTABLE: 1,
        Severity.SIGNIFICANT: 3,
        Severity.CRITICAL: 5,
    })
    rule_likelihood_overrides: dict[str, int] = Field(default_factory=dict)
    rule_impact_overrides: dict[str, int] = Field(default_factory=dict)
    compensating_controls: dict[str, dict[str, int]] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_risk_model(self) -> RiskModelSettings:
        if self.acceptable_max >= self.significant_max:
            raise ValueError("Risk thresholds must be strictly increasing")
        weights = [
            *self.likelihood_by_severity.values(),
            *self.impact_by_severity.values(),
            *self.rule_likelihood_overrides.values(),
            *self.rule_impact_overrides.values(),
        ]
        if any(value not in range(1, 6) for value in weights):
            raise ValueError("Likelihood and impact weights must be in range 1..5")
        reductions = [
            value
            for controls in self.compensating_controls.values()
            for value in controls.values()
        ]
        if any(value < 0 or value > 100 for value in reductions):
            raise ValueError("Control reductions must be in range 0..100")
        return self


class SecurityProfile(CanonicalModel):
    id: str = Field(pattern=r"^[a-z][a-z0-9_-]*$")
    version: str
    title: str
    description: str
    enabled_rules: set[str] = Field(min_length=1)
    severity_overrides: dict[str, Severity] = Field(default_factory=dict)
    thresholds: ProfileThresholds = Field(default_factory=ProfileThresholds)
    risk_model: RiskModelSettings = Field(default_factory=RiskModelSettings)
    decisions: dict[RiskLevel, Decision]

    @model_validator(mode="after")
    def complete_decision_policy(self) -> SecurityProfile:
        missing = set(RiskLevel) - set(self.decisions)
        if missing:
            raise ValueError(f"Decision policy is incomplete: {sorted(item.value for item in missing)}")
        unknown = set(self.severity_overrides) - self.enabled_rules
        if unknown:
            raise ValueError(f"Severity overrides reference disabled rules: {sorted(unknown)}")
        risk_rules = (
            set(self.risk_model.rule_likelihood_overrides)
            | set(self.risk_model.rule_impact_overrides)
            | set(self.risk_model.compensating_controls)
        )
        unknown_risk_rules = risk_rules - self.enabled_rules
        if unknown_risk_rules:
            raise ValueError(f"Risk model references disabled rules: {sorted(unknown_risk_rules)}")
        return self


def load_security_profile(path: Path) -> SecurityProfile:
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Security profile must be a YAML object")
    return SecurityProfile.model_validate(payload)


def load_security_profile_by_id(directory: Path, profile_id: str) -> SecurityProfile:
    if not re.fullmatch(r"[a-z][a-z0-9_-]*", profile_id):
        raise ValueError("Invalid security profile identifier")
    path = directory / f"{profile_id}.yaml"
    if not path.is_file():
        raise FileNotFoundError(f"Security profile not found: {profile_id}")
    profile = load_security_profile(path)
    if profile.id != profile_id:
        raise ValueError(f"Security profile id does not match file name: {profile.id}")
    return profile
