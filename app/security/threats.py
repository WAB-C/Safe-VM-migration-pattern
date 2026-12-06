from __future__ import annotations

from enum import Enum
from pathlib import Path

import yaml
from pydantic import Field, HttpUrl, model_validator

from app.models.common import CanonicalModel


class ThreatCoverage(str, Enum):
    DIRECT = "DIRECT"
    PRECONDITION = "PRECONDITION"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"


class MigrationPhase(str, Enum):
    PLANNING = "PLANNING"
    CONTROL_CONNECTION = "CONTROL_CONNECTION"
    DATA_TRANSFER = "DATA_TRANSFER"
    ACTIVATION = "ACTIVATION"
    POST_MIGRATION = "POST_MIGRATION"


class ThreatSource(CanonicalModel):
    title: str
    url: HttpUrl
    reference: str | None = None


class ThreatDefinition(CanonicalModel):
    id: str = Field(pattern=r"^У-\d{2}$")
    title: str
    description: str
    assets: list[str] = Field(min_length=1)
    phases: list[MigrationPhase] = Field(min_length=1)
    consequences: list[str] = Field(min_length=1)
    conditions: list[str] = Field(min_length=1)
    related_rules: list[str] = Field(default_factory=list)
    coverage: ThreatCoverage
    boundary: str | None = None
    sources: list[ThreatSource] = Field(min_length=1)

    @model_validator(mode="after")
    def explain_coverage_boundary(self) -> ThreatDefinition:
        if self.coverage is ThreatCoverage.OUT_OF_SCOPE and self.boundary is None:
            raise ValueError("An out-of-scope threat must explain the assessment boundary")
        return self


class ThreatCatalog(CanonicalModel):
    version: str
    title: str
    scope: str
    threats: list[ThreatDefinition] = Field(min_length=1)

    @model_validator(mode="after")
    def unique_threat_ids(self) -> ThreatCatalog:
        ids = [item.id for item in self.threats]
        if len(ids) != len(set(ids)):
            raise ValueError("Threat identifiers must be unique")
        return self

    def by_id(self, threat_id: str) -> ThreatDefinition:
        for threat in self.threats:
            if threat.id == threat_id:
                return threat
        raise KeyError(threat_id)


def load_threat_catalog(path: Path) -> ThreatCatalog:
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Threat catalog must be a YAML object")
    return ThreatCatalog.model_validate(payload)
