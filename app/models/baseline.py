from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import Field

from app.models.common import CanonicalModel
from app.models.signature import DigitalSignature


class BaselineStatus(str, Enum):
    ACTIVE = "ACTIVE"
    SUPERSEDED = "SUPERSEDED"
    REVOKED = "REVOKED"


class BaselineApprovalRequest(CanonicalModel):
    inspection_id: str
    approved_by: str
    comment: str | None = None


class BaselineRevocationRequest(CanonicalModel):
    revoked_by: str
    reason: str


class ConfigurationBaseline(CanonicalModel):
    baseline_id: str
    status: BaselineStatus
    vm_ref: str
    source_host_id: str
    destination_host_id: str
    configuration_digest: str
    source_inspection_id: str
    approved_at: datetime
    approved_by: str
    comment: str | None = None
    security_profile_id: str | None = None
    security_profile_version: str | None = None
    threat_catalog_version: str | None = None
    superseded_by: str | None = None
    revoked_at: datetime | None = None
    revoked_by: str | None = None
    revocation_reason: str | None = None
    metadata: dict[str, str] = Field(default_factory=dict)
    signature: DigitalSignature | None = None
