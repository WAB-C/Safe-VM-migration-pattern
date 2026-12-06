from __future__ import annotations

from datetime import datetime

from pydantic import Field, HttpUrl, field_validator

from app.models.common import CanonicalModel
from app.models.signature import DigitalSignature
from app.models.vulnerability import VendorSecurityStatus


class InstalledPackage(CanonicalModel):
    name: str
    version: str


class HostSecurityInventory(CanonicalModel):
    schema_version: str = "host-security-inventory-1"
    hostname: str
    collected_at: datetime
    distribution: str
    distribution_release: str
    qemu_package: InstalledPackage | None = None
    libvirt_package: InstalledPackage | None = None
    qemu_vendor_statuses: dict[str, VendorSecurityStatus] = Field(default_factory=dict)
    libvirt_vendor_statuses: dict[str, VendorSecurityStatus] = Field(default_factory=dict)
    advisory_sources: dict[str, HttpUrl] = Field(default_factory=dict)
    signature: DigitalSignature | None = None

    @field_validator("collected_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Inventory collection time must include a timezone")
        return value
