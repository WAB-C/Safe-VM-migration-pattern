from __future__ import annotations

import json
from pathlib import Path

from pydantic import Field, model_validator

from app.models.common import CanonicalModel
from app.models.vulnerability import VendorSecurityStatus


class RegisteredHost(CanonicalModel):
    id: str
    uri: str
    collector: str = "libvirt"
    trust_level: str = "trusted"
    fingerprint: str | None = None
    management_access_restricted: bool | None = None
    migration_network_isolated: bool | None = None
    verified_controls: set[str] = Field(default_factory=set)
    guest_inspection_uri: str | None = None
    distribution: str | None = None
    distribution_release: str | None = None
    qemu_package_version: str | None = None
    libvirt_package_version: str | None = None
    qemu_vendor_statuses: dict[str, VendorSecurityStatus] = Field(default_factory=dict)
    libvirt_vendor_statuses: dict[str, VendorSecurityStatus] = Field(default_factory=dict)
    security_inventory_path: Path | None = None
    security_inventory_public_key_file: Path | None = None
    security_inventory_key_id: str | None = None
    security_inventory_max_age_hours: int = Field(default=24, ge=1, le=720)
    expected_inventory_hostname: str | None = None

    @model_validator(mode="after")
    def require_inventory_trust_anchor(self) -> RegisteredHost:
        if self.security_inventory_public_key_file is not None and self.security_inventory_key_id is None:
            raise ValueError("security_inventory_key_id is required with an inventory public key")
        if self.security_inventory_key_id is not None and self.security_inventory_public_key_file is None:
            raise ValueError("An inventory public key is required with security_inventory_key_id")
        return self


class HostRegistry(CanonicalModel):
    hosts: list[RegisteredHost] = Field(default_factory=list)

    @classmethod
    def from_file(cls, path: Path) -> HostRegistry:
        if not path.exists():
            return cls()
        registry = cls.model_validate(json.loads(path.read_text(encoding="utf-8")))
        for host in registry.hosts:
            if host.security_inventory_path is not None and not host.security_inventory_path.is_absolute():
                host.security_inventory_path = (path.parent / host.security_inventory_path).resolve()
            if (
                host.security_inventory_public_key_file is not None
                and not host.security_inventory_public_key_file.is_absolute()
            ):
                host.security_inventory_public_key_file = (
                    path.parent / host.security_inventory_public_key_file
                ).resolve()
        return registry

    def uri_for(self, host_id: str) -> str:
        for host in self.hosts:
            if host.id == host_id:
                if host.collector != "libvirt":
                    raise ValueError(f"Unsupported collector: {host.collector}")
                return host.uri
        raise KeyError(host_id)

    def trust_for(self, host_id: str) -> str:
        for host in self.hosts:
            if host.id == host_id:
                return host.trust_level
        raise KeyError(host_id)

    def host_for(self, host_id: str) -> RegisteredHost:
        for host in self.hosts:
            if host.id == host_id:
                return host
        raise KeyError(host_id)
