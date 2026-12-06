from __future__ import annotations

from datetime import datetime

from pydantic import AliasChoices, Field, field_validator

from app.models.common import CanonicalModel, normalize_token
from app.models.vulnerability import VendorSecurityStatus

ARCHITECTURE_ALIASES = {
    "amd64": "x86_64",
    "x64": "x86_64",
    "x86-64": "x86_64",
    "arm64": "aarch64",
}

HYPERVISOR_ALIASES = {
    "qemu": "kvm",
    "qemu/kvm": "kvm",
}


class CPUInfo(CanonicalModel):
    vendor: str
    model: str
    features: set[str] = Field(default_factory=set)
    logical_count: int | None = Field(default=None, ge=1)

    @field_validator("vendor", "model", mode="after")
    @classmethod
    def normalize_name(cls, value: str) -> str:
        return value.strip()

    @field_validator("features", mode="before")
    @classmethod
    def normalize_features(cls, value: object) -> object:
        if value is None:
            return set()
        if not isinstance(value, list | tuple | set | frozenset):
            raise ValueError("features must be a list or set")
        return {normalize_token(str(item)) for item in value}


class VirtualDevice(CanonicalModel):
    type: str
    model: str
    required: bool = True

    @field_validator("type", "model", mode="after")
    @classmethod
    def normalize_device(cls, value: str) -> str:
        return normalize_token(value)


class NetworkAttachment(CanonicalModel):
    network: str
    required: bool = True


class StoragePoolInfo(CanonicalModel):
    name: str
    capacity_mb: int | None = Field(default=None, ge=0)
    available_mb: int | None = Field(default=None, ge=0)
    pool_type: str | None = None


class CPUBaseline(CanonicalModel):
    model: str
    features: set[str] = Field(default_factory=set)


class HostInfo(CanonicalModel):
    hostname: str = Field(validation_alias=AliasChoices("hostname", "host"))
    hypervisor: str
    hypervisor_version: str = Field(validation_alias=AliasChoices("hypervisor_version", "version"))
    architecture: str = "x86_64"
    cpu: CPUInfo | None = None
    memory_mb: int | None = Field(default=None, ge=0)
    available_memory_mb: int | None = Field(default=None, ge=0)
    supported_device_models: set[str] = Field(default_factory=set)
    networks: set[str] = Field(default_factory=set)
    storage_pools: list[StoragePoolInfo] = Field(default_factory=list)
    cpu_baselines: list[CPUBaseline] = Field(default_factory=list)
    qemu_version: str | None = None
    libvirt_version: str | None = None
    distribution: str | None = None
    distribution_release: str | None = None
    qemu_package_version: str | None = None
    libvirt_package_version: str | None = None
    qemu_vendor_statuses: dict[str, VendorSecurityStatus] = Field(default_factory=dict)
    libvirt_vendor_statuses: dict[str, VendorSecurityStatus] = Field(default_factory=dict)
    security_inventory_collected_at: datetime | None = None
    security_inventory_signature_valid: bool | None = None
    security_inventory_source: str | None = None
    secure_boot: bool | None = None
    iommu: bool | None = None
    virtual_tpm_supported: bool | None = None
    connection_transport: str | None = None
    connection_read_only: bool | None = None
    connection_encrypted: bool | None = None
    peer_identity_verified: bool | None = None
    authentication_method: str | None = None
    management_access_restricted: bool | None = None
    migration_network_isolated: bool | None = None
    verified_controls: set[str] = Field(default_factory=set)
    trust_level: str | None = None

    @field_validator("hypervisor", mode="after")
    @classmethod
    def normalize_hypervisor(cls, value: str) -> str:
        token = normalize_token(value)
        return HYPERVISOR_ALIASES.get(token, token)

    @field_validator("architecture", mode="after")
    @classmethod
    def normalize_architecture(cls, value: str) -> str:
        token = normalize_token(value)
        return ARCHITECTURE_ALIASES.get(token, token)

    @field_validator("supported_device_models", mode="before")
    @classmethod
    def normalize_device_models(cls, value: object) -> object:
        if value is None:
            return set()
        return {normalize_token(str(item)) for item in value}

    @field_validator("networks", mode="before")
    @classmethod
    def normalize_networks(cls, value: object) -> object:
        if value is None:
            return set()
        return {str(item).strip() for item in value}
