from __future__ import annotations

from enum import Enum

from pydantic import AliasChoices, Field, field_validator, model_validator

from app.models.common import CanonicalModel, normalize_token
from app.models.environment import HostInfo, NetworkAttachment, VirtualDevice


class DiskInfo(CanonicalModel):
    target: str
    bus: str | None = None
    source: str | None = None
    format: str | None = None
    size_mb: int | None = Field(default=None, ge=0)
    required: bool = True


class VMCPURequirements(CanonicalModel):
    vendor: str | None = None
    model: str = "host-model"
    required_features: set[str] = Field(
        default_factory=set,
        validation_alias=AliasChoices("required_features", "features"),
    )
    preferred_features: set[str] = Field(default_factory=set)

    @field_validator("required_features", "preferred_features", mode="before")
    @classmethod
    def normalize_features(cls, value: object) -> object:
        if value is None:
            return set()
        if not isinstance(value, list | tuple | set | frozenset):
            raise ValueError("CPU features must be a list or set")
        return {normalize_token(str(item)) for item in value}

    @model_validator(mode="after")
    def disjoint_feature_sets(self) -> VMCPURequirements:
        overlap = self.required_features & self.preferred_features
        if overlap:
            raise ValueError(f"CPU features cannot be both required and preferred: {sorted(overlap)}")
        return self


class GuestInspectionStatus(str, Enum):
    AVAILABLE = "AVAILABLE"
    NOT_CONFIGURED = "NOT_CONFIGURED"
    UNAVAILABLE = "UNAVAILABLE"
    NOT_SUPPORTED = "NOT_SUPPORTED"


class GuestOSInfo(CanonicalModel):
    id: str | None = None
    name: str | None = None
    pretty_name: str | None = None
    version: str | None = None
    version_id: str | None = None
    kernel_release: str | None = None
    kernel_version: str | None = None
    machine: str | None = None


class GuestIPAddress(CanonicalModel):
    type: str | None = None
    address: str
    prefix: int | None = Field(default=None, ge=0, le=128)


class GuestNetworkInterface(CanonicalModel):
    name: str
    hardware_address: str | None = None
    addresses: list[GuestIPAddress] = Field(default_factory=list)


class GuestFilesystemInfo(CanonicalModel):
    name: str | None = None
    mountpoint: str
    filesystem_type: str | None = None
    total_bytes: int | None = Field(default=None, ge=0)
    used_bytes: int | None = Field(default=None, ge=0)


class GuestInspectionInfo(CanonicalModel):
    status: GuestInspectionStatus
    source: str = "qemu-guest-agent"
    guest_agent_configured: bool
    reason: str | None = None
    hostname: str | None = None
    timezone: str | None = None
    timezone_offset_seconds: int | None = None
    os: GuestOSInfo | None = None
    interfaces: list[GuestNetworkInterface] = Field(default_factory=list)
    filesystems: list[GuestFilesystemInfo] = Field(default_factory=list)


class VMInfo(CanonicalModel):
    id: str | None = None
    name: str
    os: str
    memory_mb: int = Field(ge=1)
    vcpu_count: int = Field(default=1, ge=1)
    cpu: VMCPURequirements = Field(default_factory=VMCPURequirements)
    configuration_version: str | None = None
    virtual_devices: list[VirtualDevice] = Field(default_factory=list)
    device_inventory_complete: bool = False
    networks: list[NetworkAttachment] = Field(default_factory=list)
    disks: list[DiskInfo] = Field(default_factory=list)
    firmware: str | None = None
    secure_boot: bool | None = None
    virtual_tpm: bool = False
    pci_devices: list[str] = Field(default_factory=list)
    display_protocols: set[str] | None = None
    guest_inspection: GuestInspectionInfo | None = None

    @field_validator("display_protocols", mode="before")
    @classmethod
    def normalize_display_protocols(cls, value: object) -> object:
        if value is None:
            return None
        if not isinstance(value, list | tuple | set | frozenset):
            raise ValueError("display_protocols must be a list or set")
        return {normalize_token(str(item)) for item in value}


class AssessmentSecurityContext(CanonicalModel):
    configuration_integrity_valid: bool | None = None
    audit_integrity_valid: bool | None = None


class MigrationCheckRequest(CanonicalModel):
    migration_id: str
    vm: VMInfo
    source: HostInfo
    destination: HostInfo
    migration_transport: str | None = None
    migration_transport_encrypted: bool | None = None
    approved_configuration_digest: str | None = None
    current_configuration_digest: str | None = None
    security_context: AssessmentSecurityContext | None = None


class CollectedCompatibilityRequest(CanonicalModel):
    migration_id: str
    vm_ref: str
    source_host_id: str
    destination_host_id: str
    migration_transport: str | None = None
    migration_transport_encrypted: bool | None = None
    approved_configuration_digest: str | None = None
