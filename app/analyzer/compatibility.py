from __future__ import annotations

import json
from abc import ABC, abstractmethod
from pathlib import Path

from packaging.version import InvalidVersion, Version

from app.models.common import normalize_token
from app.models.migration import MigrationCheckRequest
from app.models.result import CompatibilityIssue, EvidenceOutcome, RuleEvidence, Severity


def evidence(
    field_path: str,
    observed_value: object,
    expected_value: object,
    comparison: str,
    outcome: EvidenceOutcome = EvidenceOutcome.MISMATCH,
) -> RuleEvidence:
    return RuleEvidence(
        field_path=field_path,
        observed_value=observed_value,
        expected_value=expected_value,
        comparison=comparison,
        outcome=outcome,
    )


def issue(
    rule_id: str,
    category: str,
    severity: Severity,
    message: str,
    remediation: str | None = None,
    evidence_items: list[RuleEvidence] | None = None,
) -> CompatibilityIssue:
    return CompatibilityIssue(
        rule_id=rule_id,
        category=category,
        severity=severity,
        message=message,
        remediation=remediation,
        evidence=evidence_items or [],
    )


class CompatibilityRule(ABC):
    id: str

    @abstractmethod
    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        raise NotImplementedError


class CPUFeatureRule(CompatibilityRule):
    id = "BR-01"

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        destination = request.destination.cpu
        if destination is None:
            return [issue(
                self.id, "CPU", Severity.CRITICAL,
                "Destination CPU information is unavailable",
                evidence_items=[evidence(
                    "destination.cpu", None, "available", "is_available",
                    EvidenceOutcome.MISSING,
                )],
            )]
        missing_required = request.vm.cpu.required_features - destination.features
        missing_preferred = request.vm.cpu.preferred_features - destination.features
        problems = [
            issue(
                self.id,
                "CPU",
                Severity.CRITICAL,
                f"Destination CPU does not support required feature: {feature}",
                "Choose a compatible host or change the VM CPU baseline.",
                [evidence("destination.cpu.features", sorted(destination.features), feature, "contains")],
            )
            for feature in sorted(missing_required - {"nx", "xd", "aes", "aes-ni"})
        ]
        problems.extend(
            issue(
                self.id,
                "CPU",
                Severity.SIGNIFICANT,
                f"Destination CPU does not support preferred feature: {feature}",
                "Review performance impact or select a host that exposes the preferred feature.",
                [evidence("destination.cpu.features", sorted(destination.features), feature, "contains")],
            )
            for feature in sorted(missing_preferred - {"aes", "aes-ni"})
        )
        return problems


class NXRule(CompatibilityRule):
    id = "BR-02"

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        destination = request.destination.cpu
        if destination is None:
            return []
        has_nx = bool(destination.features & {"nx", "xd"})
        if not has_nx:
            return [
                issue(
                    self.id,
                    "CPU_SECURITY",
                    Severity.CRITICAL,
                    "Destination does not support NX/XD",
                    "Select a host with executable-memory protection enabled.",
                    [evidence(
                        "destination.cpu.features", sorted(destination.features),
                        ["nx", "xd"], "contains_any",
                    )],
                )
            ]
        return []


class AESRule(CompatibilityRule):
    id = "BR-03"

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        destination = request.destination.cpu
        if destination is None:
            return []
        expected = request.vm.cpu.required_features | request.vm.cpu.preferred_features
        source_features = request.source.cpu.features if request.source.cpu else set()
        aes_relevant = bool((expected | source_features) & {"aes", "aes-ni"})
        if aes_relevant and not destination.features.intersection({"aes", "aes-ni"}):
            return [
                issue(
                    self.id,
                    "CPU_SECURITY",
                    Severity.SIGNIFICANT,
                    "Destination CPU does not provide AES-NI",
                    "Enable a software cryptography fallback or select a host with AES-NI.",
                    [evidence(
                        "destination.cpu.features", sorted(destination.features),
                        ["aes", "aes-ni"], "contains_any",
                    )],
                )
            ]
        return []


class ArchitectureRule(CompatibilityRule):
    id = "BR-04"

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        problems: list[CompatibilityIssue] = []
        if request.source.architecture != request.destination.architecture:
            problems.append(
                issue(
                    self.id,
                    "ARCHITECTURE",
                    Severity.CRITICAL,
                    f"Architecture mismatch: {request.source.architecture} -> {request.destination.architecture}",
                    evidence_items=[evidence(
                        "destination.architecture", request.destination.architecture,
                        request.source.architecture, "equals",
                    )],
                )
            )
        source_cpu, destination_cpu = request.source.cpu, request.destination.cpu
        if source_cpu and destination_cpu and source_cpu.vendor.casefold() != destination_cpu.vendor.casefold():
            problems.append(
                issue(
                    self.id,
                    "CPU",
                    Severity.CRITICAL,
                    f"CPU vendor mismatch: {source_cpu.vendor} -> {destination_cpu.vendor}",
                    "Cross-vendor live CPU-state migration is not supported by this MVP policy.",
                    [evidence(
                        "destination.cpu.vendor", destination_cpu.vendor,
                        source_cpu.vendor, "equals",
                    )],
                )
            )
        return problems


class MemoryRule(CompatibilityRule):
    id = "BR-05"

    def __init__(self, headroom_percent: int = 0) -> None:
        self.headroom_percent = headroom_percent

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        available = request.destination.memory_mb
        required = (request.vm.memory_mb * (100 + self.headroom_percent) + 99) // 100
        if available is not None and available < required:
            return [
                issue(
                    self.id,
                    "MEMORY",
                    Severity.CRITICAL,
                    "Destination memory is insufficient: "
                    f"required {required} MB including {self.headroom_percent}% headroom, "
                    f"available {available} MB",
                    evidence_items=[evidence(
                        "destination.memory_mb", available,
                        required, "greater_than_or_equal",
                    )],
                )
            ]
        return []


class VcpuRule(CompatibilityRule):
    id = "BR-06"

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        available = request.destination.cpu.logical_count if request.destination.cpu else None
        if available is not None and available < request.vm.vcpu_count:
            return [
                issue(
                    self.id,
                    "RESOURCE",
                    Severity.CRITICAL,
                    "Destination vCPU capacity is insufficient: "
                    f"required {request.vm.vcpu_count}, available {available}",
                    evidence_items=[evidence(
                        "destination.cpu.logical_count", available,
                        request.vm.vcpu_count, "greater_than_or_equal",
                    )],
                )
            ]
        return []


class HypervisorRule(CompatibilityRule):
    id = "BR-07"
    supported = {"kvm"}

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        unknown = sorted({request.source.hypervisor, request.destination.hypervisor} - self.supported)
        if unknown:
            return [
                issue(
                    self.id,
                    "HYPERVISOR",
                    Severity.CRITICAL,
                    f"Unsupported hypervisor: {', '.join(unknown)}",
                    "This MVP supports only KVM/libvirt source and destination hosts.",
                    [evidence(
                        "source/destination.hypervisor",
                        [request.source.hypervisor, request.destination.hypervisor],
                        sorted(self.supported), "all_in",
                    )],
                )
            ]
        return []


class ConfigurationVersionRule(CompatibilityRule):
    id = "BR-08"

    def __init__(self, matrix_path: Path) -> None:
        self.matrix = json.loads(matrix_path.read_text(encoding="utf-8"))

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        machine_type = request.vm.configuration_version
        if not machine_type:
            return []
        hypervisor = request.destination.hypervisor
        versions = self.matrix.get(hypervisor, {})
        supported: set[str] = set()
        try:
            destination_version = Version(request.destination.hypervisor_version)
            for version_text, config in versions.items():
                if Version(version_text) <= destination_version:
                    supported.update(config.get("supported_machine_types", []))
        except InvalidVersion:
            supported.update(
                versions.get(request.destination.hypervisor_version, {}).get("supported_machine_types", [])
            )
        if machine_type not in supported:
            return [
                issue(
                    self.id,
                    "VM_CONFIGURATION",
                    Severity.CRITICAL,
                    f"VM configuration version is not supported by destination: {machine_type}",
                    evidence_items=[evidence(
                        "vm.configuration_version", machine_type,
                        sorted(supported), "in",
                    )],
                )
            ]
        return []


class VirtualDeviceRule(CompatibilityRule):
    id = "BR-09"

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        supported = {normalize_token(item) for item in request.destination.supported_device_models}
        if not supported:
            return []
        missing = [device for device in request.vm.virtual_devices if device.required and device.model not in supported]
        return [
            issue(
                self.id,
                "VIRTUAL_DEVICE",
                Severity.CRITICAL,
                f"Required virtual device model is unsupported: {device.type}/{device.model}",
                evidence_items=[evidence(
                    "destination.supported_device_models", sorted(supported),
                    device.model, "contains",
                )],
            )
            for device in missing
        ]


class NetworkRule(CompatibilityRule):
    id = "BR-10"

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        available = request.destination.networks
        if not available:
            return []
        missing = [
            attachment.network
            for attachment in request.vm.networks
            if attachment.required and attachment.network not in available
        ]
        return [
            issue(
                self.id,
                "NETWORK",
                Severity.SIGNIFICANT,
                f"Destination network is unavailable: {network}",
                "Map the virtual NIC to an available destination network before migration.",
                [evidence("destination.networks", sorted(available), network, "contains")],
            )
            for network in missing
        ]


class CPUBaselineRule(CompatibilityRule):
    id = "BR-11"

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        if not request.source.cpu or not request.destination.cpu:
            return []
        # Baseline comparison is enabled only for inventories collected by the
        # libvirt adapter. Hand-authored JSON profiles intentionally model only
        # the VM contract and must not be treated as complete host baselines.
        if not request.source.cpu_baselines and not request.destination.cpu_baselines:
            return []
        missing = request.source.cpu.features - request.destination.cpu.features
        if not missing:
            return []
        return [issue(
            self.id,
            "CPU_BASELINE",
            Severity.CRITICAL,
            f"Destination CPU baseline is missing source feature: {feature}",
            "Use a compatible KVM CPU baseline or select a destination with the required feature.",
            [evidence(
                "destination.cpu.features", sorted(request.destination.cpu.features),
                feature, "contains",
            )],
        ) for feature in sorted(missing)]


class StorageCapacityRule(CompatibilityRule):
    id = "BR-12"

    def __init__(self, headroom_percent: int = 0) -> None:
        self.headroom_percent = headroom_percent

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        requested = sum(item.size_mb or 0 for item in request.vm.disks)
        required = (requested * (100 + self.headroom_percent) + 99) // 100
        if not requested or not request.destination.storage_pools:
            return []
        available = sum(item.available_mb or 0 for item in request.destination.storage_pools)
        if available >= required:
            return []
        return [issue(
            self.id,
            "STORAGE",
            Severity.CRITICAL,
            "Destination storage capacity is insufficient: "
            f"required {required} MB including {self.headroom_percent}% headroom, "
            f"available {available} MB",
            "Provide a destination storage pool with sufficient free capacity.",
            [evidence(
                "destination.storage_pools.available_mb", available,
                required, "greater_than_or_equal",
            )],
        )]
