from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from packaging.version import InvalidVersion, Version

from app.analyzer.compatibility import (
    AESRule,
    ArchitectureRule,
    CompatibilityRule,
    ConfigurationVersionRule,
    CPUBaselineRule,
    CPUFeatureRule,
    HypervisorRule,
    MemoryRule,
    NetworkRule,
    NXRule,
    StorageCapacityRule,
    VcpuRule,
    VirtualDeviceRule,
    evidence,
)
from app.models.migration import GuestInspectionStatus, MigrationCheckRequest
from app.models.result import CompatibilityIssue, EvidenceOutcome, Severity
from app.models.vulnerability import (
    ComponentSecurityEvidence,
    ExposureOperator,
    ExposureStatus,
    VirtualizationComponent,
    VulnerabilityAssessment,
    VulnerabilityCatalog,
    VulnerabilityRecord,
    VulnerabilityStatus,
)
from app.security.profiles import SecurityProfile, load_security_profile
from app.security.threats import ThreatCatalog, load_threat_catalog
from app.security.vulnerabilities import assess_component, load_vulnerability_catalog


class DataCompletenessRule(CompatibilityRule):
    """Fail closed when secure mode lacks fields required for a trustworthy check."""

    id = "BR-00"

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        problems: list[CompatibilityIssue] = []
        destination = request.destination
        if destination.cpu is None:
            problems.append(CompatibilityIssue(
                rule_id=self.id, category="DATA_QUALITY", severity=Severity.CRITICAL,
                message="Destination CPU profile is unavailable; compatibility cannot be verified.",
                remediation="Collect destination capabilities through the read-only libvirt connector.",
                evidence=[evidence(
                    "destination.cpu", None, "available", "is_available", EvidenceOutcome.MISSING,
                )],
            ))
        elif not destination.cpu.features:
            problems.append(CompatibilityIssue(
                rule_id=self.id, category="DATA_QUALITY", severity=Severity.CRITICAL,
                message="Destination CPU feature set is empty; compatibility cannot be verified.",
                remediation="Collect libvirt host capabilities before requesting a decision.",
                evidence=[evidence(
                    "destination.cpu.features", [], "non_empty", "is_non_empty", EvidenceOutcome.MISSING,
                )],
            ))
        if destination.memory_mb is None:
            problems.append(CompatibilityIssue(
                rule_id=self.id, category="DATA_QUALITY", severity=Severity.CRITICAL,
                message="Destination memory capacity is unavailable in secure mode.",
                remediation="Collect host capacity using libvirt getInfo().",
                evidence=[evidence(
                    "destination.memory_mb", None, "available", "is_available", EvidenceOutcome.MISSING,
                )],
            ))
        if destination.cpu is not None and destination.cpu.logical_count is None:
            problems.append(CompatibilityIssue(
                rule_id=self.id, category="DATA_QUALITY", severity=Severity.CRITICAL,
                message="Destination logical CPU capacity is unavailable in secure mode.",
                remediation="Collect host CPU capacity using libvirt getInfo().",
                evidence=[evidence(
                    "destination.cpu.logical_count", None, "available", "is_available", EvidenceOutcome.MISSING,
                )],
            ))
        if request.vm.networks and not destination.networks:
            problems.append(CompatibilityIssue(
                rule_id=self.id, category="DATA_QUALITY", severity=Severity.CRITICAL,
                message="Destination network inventory is unavailable in secure mode.",
                remediation="Collect active libvirt networks on the destination host.",
                evidence=[evidence(
                    "destination.networks", [], "non_empty", "is_non_empty", EvidenceOutcome.MISSING,
                )],
            ))
        if request.vm.virtual_devices and not destination.supported_device_models:
            problems.append(CompatibilityIssue(
                rule_id=self.id, category="DATA_QUALITY", severity=Severity.CRITICAL,
                message="Destination device capability inventory is unavailable in secure mode.",
                remediation="Collect QEMU domain capabilities on the destination host.",
                evidence=[evidence(
                    "destination.supported_device_models", [], "non_empty",
                    "is_non_empty", EvidenceOutcome.MISSING,
                )],
            ))
        if request.vm.disks and not destination.storage_pools:
            problems.append(CompatibilityIssue(
                rule_id=self.id, category="DATA_QUALITY", severity=Severity.CRITICAL,
                message="Destination storage inventory is unavailable in secure mode.",
                remediation="Collect libvirt storage pool capacity before assessment.",
                evidence=[evidence(
                    "destination.storage_pools", [], "non_empty", "is_non_empty", EvidenceOutcome.MISSING,
                )],
            ))
        if request.vm.secure_boot is True and destination.secure_boot is None:
            problems.append(CompatibilityIssue(
                rule_id=self.id, category="DATA_QUALITY", severity=Severity.CRITICAL,
                message="Destination Secure Boot capability is unavailable in secure mode.",
                remediation="Collect firmware and Secure Boot capabilities from the destination host.",
                evidence=[evidence(
                    "destination.secure_boot", None, True, "equals", EvidenceOutcome.MISSING,
                )],
            ))
        if request.vm.virtual_tpm and destination.virtual_tpm_supported is None:
            problems.append(CompatibilityIssue(
                rule_id=self.id, category="DATA_QUALITY", severity=Severity.CRITICAL,
                message="Destination virtual TPM capability is unavailable in secure mode.",
                remediation="Collect QEMU domain capabilities for TPM support.",
                evidence=[evidence(
                    "destination.virtual_tpm_supported", None, True, "equals", EvidenceOutcome.MISSING,
                )],
            ))
        if request.vm.pci_devices and destination.iommu is None:
            problems.append(CompatibilityIssue(
                rule_id=self.id, category="DATA_QUALITY", severity=Severity.CRITICAL,
                message="Destination IOMMU state is unavailable in secure mode.",
                remediation="Verify IOMMU and device isolation on the destination host.",
                evidence=[evidence(
                    "destination.iommu", None, True, "equals", EvidenceOutcome.MISSING,
                )],
            ))
        return problems


class SecureBootRule(CompatibilityRule):
    id = "SEC-01"

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        if request.vm.secure_boot is True and request.destination.secure_boot is False:
            return [CompatibilityIssue(
                rule_id=self.id, category="SECURITY", severity=Severity.CRITICAL,
                message="VM requires Secure Boot but the destination host does not provide it.",
                remediation="Enable Secure Boot support on the destination or use a compatible host.",
                evidence=[
                    evidence("vm.secure_boot", True, True, "equals", EvidenceOutcome.OBSERVED),
                    evidence("destination.secure_boot", False, True, "equals"),
                ],
            )]
        return []


class VirtualTPMRule(CompatibilityRule):
    id = "SEC-02"

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        if request.vm.virtual_tpm and request.destination.virtual_tpm_supported is False:
            return [CompatibilityIssue(
                rule_id=self.id, category="SECURITY", severity=Severity.CRITICAL,
                message="VM requires a virtual TPM but the destination does not support it.",
                remediation="Provide a trusted destination TPM capability and protected storage.",
                evidence=[
                    evidence("vm.virtual_tpm", True, True, "equals", EvidenceOutcome.OBSERVED),
                    evidence("destination.virtual_tpm_supported", False, True, "equals"),
                ],
            )]
        return []


class IOMMURule(CompatibilityRule):
    id = "SEC-03"

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        if request.vm.pci_devices and request.destination.iommu is False:
            return [CompatibilityIssue(
                rule_id=self.id, category="SECURITY", severity=Severity.CRITICAL,
                message="VM uses PCI passthrough but IOMMU is disabled on the destination.",
                remediation="Enable IOMMU and verify device isolation before assessment.",
                evidence=[
                    evidence("vm.pci_devices", request.vm.pci_devices, "empty", "is_empty"),
                    evidence("destination.iommu", False, True, "equals"),
                ],
            )]
        return []


class PassthroughRule(CompatibilityRule):
    id = "SEC-04"

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        if request.vm.pci_devices:
            return [CompatibilityIssue(
                rule_id=self.id, category="SECURITY", severity=Severity.CRITICAL,
                message="VM contains PCI passthrough devices and cannot be treated as generally isolated.",
                remediation="Remove passthrough devices or perform a dedicated device-isolation review.",
                evidence=[evidence(
                    "vm.pci_devices", request.vm.pci_devices, "empty", "is_empty",
                )],
            )]
        return []


class ConnectionSecurityRule(CompatibilityRule):
    id = "SEC-05"

    def __init__(
        self,
        allowed_transports: set[str] | None = None,
        require_read_only_evidence: bool = False,
        require_transport_evidence: bool = False,
        required_trust_level: str | None = None,
    ) -> None:
        self.allowed_transports = allowed_transports or {"local", "ssh", "tls"}
        self.require_read_only_evidence = require_read_only_evidence
        self.require_transport_evidence = require_transport_evidence
        self.required_trust_level = required_trust_level

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        destination = request.destination
        findings: list[CompatibilityIssue] = []
        if destination.connection_read_only is False or (
            self.require_read_only_evidence and destination.connection_read_only is not True
        ):
            findings.append(CompatibilityIssue(
                rule_id=self.id, category="SECURITY", severity=Severity.CRITICAL,
                message="Destination libvirt connection is not confirmed read-only.",
                remediation="Use a libvirt openReadOnly connection for inspection.",
                evidence=[evidence(
                    "destination.connection_read_only", destination.connection_read_only,
                    True, "equals",
                    EvidenceOutcome.MISSING
                    if destination.connection_read_only is None else EvidenceOutcome.MISMATCH,
                )],
            ))
        expected_trust = self.required_trust_level or "trusted"
        if (
            destination.trust_level is not None and destination.trust_level != expected_trust
        ) or (
            self.required_trust_level is not None and destination.trust_level is None
        ):
            findings.append(CompatibilityIssue(
                rule_id=self.id, category="SECURITY", severity=Severity.CRITICAL,
                message=(
                    f"Destination host trust level is {destination.trust_level}; "
                    f"the profile requires {expected_trust}."
                ),
                remediation="Register and verify the destination host before inspection.",
                evidence=[evidence(
                    "destination.trust_level", destination.trust_level,
                    expected_trust, "equals",
                    EvidenceOutcome.MISSING
                    if destination.trust_level is None else EvidenceOutcome.MISMATCH,
                )],
            ))
        transport = destination.connection_transport
        if (transport is not None and transport not in self.allowed_transports) or (
            self.require_transport_evidence and transport is None
        ):
            findings.append(CompatibilityIssue(
                rule_id=self.id, category="SECURITY", severity=Severity.SIGNIFICANT,
                message=f"Destination libvirt transport {transport!r} is not allowed by the profile.",
                remediation="Use a local, SSH, or TLS libvirt URI and record the transport.",
                evidence=[evidence(
                    "destination.connection_transport", transport,
                    sorted(self.allowed_transports), "in",
                    EvidenceOutcome.MISSING if transport is None else EvidenceOutcome.MISMATCH,
                )],
            ))
        return findings


class EncryptedTransportRule(CompatibilityRule):
    id = "SEC-06"

    def __init__(self, require_evidence: bool = False) -> None:
        self.require_evidence = require_evidence

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        encrypted = request.migration_transport_encrypted
        if encrypted is False or (self.require_evidence and encrypted is None):
            return [CompatibilityIssue(
                rule_id=self.id, category="SECURITY", severity=Severity.CRITICAL,
                message="Encryption of the planned VM migration data stream is not confirmed.",
                remediation="Use local, SSH, TLS, or a tunnelled encrypted migration transport.",
                evidence=[evidence(
                    "migration_transport_encrypted", encrypted, True, "equals",
                    EvidenceOutcome.MISSING if encrypted is None else EvidenceOutcome.MISMATCH,
                )],
            )]
        return []


class PeerIdentityRule(CompatibilityRule):
    id = "SEC-07"

    def __init__(self, require_evidence: bool = False) -> None:
        self.require_evidence = require_evidence

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        verified = request.destination.peer_identity_verified
        if verified is False or (self.require_evidence and verified is None):
            return [CompatibilityIssue(
                rule_id=self.id, category="SECURITY", severity=Severity.CRITICAL,
                message="The identity of the destination host is not verified.",
                remediation="Pin the SSH host key or validate the destination TLS certificate.",
                evidence=[evidence(
                    "destination.peer_identity_verified", verified, True, "equals",
                    EvidenceOutcome.MISSING if verified is None else EvidenceOutcome.MISMATCH,
                )],
            )]
        return []


class ManagementAccessRule(CompatibilityRule):
    id = "SEC-08"

    def __init__(self, require_evidence: bool = False) -> None:
        self.require_evidence = require_evidence

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        restricted = request.destination.management_access_restricted
        if restricted is False or (self.require_evidence and restricted is None):
            return [CompatibilityIssue(
                rule_id=self.id, category="SECURITY", severity=Severity.CRITICAL,
                message="Restriction of remote libvirt management access is not confirmed.",
                remediation="Restrict management access by account, key, ACL, and management network.",
                evidence=[evidence(
                    "destination.management_access_restricted", restricted, True, "equals",
                    EvidenceOutcome.MISSING if restricted is None else EvidenceOutcome.MISMATCH,
                )],
            )]
        return []


class HypervisorVersionRule(CompatibilityRule):
    id = "SEC-09"

    def __init__(
        self,
        minimum_qemu_version: str | None,
        minimum_libvirt_version: str | None,
        require_evidence: bool = False,
    ) -> None:
        self.minimum_qemu_version = minimum_qemu_version
        self.minimum_libvirt_version = minimum_libvirt_version
        self.require_evidence = require_evidence

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        findings: list[CompatibilityIssue] = []
        checks = (
            ("destination.qemu_version", request.destination.qemu_version, self.minimum_qemu_version),
            ("destination.libvirt_version", request.destination.libvirt_version, self.minimum_libvirt_version),
        )
        for field_path, observed, minimum in checks:
            if minimum is None:
                continue
            missing = observed is None
            outdated = False
            if observed is not None:
                try:
                    outdated = Version(observed) < Version(minimum)
                except InvalidVersion:
                    missing = True
            if outdated or (self.require_evidence and missing):
                findings.append(CompatibilityIssue(
                    rule_id=self.id, category="SECURITY", severity=Severity.CRITICAL,
                    message=f"{field_path} does not meet the minimum version {minimum}.",
                    remediation="Update the virtualization component and repeat the inspection.",
                    evidence=[evidence(
                        field_path, observed, minimum, "greater_than_or_equal",
                        EvidenceOutcome.MISSING if missing else EvidenceOutcome.MISMATCH,
                    )],
                ))
        return findings


class MigrationNetworkIsolationRule(CompatibilityRule):
    id = "SEC-10"

    def __init__(self, require_evidence: bool = False) -> None:
        self.require_evidence = require_evidence

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        isolated = request.destination.migration_network_isolated
        if isolated is False or (self.require_evidence and isolated is None):
            return [CompatibilityIssue(
                rule_id=self.id, category="SECURITY", severity=Severity.CRITICAL,
                message="Isolation of management and migration traffic is not confirmed.",
                remediation="Use a dedicated management or migration network with filtering.",
                evidence=[evidence(
                    "destination.migration_network_isolated", isolated, True, "equals",
                    EvidenceOutcome.MISSING if isolated is None else EvidenceOutcome.MISMATCH,
                )],
            )]
        return []


class ConfigurationDriftRule(CompatibilityRule):
    id = "SEC-11"

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        approved = request.approved_configuration_digest
        current = request.current_configuration_digest
        if approved is not None and current != approved:
            return [CompatibilityIssue(
                rule_id=self.id, category="SECURITY", severity=Severity.CRITICAL,
                message="The inspected configuration differs from the approved baseline.",
                remediation="Review the changes and approve a new baseline before migration.",
                evidence=[evidence(
                    "current_configuration_digest", current, approved, "equals",
                    EvidenceOutcome.MISSING if current is None else EvidenceOutcome.MISMATCH,
                )],
            )]
        return []


class RuntimeIntegrityRule(CompatibilityRule):
    id = "SEC-12"

    def __init__(self, require_evidence: bool = False) -> None:
        self.require_evidence = require_evidence

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        context = request.security_context
        checks = {
            "security_context.configuration_integrity_valid": (
                context.configuration_integrity_valid if context else None
            ),
            "security_context.audit_integrity_valid": context.audit_integrity_valid if context else None,
        }
        invalid = any(value is False for value in checks.values())
        missing = any(value is None for value in checks.values())
        if invalid or (self.require_evidence and missing):
            return [CompatibilityIssue(
                rule_id=self.id, category="SECURITY", severity=Severity.CRITICAL,
                message="Integrity of the assessment configuration or audit trail is not confirmed.",
                remediation="Restore trusted files and audit records before repeating the assessment.",
                evidence=[
                    evidence(
                        field_path, value, True, "equals",
                        EvidenceOutcome.MISSING if value is None else EvidenceOutcome.MISMATCH,
                    )
                    for field_path, value in checks.items()
                    if value is not True
                ],
            )]
        return []


class GuestOSInspectionRule(CompatibilityRule):
    id = "SEC-13"

    def __init__(self, require_evidence: bool = False) -> None:
        self.require_evidence = require_evidence

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        guest = request.vm.guest_inspection
        if guest is None:
            if not self.require_evidence:
                return []
            observed_status = None
            complete_identity = False
        else:
            observed_status = guest.status.value
            complete_identity = bool(
                guest.os is not None
                and (guest.os.id or guest.os.name)
                and (guest.os.version_id or guest.os.version)
                and guest.os.kernel_release
            )
            if guest.status is GuestInspectionStatus.AVAILABLE and complete_identity:
                return []

        evidence_items = [
            evidence(
                "vm.guest_inspection.status",
                observed_status,
                GuestInspectionStatus.AVAILABLE.value,
                "equals",
                EvidenceOutcome.MISSING,
            )
        ]
        if observed_status == GuestInspectionStatus.AVAILABLE.value and not complete_identity:
            evidence_items.append(
                evidence(
                    "vm.guest_inspection.os",
                    guest.os.model_dump(mode="json") if guest and guest.os else None,
                    "OS identity, version and kernel release",
                    "complete",
                    EvidenceOutcome.MISSING,
                )
            )
        return [CompatibilityIssue(
            rule_id=self.id,
            category="SECURITY",
            severity=Severity.SIGNIFICANT,
            message="Guest OS security inventory is unavailable or incomplete.",
            remediation=(
                "Configure QEMU Guest Agent and the dedicated guest inspection connection, "
                "then repeat the assessment."
            ),
            evidence=evidence_items,
        )]


def assess_request_vulnerabilities(
    catalog: VulnerabilityCatalog,
    request: MigrationCheckRequest,
) -> list[VulnerabilityAssessment]:
    assessments: list[VulnerabilityAssessment] = []
    for host_role, host in (("source", request.source), ("destination", request.destination)):
        component_evidence = (
            ComponentSecurityEvidence(
                component=VirtualizationComponent.QEMU,
                upstream_version=host.qemu_version,
                distribution=host.distribution,
                distribution_release=host.distribution_release,
                package_version=host.qemu_package_version,
                vendor_status_by_cve=host.qemu_vendor_statuses,
            ),
            ComponentSecurityEvidence(
                component=VirtualizationComponent.LIBVIRT,
                upstream_version=host.libvirt_version,
                distribution=host.distribution,
                distribution_release=host.distribution_release,
                package_version=host.libvirt_package_version,
                vendor_status_by_cve=host.libvirt_vendor_statuses,
            ),
        )
        for component in component_evidence:
            for item in assess_component(catalog, component):
                record = next(
                    record
                    for record in catalog.vulnerabilities
                    if record.id == item.vulnerability_id and record.component is item.component
                )
                exposure_status, exposure_reason = assess_vulnerability_exposure(record, request)
                assessments.append(item.model_copy(update={
                    "host_role": host_role,
                    "exposure_status": exposure_status,
                    "exposure_reason": exposure_reason,
                }))
    return assessments


def assess_vulnerability_exposure(
    record: VulnerabilityRecord,
    request: MigrationCheckRequest,
) -> tuple[ExposureStatus, str]:
    if not record.exposure_conditions:
        return ExposureStatus.UNKNOWN, "Для этой CVE требуется ручная проверка предпосылок эксплуатации."
    facts: dict[str, object] = {
        "vm.guest_agent_configured": (
            request.vm.guest_inspection.guest_agent_configured
            if request.vm.guest_inspection is not None else None
        ),
        "vm.display_protocols": request.vm.display_protocols,
        "vm.virtual_device_models": (
            [item.model for item in request.vm.virtual_devices]
            if request.vm.device_inventory_complete else None
        ),
    }
    for condition in record.exposure_conditions:
        observed = facts.get(condition.fact)
        if observed is None:
            return (
                ExposureStatus.UNKNOWN,
                f"Нет данных для условия: {condition.description}",
            )
        if condition.operator is ExposureOperator.EQUALS:
            matched = observed == condition.expected
        elif condition.operator is ExposureOperator.CONTAINS:
            matched = condition.expected in observed
        elif condition.operator is ExposureOperator.ANY_CONTAINS:
            token = str(condition.expected).casefold()
            matched = any(token in str(item).casefold() for item in observed)
        else:  # pragma: no cover - Pydantic rejects unknown operators.
            matched = False
        if not matched:
            return (
                ExposureStatus.NOT_EXPOSED,
                f"Предпосылка не обнаружена: {condition.description}",
            )
    descriptions = "; ".join(item.description for item in record.exposure_conditions)
    return ExposureStatus.EXPOSED, f"Обнаружены предпосылки эксплуатации: {descriptions}"


class VulnerabilityStatusRule(CompatibilityRule):
    target_status: VulnerabilityStatus

    def __init__(self, catalog: VulnerabilityCatalog) -> None:
        self.catalog = catalog

    def evaluate(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        return self.evaluate_assessments(assess_request_vulnerabilities(self.catalog, request))

    def evaluate_assessments(
        self,
        assessments: list[VulnerabilityAssessment],
    ) -> list[CompatibilityIssue]:
        findings: list[CompatibilityIssue] = []
        for assessment in assessments:
            if not self.matches(assessment):
                continue
            findings.append(self._finding(assessment))
        return findings

    def matches(self, assessment: VulnerabilityAssessment) -> bool:
        return assessment.status is self.target_status

    def _finding(self, assessment: VulnerabilityAssessment) -> CompatibilityIssue:
        raise NotImplementedError


class ConfirmedVulnerabilityRule(VulnerabilityStatusRule):
    id = "SEC-14"
    target_status = VulnerabilityStatus.VULNERABLE

    def matches(self, assessment: VulnerabilityAssessment) -> bool:
        return (
            assessment.status is self.target_status
            and assessment.exposure_status is not ExposureStatus.NOT_EXPOSED
        )

    def _finding(self, assessment: VulnerabilityAssessment) -> CompatibilityIssue:
        return CompatibilityIssue(
            rule_id=self.id,
            category="SECURITY",
            severity=Severity.CRITICAL,
            message=(
                f"Для {assessment.host_role}-узла подтверждена {assessment.vulnerability_id} "
                f"в компоненте {assessment.component.value}: {assessment.title}. "
                f"{assessment.exposure_reason}"
            ),
            remediation=assessment.remediation,
            evidence=[evidence(
                f"{assessment.host_role}.{assessment.component.value}.vulnerabilities."
                f"{assessment.vulnerability_id}",
                assessment.status.value,
                VulnerabilityStatus.NOT_VULNERABLE.value,
                "vulnerability_status",
                EvidenceOutcome.MISMATCH,
            )],
        )


class LatentVulnerabilityRule(VulnerabilityStatusRule):
    id = "SEC-16"
    target_status = VulnerabilityStatus.VULNERABLE

    def matches(self, assessment: VulnerabilityAssessment) -> bool:
        return (
            assessment.status is self.target_status
            and assessment.exposure_status is ExposureStatus.NOT_EXPOSED
        )

    def _finding(self, assessment: VulnerabilityAssessment) -> CompatibilityIssue:
        return CompatibilityIssue(
            rule_id=self.id,
            category="SECURITY",
            severity=Severity.SIGNIFICANT,
            message=(
                f"На {assessment.host_role}-узле подтверждена {assessment.vulnerability_id}, "
                f"но текущая конфигурация ВМ не содержит проверяемую предпосылку эксплуатации. "
                f"{assessment.exposure_reason}"
            ),
            remediation=assessment.remediation,
            evidence=[
                evidence(
                    f"{assessment.host_role}.{assessment.component.value}.vulnerabilities."
                    f"{assessment.vulnerability_id}",
                    assessment.status.value,
                    VulnerabilityStatus.NOT_VULNERABLE.value,
                    "vulnerability_status",
                    EvidenceOutcome.MISMATCH,
                ),
                evidence(
                    f"{assessment.host_role}.{assessment.component.value}.exposure."
                    f"{assessment.vulnerability_id}",
                    assessment.exposure_status.value,
                    ExposureStatus.NOT_EXPOSED.value,
                    "exposure_status",
                    EvidenceOutcome.OBSERVED,
                ),
            ],
        )


class UnknownUpdateStatusRule(VulnerabilityStatusRule):
    id = "SEC-15"
    target_status = VulnerabilityStatus.UPDATE_STATUS_UNKNOWN

    def _finding(self, assessment: VulnerabilityAssessment) -> CompatibilityIssue:
        return CompatibilityIssue(
            rule_id=self.id,
            category="SECURITY",
            severity=Severity.SIGNIFICANT,
            message=(
                f"Для {assessment.host_role}-узла не подтверждено состояние обновления "
                f"{assessment.component.value} по {assessment.vulnerability_id}."
            ),
            remediation=(
                "Получить статус пакета из бюллетеня поставщика ОС или установить "
                "подтверждённое обновление."
            ),
            evidence=[evidence(
                f"{assessment.host_role}.{assessment.component.value}.vulnerabilities."
                f"{assessment.vulnerability_id}",
                assessment.status.value,
                VulnerabilityStatus.NOT_VULNERABLE.value,
                "vulnerability_status",
                EvidenceOutcome.MISSING,
            )],
        )


class PreMigrationAnalyzer:
    def __init__(
        self,
        rules: Iterable[CompatibilityRule],
        threat_catalog: ThreatCatalog | None = None,
        security_profile: SecurityProfile | None = None,
        vulnerability_catalog: VulnerabilityCatalog | None = None,
    ) -> None:
        self.rules = tuple(rules)
        self.threat_catalog = threat_catalog
        self.security_profile = security_profile
        self.vulnerability_catalog = vulnerability_catalog

    @classmethod
    def default(
        cls,
        secure_mode: bool = False,
        security_profile: SecurityProfile | None = None,
    ) -> PreMigrationAnalyzer:
        project_root = Path(__file__).resolve().parents[2]
        profile = security_profile or load_security_profile(
            project_root / "config" / "security_profiles" / "standard.yaml"
        )
        thresholds = profile.thresholds
        vulnerability_catalog = load_vulnerability_catalog(
            project_root / "config" / "vulnerability_catalog.json"
        )
        enabled_rules = set(profile.enabled_rules)
        if secure_mode:
            enabled_rules.add("BR-00")
        all_rules: list[CompatibilityRule] = [
            DataCompletenessRule(),
            CPUFeatureRule(),
            NXRule(),
            AESRule(),
            ArchitectureRule(),
            MemoryRule(thresholds.memory_headroom_percent),
            VcpuRule(),
            HypervisorRule(),
            ConfigurationVersionRule(project_root / "config" / "compatibility_matrix.json"),
            VirtualDeviceRule(),
            NetworkRule(),
            CPUBaselineRule(),
            StorageCapacityRule(thresholds.storage_headroom_percent),
            SecureBootRule(),
            VirtualTPMRule(),
            IOMMURule(),
            PassthroughRule(),
            ConnectionSecurityRule(
                allowed_transports=thresholds.allowed_connection_transports,
                require_read_only_evidence=thresholds.require_read_only_evidence,
                require_transport_evidence=thresholds.require_transport_evidence,
                required_trust_level=thresholds.required_trust_level,
            ),
            EncryptedTransportRule(thresholds.require_transport_evidence),
            PeerIdentityRule(thresholds.require_peer_identity_evidence),
            ManagementAccessRule(thresholds.require_management_restriction_evidence),
            HypervisorVersionRule(
                thresholds.minimum_qemu_version,
                thresholds.minimum_libvirt_version,
                require_evidence=thresholds.require_version_evidence,
            ),
            MigrationNetworkIsolationRule(thresholds.require_network_isolation_evidence),
            ConfigurationDriftRule(),
            RuntimeIntegrityRule(thresholds.require_integrity_evidence),
            GuestOSInspectionRule(thresholds.require_guest_inspection),
            ConfirmedVulnerabilityRule(vulnerability_catalog),
            UnknownUpdateStatusRule(vulnerability_catalog),
            LatentVulnerabilityRule(vulnerability_catalog),
        ]
        return cls(
            [rule for rule in all_rules if rule.id in enabled_rules],
            threat_catalog=load_threat_catalog(project_root / "config" / "threat_catalog.yaml"),
            security_profile=profile,
            vulnerability_catalog=vulnerability_catalog,
        )

    def analyze(self, request: MigrationCheckRequest) -> list[CompatibilityIssue]:
        issues, _ = self.analyze_with_vulnerabilities(request)
        return issues

    def analyze_with_vulnerabilities(
        self,
        request: MigrationCheckRequest,
    ) -> tuple[list[CompatibilityIssue], list[VulnerabilityAssessment]]:
        vulnerability_assessments = (
            assess_request_vulnerabilities(self.vulnerability_catalog, request)
            if self.vulnerability_catalog is not None else []
        )
        issues: list[CompatibilityIssue] = []
        for rule in self.rules:
            if isinstance(rule, VulnerabilityStatusRule):
                issues.extend(rule.evaluate_assessments(vulnerability_assessments))
            else:
                issues.extend(rule.evaluate(request))
        if self.threat_catalog is not None:
            for finding in issues:
                finding.threat_ids = [
                    threat.id
                    for threat in self.threat_catalog.threats
                    if finding.rule_id in threat.related_rules
                ]
        if self.security_profile is not None:
            for finding in issues:
                override = self.security_profile.severity_overrides.get(finding.rule_id)
                if override is not None:
                    finding.severity = override
        return issues, vulnerability_assessments
