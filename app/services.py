from __future__ import annotations

import time
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.analyzer import PolicyEngine, PreMigrationAnalyzer, RiskEngine
from app.audit import AuditLogger
from app.collectors import (
    Collector,
    CollectorError,
    HostRegistry,
    LibvirtCollector,
    LibvirtGuestInspector,
    RegisteredHost,
)
from app.models.environment import HostInfo
from app.models.migration import (
    AssessmentSecurityContext,
    CollectedCompatibilityRequest,
    GuestInspectionInfo,
    GuestInspectionStatus,
    MigrationCheckRequest,
)
from app.models.result import AssessmentStatus, CompatibilityResult, Decision, EvidenceOutcome
from app.observability import Observability
from app.security import (
    Ed25519SignatureService,
    build_threat_assessments,
    configuration_digest,
    load_security_inventory,
    load_signature_service,
    verify_ssh_host_fingerprint,
)


@dataclass(frozen=True)
class CollectionOutcome:
    request: MigrationCheckRequest
    data_gaps: list[str]


class CompatibilityService:
    def __init__(
        self,
        analyzer: PreMigrationAnalyzer,
        risk_engine: RiskEngine,
        policy_engine: PolicyEngine,
        audit_logger: AuditLogger,
        metrics: Observability | None = None,
        security_context_provider: Callable[[], AssessmentSecurityContext] | None = None,
        signatures: Ed25519SignatureService | None = None,
    ) -> None:
        self.analyzer = analyzer
        self.risk_engine = risk_engine
        self.policy_engine = policy_engine
        self.audit_logger = audit_logger
        self.metrics = metrics
        self.security_context_provider = security_context_provider
        self.signatures = signatures

    def check(
        self,
        request: MigrationCheckRequest,
        source_type: str = "json",
        status: AssessmentStatus = AssessmentStatus.COMPLETE,
        data_gaps: list[str] | None = None,
    ) -> CompatibilityResult:
        correlation_id = str(uuid4())
        digest = configuration_digest(request)
        updates: dict[str, object] = {"current_configuration_digest": digest}
        if self.security_context_provider is not None:
            updates["security_context"] = self.security_context_provider()
        request = request.model_copy(update=updates)
        if hasattr(self.analyzer, "analyze_with_vulnerabilities"):
            issues, vulnerability_assessments = self.analyzer.analyze_with_vulnerabilities(request)
        else:
            issues = self.analyzer.analyze(request)
            vulnerability_assessments = []
        observed_at = datetime.now(timezone.utc)
        for finding in issues:
            for item in finding.evidence:
                item.collection_source = self._evidence_source(item.field_path, source_type)
                item.observed_at = observed_at
        effective_gaps = list(data_gaps or [])
        effective_gaps.extend(
            item.field_path
            for finding in issues
            for item in finding.evidence
            if item.outcome is EvidenceOutcome.MISSING and item.field_path not in effective_gaps
        )
        effective_status = (
            AssessmentStatus.DATA_UNAVAILABLE
            if status is AssessmentStatus.COMPLETE and effective_gaps else status
        )
        security_findings = [item for item in issues if item.rule_id.startswith("SEC-")]
        technical_issues = [item for item in issues if not item.rule_id.startswith("SEC-")]
        controls = (
            request.destination.verified_controls
            if source_type in {"libvirt", "libvirt-inspection"} else set()
        )
        technical_assessment = self.risk_engine.assess(technical_issues, controls)
        security_assessment = self.risk_engine.assess(security_findings, controls)
        overall_assessment = self.risk_engine.assess(issues, controls)
        technical_risk = technical_assessment.level
        security_risk = security_assessment.level
        technical_decision = self.policy_engine.decide(technical_risk)
        security_decision = self.policy_engine.decide(security_risk)
        overall_decision = self.policy_engine.decide(overall_assessment.level)
        component_decisions = {technical_decision, security_decision, overall_decision}
        decision = Decision.BLOCK if Decision.BLOCK in component_decisions else (
            Decision.ALLOW_WITH_WARNING
            if Decision.ALLOW_WITH_WARNING in component_decisions
            else Decision.ALLOW
        )
        overall_risk = overall_assessment.level
        threat_assessments = (
            build_threat_assessments(
                self.analyzer.threat_catalog,
                issues,
                {rule.id for rule in self.analyzer.rules},
            )
            if self.analyzer.threat_catalog is not None
            else []
        )
        result = CompatibilityResult(
            migration_id=request.migration_id,
            correlation_id=correlation_id,
            rule_set_version=(
                f"kvm-mvp-2:{self.analyzer.security_profile.id}:"
                f"{self.analyzer.security_profile.version}"
                if self.analyzer.security_profile is not None else "kvm-mvp-2:custom"
            ),
            security_profile_id=(
                self.analyzer.security_profile.id if self.analyzer.security_profile is not None else None
            ),
            security_profile_version=(
                self.analyzer.security_profile.version if self.analyzer.security_profile is not None else None
            ),
            threat_catalog_version=(
                self.analyzer.threat_catalog.version if self.analyzer.threat_catalog is not None else None
            ),
            vulnerability_catalog_version=(
                getattr(self.analyzer, "vulnerability_catalog", None).version
                if getattr(self.analyzer, "vulnerability_catalog", None) is not None else None
            ),
            configuration_digest=digest,
            compatibility=decision is not Decision.BLOCK,
            risk_level=overall_risk,
            technical_risk=technical_risk,
            security_risk=security_risk,
            risk_score=overall_assessment.score,
            technical_risk_score=technical_assessment.score,
            security_risk_score=security_assessment.score,
            security_decision=security_decision,
            decision=decision,
            issues=issues,
            technical_issues=technical_issues,
            security_findings=security_findings,
            threat_assessments=threat_assessments,
            vulnerability_assessments=vulnerability_assessments,
            status=effective_status,
            data_gaps=effective_gaps,
        )
        if self.signatures is not None and self.signatures.signing_enabled:
            result.signature = self.signatures.sign(result.model_dump(mode="json"))
        self.audit_logger.write(request, result, source_type=source_type)
        if self.metrics:
            if result.status is AssessmentStatus.DATA_UNAVAILABLE:
                self.metrics.data_unavailable.inc()
            self.metrics.assessment_statuses.labels(result.status.value).inc()
            self.metrics.decisions.labels(result.decision.value).inc()
            self.metrics.risk_levels.labels("overall", result.risk_level.value).inc()
            self.metrics.risk_levels.labels("technical", result.technical_risk.value).inc()
            self.metrics.risk_levels.labels("security", result.security_risk.value).inc()
            for gap in result.data_gaps:
                self.metrics.data_gaps.labels(gap).inc()
            for finding in result.security_findings:
                self.metrics.security_findings.labels(finding.rule_id, finding.severity.value).inc()
            for assessment in result.threat_assessments:
                self.metrics.threat_assessments.labels(
                    assessment.threat_id, assessment.status.value
                ).inc()
                self.metrics.threat_risk_score.labels(assessment.threat_id).set(
                    assessment.max_risk_score
                )
                self.metrics.threat_evidence_completeness.labels(
                    assessment.threat_id
                ).set(assessment.evidence_completeness_percent)
                self.metrics.threat_rule_coverage.labels(assessment.threat_id).set(
                    assessment.rule_coverage_percent
                )
                if assessment.max_severity is not None:
                    self.metrics.threat_findings.labels(
                        assessment.threat_id, assessment.max_severity.value
                    ).inc()
            for assessment in result.vulnerability_assessments:
                self.metrics.vulnerability_assessments.labels(
                    assessment.host_role or "unknown",
                    assessment.component.value,
                    assessment.status.value,
                ).inc()
                self.metrics.vulnerability_exposure.labels(
                    assessment.host_role or "unknown",
                    assessment.component.value,
                    assessment.vulnerability_id,
                    assessment.exposure_status.value,
                ).inc()
                if (
                    assessment.status.value == "VULNERABLE"
                    and assessment.exposure_status.value == "EXPOSED"
                ):
                    self.metrics.exploitable_vulnerabilities.labels(
                        assessment.host_role or "unknown",
                        assessment.component.value,
                        assessment.vulnerability_id,
                    ).inc()
            in_scope = [
                item
                for item in result.threat_assessments
                if item.status.value != "OUT_OF_SCOPE"
            ]
            if in_scope:
                self.metrics.threat_catalog_coverage.set(
                    sum(item.rule_coverage_percent for item in in_scope) / len(in_scope)
                )
                self.metrics.assessment_evidence_completeness.set(
                    sum(item.evidence_completeness_percent for item in in_scope)
                    / len(in_scope)
                )
            drift_finding = next(
                (item for item in result.security_findings if item.rule_id == "SEC-11"),
                None,
            )
            self.metrics.configuration_drift_detected.set(1 if drift_finding else 0)
            if drift_finding is not None:
                self.metrics.configuration_drift_events.labels(
                    drift_finding.severity.value
                ).inc()
        return result

    @staticmethod
    def _evidence_source(field_path: str, default: str) -> str:
        if field_path in {
            "destination.trust_level",
            "destination.management_access_restricted",
            "destination.migration_network_isolated",
        } and default in {"libvirt", "libvirt-inspection"}:
            return "host-registry"
        if field_path == "destination.peer_identity_verified":
            return "known-hosts"
        if field_path.startswith("migration_transport"):
            return "request-declaration"
        if field_path.startswith("security_context."):
            return "runtime-integrity"
        if field_path == "current_configuration_digest":
            return "configuration-baseline"
        if ".vulnerabilities." in field_path:
            return "host-registry-and-vendor-advisory"
        return default


class CollectionService:
    """Collect both sides of a migration and build the canonical request."""

    def __init__(
        self,
        registry: HostRegistry,
        collector_factory: Callable[[str], AbstractContextManager[Collector]] = LibvirtCollector,
        guest_inspector_factory: Callable[[str], AbstractContextManager] = LibvirtGuestInspector,
        metrics: Observability | None = None,
    ) -> None:
        self.registry = registry
        self.collector_factory = collector_factory
        self.guest_inspector_factory = guest_inspector_factory
        self.metrics = metrics

    def collect(self, request: CollectedCompatibilityRequest) -> MigrationCheckRequest:
        return self.collect_with_metadata(request).request

    def collect_with_metadata(self, request: CollectedCompatibilityRequest) -> CollectionOutcome:
        try:
            source_uri = self.registry.uri_for(request.source_host_id)
            destination_uri = self.registry.uri_for(request.destination_host_id)
            source_registration = self.registry.host_for(request.source_host_id)
            destination_registration = self.registry.host_for(request.destination_host_id)
        except (KeyError, ValueError) as exc:
            raise CollectorError("Source or destination host is not registered") from exc

        try:
            with self._open_collector(source_uri, "source") as source_collector:
                with self._observe_stage("source_inventory"):
                    source_host = source_collector.collect_host()
                with self._observe_stage("vm_inventory"):
                    vm = source_collector.collect_vm(request.vm_ref)
                if source_registration.guest_inspection_uri:
                    with self._observe_stage("guest_os_inspection"):
                        try:
                            with self.guest_inspector_factory(
                                source_registration.guest_inspection_uri
                            ) as guest_inspector:
                                vm.guest_inspection = guest_inspector.inspect(request.vm_ref)
                        except Exception:
                            vm.guest_inspection = GuestInspectionInfo(
                                status=GuestInspectionStatus.UNAVAILABLE,
                                guest_agent_configured=(
                                    vm.guest_inspection.guest_agent_configured
                                    if vm.guest_inspection is not None else False
                                ),
                                reason="Отдельное подключение анализа гостевой ОС недоступно.",
                            )
                if self.metrics and vm.guest_inspection is not None:
                    self.metrics.guest_inspection_results.labels(
                        vm.guest_inspection.status.value
                    ).inc()
            with self._open_collector(destination_uri, "destination") as destination_collector:
                with self._observe_stage("destination_inventory"):
                    destination_host = destination_collector.collect_host()
        except CollectorError:
            raise
        except Exception as exc:
            raise CollectorError("Unable to collect source or destination libvirt data") from exc

        source_host.trust_level = source_registration.trust_level
        destination_host.trust_level = destination_registration.trust_level
        source_host.management_access_restricted = source_registration.management_access_restricted
        destination_host.management_access_restricted = destination_registration.management_access_restricted
        source_host.migration_network_isolated = source_registration.migration_network_isolated
        destination_host.migration_network_isolated = destination_registration.migration_network_isolated
        source_host.verified_controls = source_registration.verified_controls
        destination_host.verified_controls = destination_registration.verified_controls
        for host, registration in (
            (source_host, source_registration),
            (destination_host, destination_registration),
        ):
            self._apply_security_inventory(host, registration)
        if source_registration.fingerprint:
            source_host.peer_identity_verified = verify_ssh_host_fingerprint(
                source_registration.uri, source_registration.fingerprint
            )
        if destination_registration.fingerprint:
            destination_host.peer_identity_verified = verify_ssh_host_fingerprint(
                destination_registration.uri, destination_registration.fingerprint
            )
        canonical = MigrationCheckRequest(
            migration_id=request.migration_id,
            vm=vm,
            source=source_host,
            destination=destination_host,
            migration_transport=request.migration_transport,
            migration_transport_encrypted=request.migration_transport_encrypted,
            approved_configuration_digest=request.approved_configuration_digest,
        )
        gaps: list[str] = []
        if canonical.destination.cpu is None:
            gaps.append("destination.cpu")
        if canonical.destination.memory_mb is None:
            gaps.append("destination.memory_mb")
        if canonical.destination.cpu is not None and canonical.destination.cpu.logical_count is None:
            gaps.append("destination.cpu.logical_count")
        if canonical.vm.networks and not canonical.destination.networks:
            gaps.append("destination.networks")
        if canonical.vm.virtual_devices and not canonical.destination.supported_device_models:
            gaps.append("destination.supported_device_models")
        if canonical.vm.disks and not canonical.destination.storage_pools:
            gaps.append("destination.storage_pools")
        return CollectionOutcome(request=canonical, data_gaps=gaps)

    @staticmethod
    def _apply_security_inventory(host: HostInfo, registration: RegisteredHost) -> None:
        host.distribution = registration.distribution
        host.distribution_release = registration.distribution_release
        host.qemu_package_version = registration.qemu_package_version
        host.libvirt_package_version = registration.libvirt_package_version
        host.qemu_vendor_statuses = registration.qemu_vendor_statuses
        host.libvirt_vendor_statuses = registration.libvirt_vendor_statuses
        host.security_inventory_source = "host-registry"
        if registration.security_inventory_path is None:
            return
        try:
            verifier = (
                load_signature_service(
                    None,
                    registration.security_inventory_public_key_file,
                    required=True,
                )
                if registration.security_inventory_public_key_file is not None else None
            )
            if verifier is not None and verifier.key_id != registration.security_inventory_key_id:
                raise ValueError("Host security inventory public key does not match the trusted key id")
            inventory = load_security_inventory(
                registration.security_inventory_path,
                signature_service=verifier,
                require_signature=verifier is not None,
                max_age=timedelta(hours=registration.security_inventory_max_age_hours),
            )
        except Exception as exc:
            raise CollectorError(
                f"Unable to verify security inventory for host {registration.id}: {exc}"
            ) from exc
        expected_hostname = registration.expected_inventory_hostname
        if expected_hostname is not None and inventory.hostname.casefold() != expected_hostname.casefold():
            raise CollectorError(
                f"Security inventory hostname mismatch for host {registration.id}"
            )
        host.distribution = inventory.distribution
        host.distribution_release = inventory.distribution_release
        host.qemu_package_version = inventory.qemu_package.version if inventory.qemu_package else None
        host.libvirt_package_version = (
            inventory.libvirt_package.version if inventory.libvirt_package else None
        )
        host.qemu_vendor_statuses = inventory.qemu_vendor_statuses
        host.libvirt_vendor_statuses = inventory.libvirt_vendor_statuses
        host.security_inventory_collected_at = inventory.collected_at
        host.security_inventory_signature_valid = True if verifier is not None else None
        host.security_inventory_source = str(registration.security_inventory_path)

    @contextmanager
    def _open_collector(self, uri: str, role: str) -> Iterator[Collector]:
        """Measure connection establishment without treating later collection errors as connection failures."""
        transport = self._transport_for_uri(uri)
        started = time.perf_counter()
        opened = False
        try:
            with self.collector_factory(uri) as collector:
                opened = True
                if self.metrics:
                    self.metrics.libvirt_connections.labels(role, transport, "success").inc()
                    duration = time.perf_counter() - started
                    self.metrics.libvirt_connection_duration.labels(role, transport).observe(duration)
                    self.metrics.stage_duration.labels(f"{role}_connection").observe(duration)
                yield collector
        except Exception:
            if not opened and self.metrics:
                self.metrics.libvirt_connections.labels(role, transport, "error").inc()
                duration = time.perf_counter() - started
                self.metrics.libvirt_connection_duration.labels(role, transport).observe(duration)
                self.metrics.stage_duration.labels(f"{role}_connection").observe(duration)
            raise

    @contextmanager
    def _observe_stage(self, stage: str) -> Iterator[None]:
        started = time.perf_counter()
        try:
            yield
        finally:
            if self.metrics:
                self.metrics.stage_duration.labels(stage).observe(time.perf_counter() - started)

    @staticmethod
    def _transport_for_uri(uri: str) -> str:
        if uri.startswith("qemu+ssh://"):
            return "ssh"
        if uri.startswith("qemu+tls://"):
            return "tls"
        if uri.startswith("qemu+tcp://"):
            return "tcp"
        if uri.startswith("qemu://"):
            return "local"
        return "unknown"
