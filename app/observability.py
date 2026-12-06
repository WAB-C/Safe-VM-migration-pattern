from __future__ import annotations

import logging
import os
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from fastapi import FastAPI, Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Gauge, Histogram, generate_latest


class Observability:
    """Application metrics with a per-app registry (safe for tests and reloads)."""

    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.http_requests = Counter(
            "http_requests_total", "HTTP requests", ["method", "route", "status"], registry=self.registry
        )
        self.http_duration = Histogram(
            "http_request_duration_seconds", "HTTP request duration", ["method", "route"], registry=self.registry
        )
        self.inspection_requests = Counter("inspection_requests_total", "Started inspections", registry=self.registry)
        self.inspection_duration = Histogram(
            "inspection_duration_seconds", "Full inspection duration", registry=self.registry
        )
        self.collection_errors = Counter(
            "collection_errors_total", "Inspection collection errors", registry=self.registry
        )
        self.data_unavailable = Counter(
            "data_unavailable_total", "Inspections with unavailable data", registry=self.registry
        )
        self.decisions = Counter(
            "assessment_decisions_total", "Assessment decisions", ["decision"], registry=self.registry
        )
        self.assessment_statuses = Counter(
            "assessment_status_total", "Inspection outcomes by assessment status", ["status"], registry=self.registry
        )
        self.risk_levels = Counter(
            "assessment_risk_levels_total",
            "Assessment risk levels by scope",
            ["scope", "level"],
            registry=self.registry,
        )
        self.data_gaps = Counter(
            "inspection_data_gaps_total",
            "Unavailable inventory fields detected during inspection",
            ["field"],
            registry=self.registry,
        )
        self.stage_duration = Histogram(
            "inspection_stage_duration_seconds",
            "Duration of individual inspection stages",
            ["stage"],
            registry=self.registry,
        )
        self.security_findings = Counter(
            "security_findings_total", "Security rule findings", ["rule_id", "severity"], registry=self.registry
        )
        self.vulnerability_assessments = Counter(
            "virtualization_vulnerability_results_total",
            "Virtualization component vulnerability applicability results",
            ["host_role", "component", "status"],
            registry=self.registry,
        )
        self.vulnerability_exposure = Counter(
            "virtualization_vulnerability_exposure_total",
            "Observed attack-surface prerequisites for catalogued vulnerabilities",
            ["host_role", "component", "vulnerability_id", "exposure"],
            registry=self.registry,
        )
        self.exploitable_vulnerabilities = Counter(
            "exploitable_virtualization_vulnerabilities_total",
            "Confirmed vulnerable packages with an observed attack-surface prerequisite",
            ["host_role", "component", "vulnerability_id"],
            registry=self.registry,
        )
        self.threat_assessments = Counter(
            "threat_assessment_results_total",
            "Assessment results for catalogued migration threats",
            ["threat_id", "status"],
            registry=self.registry,
        )
        self.threat_findings = Counter(
            "threat_findings_total",
            "Threat findings by catalog identifier and maximum severity",
            ["threat_id", "severity"],
            registry=self.registry,
        )
        self.threat_risk_score = Gauge(
            "threat_risk_score",
            "Latest calculated risk score for each migration threat",
            ["threat_id"],
            registry=self.registry,
        )
        self.threat_evidence_completeness = Gauge(
            "threat_evidence_completeness_percent",
            "Latest evidence completeness for each migration threat",
            ["threat_id"],
            registry=self.registry,
        )
        self.threat_rule_coverage = Gauge(
            "threat_rule_coverage_percent",
            "Latest enabled-rule coverage for each migration threat",
            ["threat_id"],
            registry=self.registry,
        )
        self.threat_catalog_coverage = Gauge(
            "threat_catalog_coverage_percent",
            "Latest average rule coverage for in-scope migration threats",
            registry=self.registry,
        )
        self.assessment_evidence_completeness = Gauge(
            "assessment_evidence_completeness_percent",
            "Latest average evidence completeness for in-scope migration threats",
            registry=self.registry,
        )
        self.configuration_drift_detected = Gauge(
            "configuration_drift_detected",
            "Whether the latest assessment detected configuration drift",
            registry=self.registry,
        )
        self.configuration_drift_events = Counter(
            "configuration_drift_events_total",
            "Detected configuration drift events by severity",
            ["severity"],
            registry=self.registry,
        )
        self.guest_inspection_results = Counter(
            "guest_inspection_results_total",
            "Limited guest OS inspection results",
            ["status"],
            registry=self.registry,
        )
        self.snapshot_write_errors = Counter(
            "inspection_snapshot_write_errors_total", "Snapshot persistence errors", registry=self.registry
        )
        self.libvirt_connections = Counter(
            "libvirt_connection_attempts_total",
            "Read-only libvirt connection attempts",
            ["role", "transport", "result"],
            registry=self.registry,
        )
        self.libvirt_connection_duration = Histogram(
            "libvirt_connection_duration_seconds",
            "Time required to establish a read-only libvirt connection",
            ["role", "transport"],
            registry=self.registry,
        )
        self.audit_chain_valid = Gauge("audit_chain_valid", "Last audit verification result", registry=self.registry)
        self.audit_hmac_enabled = Gauge(
            "audit_hmac_enabled", "Audit records use keyed HMAC-SHA256 integrity", registry=self.registry
        )
        self.security_config_integrity = Gauge(
            "security_config_integrity", "Protected security configuration passed integrity checks",
            registry=self.registry,
        )

    def payload(self) -> Response:
        return Response(generate_latest(self.registry), media_type=CONTENT_TYPE_LATEST)


def install_http_metrics(app: FastAPI, metrics: Observability) -> None:
    @app.middleware("http")
    async def metrics_middleware(request: Request, call_next: Any) -> Response:
        started = time.perf_counter()
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            return response
        finally:
            route = request.scope.get("route")
            route_path = getattr(route, "path", request.url.path)
            metrics.http_requests.labels(request.method, route_path, str(status)).inc()
            metrics.http_duration.labels(request.method, route_path).observe(time.perf_counter() - started)


def configure_tracing(app: FastAPI) -> None:
    endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
    if not endpoint:
        return
    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        provider = TracerProvider(resource=Resource.create({"service.name": "safe-vm-analysis"}))
        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=f"{endpoint.rstrip('/')}/v1/traces")))
        trace.set_tracer_provider(provider)
        FastAPIInstrumentor.instrument_app(app, tracer_provider=provider)
    except Exception:
        logging.getLogger(__name__).exception("OpenTelemetry initialization failed")


@contextmanager
def trace_stage(name: str, attributes: dict[str, str | int | float | bool] | None = None) -> Iterator[Any]:
    """Create a child span when OpenTelemetry is installed, otherwise remain a no-op."""
    try:
        from opentelemetry import trace
    except ImportError:
        yield None
        return
    tracer = trace.get_tracer("safe-vm-analysis.inspection")
    with tracer.start_as_current_span(name, attributes=attributes or {}) as span:
        yield span
