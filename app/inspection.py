from __future__ import annotations

import html
import json
import logging
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.baselines import BaselineManager
from app.history import HistoryStore, NullHistoryStore
from app.models.migration import CollectedCompatibilityRequest
from app.models.result import AssessmentStatus
from app.observability import Observability, trace_stage
from app.security import Ed25519SignatureService
from app.services import CollectionService, CompatibilityService

LOGGER = logging.getLogger("uvicorn.error")


class InspectionSnapshotStore:
    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.directory.mkdir(parents=True, exist_ok=True)

    def save(self, inspection_id: str, payload: dict[str, Any]) -> Path:
        path = self.directory / f"{inspection_id}.json"
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
        return path

    def load(self, inspection_id: str) -> dict[str, Any]:
        path = self.directory / f"{inspection_id}.json"
        if not path.exists():
            raise FileNotFoundError(inspection_id)
        return json.loads(path.read_text(encoding="utf-8"))


class InspectionService:
    def __init__(
        self,
        collection: CollectionService,
        compatibility: CompatibilityService,
        store: InspectionSnapshotStore,
        metrics: Observability | None = None,
        history: HistoryStore | None = None,
        baselines: BaselineManager | None = None,
        signatures: Ed25519SignatureService | None = None,
    ):
        self.collection = collection
        self.compatibility = compatibility
        self.store = store
        self.metrics = metrics
        self.history = history or NullHistoryStore()
        self.baselines = baselines
        self.signatures = signatures

    def run(self, request: CollectedCompatibilityRequest) -> dict[str, Any]:
        started = time.perf_counter()
        effective_request = request
        selected_baseline = None
        if self.baselines is not None:
            effective_request, selected_baseline = self.baselines.apply_active(request)
        trace_attributes = {
            "inspection.id": request.migration_id,
            "inspection.vm_ref": request.vm_ref,
            "inspection.source_host_id": request.source_host_id,
            "inspection.destination_host_id": request.destination_host_id,
        }
        LOGGER.info(
            "inspection_started inspection_id=%s vm_ref=%s source_host_id=%s destination_host_id=%s",
            request.migration_id,
            request.vm_ref,
            request.source_host_id,
            request.destination_host_id,
        )
        if self.metrics:
            self.metrics.inspection_requests.inc()
        inspected_at = datetime.now(timezone.utc).isoformat()
        try:
            stage_started = time.perf_counter()
            try:
                with trace_stage("inspection.inventory_collection", trace_attributes):
                    outcome = self.collection.collect_with_metadata(effective_request)
            finally:
                if self.metrics:
                    self.metrics.stage_duration.labels("inventory_collection").observe(
                        time.perf_counter() - stage_started
                    )
            stage_started = time.perf_counter()
            try:
                with trace_stage("inspection.compatibility_assessment", trace_attributes) as assessment_span:
                    result = self.compatibility.check(
                        outcome.request,
                        source_type="libvirt-inspection",
                        status=AssessmentStatus.DATA_UNAVAILABLE if outcome.data_gaps else AssessmentStatus.COMPLETE,
                        data_gaps=outcome.data_gaps,
                    )
                    if assessment_span is not None:
                        assessment_span.set_attribute("inspection.status", result.status.value)
                        assessment_span.set_attribute("inspection.decision", result.decision.value)
            finally:
                if self.metrics:
                    self.metrics.stage_duration.labels("compatibility_assessment").observe(
                        time.perf_counter() - stage_started
                    )
            payload = {
                "inspection_id": request.migration_id,
                "inspected_at": inspected_at,
                "status": result.status.value,
                "inspection_request": effective_request.model_dump(mode="json"),
                "selected_baseline": (
                    selected_baseline.model_dump(mode="json") if selected_baseline is not None else None
                ),
                "request": outcome.request.model_dump(mode="json"),
                "result": result.model_dump(mode="json"),
            }
        except Exception as exc:
            payload = {
                "inspection_id": request.migration_id,
                "inspected_at": inspected_at,
                "status": AssessmentStatus.COLLECTION_ERROR.value,
                "error": str(exc),
                "inspection_request": effective_request.model_dump(mode="json"),
                "selected_baseline": (
                    selected_baseline.model_dump(mode="json") if selected_baseline is not None else None
                ),
                "request": effective_request.model_dump(mode="json"),
            }
            if self.metrics:
                self.metrics.collection_errors.inc()
                self.metrics.assessment_statuses.labels(AssessmentStatus.COLLECTION_ERROR.value).inc()
            LOGGER.exception("inspection_failed inspection_id=%s", request.migration_id)
        if self.signatures is not None and self.signatures.signing_enabled:
            payload["signature"] = self.signatures.sign(payload).model_dump(mode="json")
        stage_started = time.perf_counter()
        try:
            with trace_stage("inspection.snapshot_persistence", trace_attributes):
                self.store.save(request.migration_id, payload)
        except Exception:
            if self.metrics:
                self.metrics.snapshot_write_errors.inc()
            raise
        finally:
            if self.metrics:
                self.metrics.stage_duration.labels("snapshot_persistence").observe(
                    time.perf_counter() - stage_started
                )
        stage_started = time.perf_counter()
        try:
            with trace_stage("inspection.history_persistence", trace_attributes):
                self.history.save(payload)
        except Exception:
            LOGGER.exception(
                "inspection_history_write_failed inspection_id=%s", request.migration_id
            )
        finally:
            if self.metrics:
                self.metrics.stage_duration.labels("history_persistence").observe(
                    time.perf_counter() - stage_started
                )
        if self.metrics:
            self.metrics.inspection_duration.observe(time.perf_counter() - started)
        elapsed = time.perf_counter() - started
        if payload["status"] == AssessmentStatus.COLLECTION_ERROR.value:
            LOGGER.warning(
                "inspection_finished inspection_id=%s status=%s duration_seconds=%.3f",
                request.migration_id,
                payload["status"],
                elapsed,
            )
        else:
            result_payload = payload["result"]
            LOGGER.info(
                "inspection_completed inspection_id=%s correlation_id=%s status=%s decision=%s "
                "duration_seconds=%.3f",
                request.migration_id,
                result_payload["correlation_id"],
                payload["status"],
                result_payload["decision"],
                elapsed,
            )
        return payload


def render_html(snapshot: dict[str, Any]) -> str:
    result = snapshot.get("result", {})
    issues = result.get("issues", [])
    threat_assessments = result.get("threat_assessments", [])
    vulnerability_assessments = result.get("vulnerability_assessments", [])
    guest = snapshot.get("request", {}).get("vm", {}).get("guest_inspection") or {}
    request_payload = snapshot.get("request", {})

    def evidence_text(item: dict[str, Any]) -> str:
        evidence_items = item.get("evidence", [])
        if not evidence_items:
            return "—"
        lines = []
        for fact in evidence_items:
            observed = json.dumps(fact.get("observed_value"), ensure_ascii=False)
            expected = json.dumps(fact.get("expected_value"), ensure_ascii=False)
            lines.append(
                f"{fact.get('field_path', '')}: {observed}; "
                f"ожидалось {expected} ({fact.get('comparison', '')})"
            )
        return "; ".join(lines)

    def risk_text(item: dict[str, Any]) -> str:
        risk = item.get("risk") or {}
        if not risk:
            return "—"
        return (
            f"{risk.get('score', 0)}/100; P={risk.get('likelihood', '')}; "
            f"I={risk.get('impact', '')}; {risk.get('confidence', '')}"
        )

    rows = "".join(
        f"<tr><td>{html.escape(str(item.get('rule_id', '')))}</td>"
        f"<td>{html.escape(', '.join(item.get('threat_ids', [])) or '—')}</td>"
        f"<td>{html.escape(str(item.get('severity', '')))}</td>"
        f"<td>{html.escape(risk_text(item))}</td>"
        f"<td>{html.escape(str(item.get('message', '')))}</td>"
        f"<td>{html.escape(evidence_text(item))}</td>"
        f"<td>{html.escape(str(item.get('remediation') or ''))}</td></tr>"
        for item in issues
    )
    title = html.escape(snapshot["inspection_id"])
    status = html.escape(str(snapshot.get("status", "")))
    decision = html.escape(str(result.get("decision", "N/A")))
    risk = html.escape(str(result.get("risk_level", "N/A")))
    technical_risk = html.escape(str(result.get("technical_risk", "N/A")))
    security_risk = html.escape(str(result.get("security_risk", "N/A")))
    overall_score = html.escape(str(result.get("risk_score", "N/A")))
    technical_score = html.escape(str(result.get("technical_risk_score", "N/A")))
    security_score = html.escape(str(result.get("security_risk_score", "N/A")))
    security_decision = html.escape(str(result.get("security_decision", "N/A")))
    profile = html.escape(
        f"{result.get('security_profile_id', 'N/A')} {result.get('security_profile_version', '')}".strip()
    )
    configuration_hash = html.escape(str(result.get("configuration_digest", "N/A")))
    snapshot_signature = snapshot.get("signature") or {}
    signature_state = (
        f"Ed25519, ключ {snapshot_signature.get('key_id')}"
        if snapshot_signature else "отсутствует"
    )
    signature_state = html.escape(signature_state)
    gap_text = html.escape(", ".join(result.get("data_gaps", snapshot.get("data_gaps", []))) or "нет")
    issue_rows = rows or '<tr><td colspan="7">Проблемы не обнаружены</td></tr>'
    threat_rows = "".join(
        f"<tr><td>{html.escape(str(item.get('threat_id', '')))}</td>"
        f"<td>{html.escape(str(item.get('title', '')))}</td>"
        f"<td>{html.escape(str(item.get('coverage', '')))}</td>"
        f"<td>{html.escape(str(item.get('status', '')))}</td>"
        f"<td>{html.escape(str(item.get('exposure_status', 'UNKNOWN')))}</td>"
        f"<td>{html.escape(str(item.get('exposure_reason', '')))}</td>"
        f"<td>{html.escape(', '.join(item.get('triggered_rule_ids', [])) or '—')}</td>"
        f"<td>{html.escape(str(item.get('max_severity') or '—'))}</td>"
        f"<td>{html.escape(str(item.get('max_risk_score', 0)))}</td>"
        f"<td>{html.escape(str(item.get('rule_coverage_percent', 0)))}%</td>"
        f"<td>{html.escape(str(item.get('evidence_completeness_percent', 0)))}%</td>"
        f"<td>{html.escape(str(item.get('conclusion', '')))}</td></tr>"
        for item in threat_assessments
    ) or '<tr><td colspan="10">Матрица угроз не сформирована</td></tr>'
    vulnerability_rows = "".join(
        f"<tr><td>{html.escape(str(item.get('host_role', '—')))}</td>"
        f"<td>{html.escape(str(item.get('component', '')))}</td>"
        f"<td>{html.escape(str(item.get('vulnerability_id', '')))}</td>"
        f"<td>{html.escape(str(item.get('severity', '')))}</td>"
        f"<td>{html.escape(str(item.get('status', '')))}</td>"
        f"<td>{html.escape(str(item.get('observed_upstream_version') or '—'))}</td>"
        f"<td>{html.escape(str(item.get('observed_package_version') or '—'))}</td>"
        f"<td>{html.escape(str(item.get('attack_surface', '')))}</td>"
        f"<td>{html.escape(str(item.get('reason', '')))}</td>"
        f"<td>{html.escape(str(item.get('remediation', '')))}</td>"
        f"<td><a href=\"{html.escape(str(item.get('source_url', '')), quote=True)}\">бюллетень</a></td></tr>"
        for item in vulnerability_assessments
    ) or '<tr><td colspan="13">Оценка уязвимостей не выполнена</td></tr>'
    def host_os_text(host: dict[str, Any]) -> str:
        return f"{host.get('distribution') or '—'} {host.get('distribution_release') or ''}".strip()

    def inventory_signature_text(host: dict[str, Any]) -> str:
        value = host.get("security_inventory_signature_valid")
        return str(value) if value is not None else "—"

    inventory_rows = "".join(
        f"<tr><td>{html.escape(role)}</td>"
        f"<td>{html.escape(str(host.get('hostname', '—')))}</td>"
        f"<td>{html.escape(host_os_text(host))}</td>"
        f"<td>{html.escape(str(host.get('qemu_package_version') or '—'))}</td>"
        f"<td>{html.escape(str(host.get('libvirt_package_version') or '—'))}</td>"
        f"<td>{html.escape(str(host.get('security_inventory_collected_at') or '—'))}</td>"
        f"<td>{html.escape(inventory_signature_text(host))}</td>"
        f"<td>{html.escape(str(host.get('security_inventory_source') or '—'))}</td></tr>"
        for role, host in (
            ("source", request_payload.get("source", {})),
            ("destination", request_payload.get("destination", {})),
        )
    )
    guest_os = guest.get("os") or {}
    guest_os_name = guest_os.get("pretty_name") or guest_os.get("name") or guest_os.get("id") or "—"
    guest_kernel = guest_os.get("kernel_release") or "—"
    guest_interfaces = ", ".join(
        str(item.get("name")) for item in guest.get("interfaces", []) if item.get("name")
    ) or "—"
    guest_filesystems = ", ".join(
        str(item.get("mountpoint"))
        for item in guest.get("filesystems", [])
        if item.get("mountpoint")
    ) or "—"
    guest_summary = (
        f"<p><b>Статус:</b> {html.escape(str(guest.get('status', 'не выполнялся')))}<br>"
        f"<b>Гостевая ОС:</b> {html.escape(str(guest_os_name))}<br>"
        f"<b>Имя узла:</b> {html.escape(str(guest.get('hostname') or '—'))}<br>"
        f"<b>Версия ядра:</b> {html.escape(str(guest_kernel))}<br>"
        f"<b>Интерфейсы:</b> {html.escape(guest_interfaces)}<br>"
        f"<b>Точки монтирования:</b> {html.escape(guest_filesystems)}<br>"
        f"<b>Пояснение:</b> {html.escape(str(guest.get('reason') or 'данные получены'))}</p>"
    )
    return f"""<!doctype html>
<html lang=\"ru\"><head><meta charset=\"utf-8\"><title>Инспекция ВМ {title}</title>
<style>
body{{font-family:Arial,sans-serif;max-width:1100px;margin:2rem auto;color:#222}}
table{{border-collapse:collapse;width:100%}} th,td{{border:1px solid #ccc;padding:.5rem;text-align:left}}
th{{background:#eee}} .status{{font-size:1.3rem;font-weight:bold}}
</style></head>
<body><h1>Инспекция виртуальной машины</h1><p><b>Идентификатор:</b> {html.escape(snapshot['inspection_id'])}</p>
<p><b>Время выполнения:</b> {html.escape(snapshot.get('inspected_at',''))}</p>
<p class=\"status\"><b>Статус:</b> {status} &nbsp; <b>Решение:</b> {decision} &nbsp;
<b>Общий риск:</b> {risk} ({overall_score}/100)</p>
<p><b>Технический риск:</b> {technical_risk} ({technical_score}/100) &nbsp;
<b>Риск безопасности:</b> {security_risk} ({security_score}/100)<br>
<b>Решение по безопасности:</b> {security_decision}<br><b>Профиль безопасности:</b> {profile}<br>
<b>Отпечаток конфигурации:</b> {configuration_hash}<br><b>Подпись снимка:</b> {signature_state}</p>
<h2>Ограниченный анализ гостевой ОС</h2>{guest_summary}
<h2>Доказательства о пакетах узлов</h2>
<table><tr><th>Роль</th><th>Узел</th><th>ОС</th><th>Пакет QEMU</th><th>Пакет libvirt</th>
<th>Время сбора</th><th>Подпись проверена</th><th>Источник</th></tr>{inventory_rows}</table>
<h2>Применимость известных уязвимостей QEMU и libvirt</h2>
<p><b>Версия каталога:</b> {html.escape(str(result.get('vulnerability_catalog_version', 'N/A')))}</p>
<table><tr><th>Узел</th><th>Компонент</th><th>CVE</th><th>Критичность</th><th>Статус</th>
<th>Экспозиция</th><th>Обоснование экспозиции</th><th>Upstream-версия</th><th>Версия пакета</th>
<th>Поверхность атаки</th><th>Обоснование</th>
<th>Рекомендация</th><th>Источник</th></tr>
{vulnerability_rows}</table>
<h2>Матрица оценки угроз</h2><table><tr><th>Угроза</th><th>Наименование</th><th>Охват</th>
<th>Статус</th><th>Сработавшие правила</th><th>Критичность</th><th>Макс. риск</th>
<th>Охват правил</th><th>Полнота доказательств</th><th>Вывод</th></tr>
{threat_rows}</table>
<h2>Выявленные проблемы</h2><table><tr><th>Правило</th><th>Угрозы</th><th>Критичность</th><th>Риск</th>
<th>Описание</th><th>Доказательства</th><th>Рекомендация</th></tr>
{issue_rows}</table>
<h2>Недостающие данные</h2><p>{gap_text}</p>
</body></html>"""
