from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse, Response

from app.baselines import BaselineError, BaselineManager
from app.collectors import CollectorError
from app.inspection import InspectionService, render_html
from app.models.baseline import (
    BaselineApprovalRequest,
    BaselineRevocationRequest,
    ConfigurationBaseline,
)
from app.models.migration import CollectedCompatibilityRequest, MigrationCheckRequest
from app.models.result import AssessmentStatus, CompatibilityResult
from app.security import Ed25519SignatureService, SignatureError
from app.services import CollectionService, CompatibilityService

router = APIRouter()


def get_service(request: Request) -> CompatibilityService:
    return request.app.state.compatibility_service


def get_collection_service(request: Request) -> CollectionService:
    return request.app.state.collection_service


def get_inspection_service(request: Request) -> InspectionService:
    return request.app.state.inspection_service


def get_baseline_manager(request: Request) -> BaselineManager:
    return request.app.state.baseline_manager


def get_signature_service(request: Request) -> Ed25519SignatureService:
    return request.app.state.signature_service


@router.get(
    "/health",
    tags=["Служебные операции"],
    summary="Проверить доступность приложения",
    description=(
        "Входные данные не требуются. Нажмите «Выполнить», чтобы проверить, "
        "что приложение запущено и отвечает на запросы."
    ),
)
def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/metrics", include_in_schema=False)
def metrics(request: Request) -> Response:
    return request.app.state.metrics.payload()


@router.get(
    "/api/v1/audit/verify",
    tags=["Служебные операции"],
    summary="Проверить целостность журнала аудита",
    description=(
        "Входные данные не требуются. Нажмите «Выполнить», чтобы проверить "
        "цепочку HMAC-SHA-256 текущего журнала аудита. Значение valid=true "
        "означает, что нарушение последовательности или изменение записей не обнаружено."
    ),
)
def verify_audit(request: Request) -> dict[str, bool]:
    logger = request.app.state.compatibility_service.audit_logger
    valid = logger.verify_chain()
    request.app.state.metrics.audit_chain_valid.set(1 if valid else 0)
    return {"valid": valid}


@router.get(
    "/api/v1/security/integrity",
    tags=["Служебные операции"],
    summary="Проверить целостность защитной конфигурации",
)
def verify_security_configuration(request: Request) -> dict:
    verifier = getattr(request.app.state, "security_integrity_verifier", None)
    if verifier is None:
        return {"enabled": False, "valid": True, "checked_files": 0, "errors": []}
    report = verifier.verify()
    request.app.state.metrics.security_config_integrity.set(1 if report.valid else 0)
    return {
        "enabled": True,
        "valid": report.valid,
        "checked_files": report.checked_files,
        "errors": list(report.errors),
    }


@router.post(
    "/api/v1/inspection/run",
    tags=["Инспекция виртуальной машины"],
    summary="Запустить безопасный анализ KVM/libvirt",
)
def run_inspection(
    request: CollectedCompatibilityRequest,
    service: Annotated[InspectionService, Depends(get_inspection_service)],
) -> dict:
    return service.run(request)


@router.get(
    "/api/v1/inspection/history",
    tags=["Инспекция виртуальной машины"],
    summary="Получить историю инспекций",
)
def get_inspection_history(
    service: Annotated[InspectionService, Depends(get_inspection_service)], limit: int = 100
) -> list[dict]:
    return service.history.list(max(1, min(limit, 1000)))


@router.get(
    "/api/v1/inspection/{inspection_id}",
    tags=["Инспекция виртуальной машины"],
    summary="Получить сохранённый результат инспекции",
)
def get_inspection(inspection_id: str, service: Annotated[InspectionService, Depends(get_inspection_service)]) -> dict:
    try:
        return service.store.load(inspection_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Результат инспекции не найден") from exc


@router.get(
    "/api/v1/inspection/{inspection_id}/report",
    tags=["Инспекция виртуальной машины"],
    response_class=HTMLResponse,
    summary="Открыть отчёт по результатам инспекции",
)
def get_inspection_report(
    inspection_id: str,
    service: Annotated[InspectionService, Depends(get_inspection_service)],
) -> HTMLResponse:
    try:
        snapshot = service.store.load(inspection_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Результат инспекции не найден") from exc
    return HTMLResponse(render_html(snapshot))


@router.get(
    "/api/v1/inspection/{inspection_id}/verify-signature",
    tags=["Инспекция виртуальной машины"],
    summary="Проверить подпись снимка инспекции",
)
def verify_inspection_signature(
    inspection_id: str,
    inspection: Annotated[InspectionService, Depends(get_inspection_service)],
    signatures: Annotated[Ed25519SignatureService, Depends(get_signature_service)],
) -> dict:
    try:
        snapshot = inspection.store.load(inspection_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Результат инспекции не найден") from exc
    signature = snapshot.get("signature")
    return {
        "enabled": signatures.verification_enabled,
        "signed": signature is not None,
        "valid": signatures.verify(snapshot, signature),
        "key_id": signatures.key_id,
    }


@router.post(
    "/api/v1/baselines/approve",
    response_model=ConfigurationBaseline,
    tags=["Контроль конфигурационного дрейфа"],
    summary="Утвердить результат инспекции как базовую линию",
)
def approve_baseline(
    request: BaselineApprovalRequest,
    manager: Annotated[BaselineManager, Depends(get_baseline_manager)],
) -> ConfigurationBaseline:
    try:
        return manager.approve(request)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Результат инспекции не найден") from exc
    except BaselineError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get(
    "/api/v1/baselines",
    response_model=list[ConfigurationBaseline],
    tags=["Контроль конфигурационного дрейфа"],
    summary="Получить базовые линии конфигурации",
)
def list_baselines(
    manager: Annotated[BaselineManager, Depends(get_baseline_manager)],
    vm_ref: str | None = None,
) -> list[ConfigurationBaseline]:
    items = manager.store.list()
    return [item for item in items if vm_ref is None or item.vm_ref == vm_ref]


@router.post(
    "/api/v1/baselines/{baseline_id}/revoke",
    response_model=ConfigurationBaseline,
    tags=["Контроль конфигурационного дрейфа"],
    summary="Отозвать активную базовую линию",
)
def revoke_baseline(
    baseline_id: str,
    request: BaselineRevocationRequest,
    manager: Annotated[BaselineManager, Depends(get_baseline_manager)],
) -> ConfigurationBaseline:
    try:
        return manager.revoke(baseline_id, request)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Базовая линия не найдена") from exc
    except BaselineError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get(
    "/api/v1/baselines/{baseline_id}/verify-signature",
    tags=["Контроль конфигурационного дрейфа"],
    summary="Проверить подпись базовой линии",
)
def verify_baseline_signature(
    baseline_id: str,
    manager: Annotated[BaselineManager, Depends(get_baseline_manager)],
    signatures: Annotated[Ed25519SignatureService, Depends(get_signature_service)],
) -> dict:
    try:
        baseline = manager.store.load(baseline_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Базовая линия не найдена") from exc
    except SignatureError:
        return {"enabled": signatures.verification_enabled, "signed": True, "valid": False}
    return {
        "enabled": signatures.verification_enabled,
        "signed": baseline.signature is not None,
        "valid": signatures.verify(baseline.model_dump(mode="json"), baseline.signature),
        "key_id": signatures.key_id,
    }


@router.get(
    "/api/v1/security/signing",
    tags=["Служебные операции"],
    summary="Получить состояние электронной подписи",
)
def signing_status(
    signatures: Annotated[Ed25519SignatureService, Depends(get_signature_service)],
) -> dict:
    return {
        "signing_enabled": signatures.signing_enabled,
        "verification_enabled": signatures.verification_enabled,
        "key_id": signatures.key_id,
    }


@router.post(
    "/api/v1/compatibility/check",
    response_model=CompatibilityResult,
    status_code=status.HTTP_200_OK,
    tags=["Оценка совместимости"],
    summary="Проверить подготовленный профиль виртуальной машины",
)
def check_migration(
    request: MigrationCheckRequest,
    service: Annotated[CompatibilityService, Depends(get_service)],
) -> CompatibilityResult:
    return service.check(request)


@router.post(
    "/api/v1/compatibility/collect-and-check",
    response_model=CompatibilityResult,
    status_code=status.HTTP_200_OK,
    tags=["Оценка совместимости"],
    summary="Собрать данные KVM/libvirt и выполнить сравнение",
)
def collect_and_check(
    request: CollectedCompatibilityRequest,
    service: Annotated[CompatibilityService, Depends(get_service)],
    collection_service: Annotated[CollectionService, Depends(get_collection_service)],
) -> CompatibilityResult:
    try:
        outcome = collection_service.collect_with_metadata(request)
    except CollectorError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return service.check(
        outcome.request,
        source_type="libvirt",
        status=AssessmentStatus.DATA_UNAVAILABLE if outcome.data_gaps else AssessmentStatus.COMPLETE,
        data_gaps=outcome.data_gaps,
    )
