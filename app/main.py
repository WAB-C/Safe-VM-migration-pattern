from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.openapi.utils import get_openapi
from fastapi.responses import HTMLResponse, JSONResponse

from app.analyzer import PolicyEngine, PreMigrationAnalyzer, RiskEngine
from app.api.routes import router
from app.audit import AuditLogger
from app.baselines import BaselineManager, ConfigurationBaselineStore
from app.collectors import HostRegistry
from app.history import create_history_store
from app.inspection import InspectionService, InspectionSnapshotStore
from app.models.migration import AssessmentSecurityContext
from app.observability import Observability, configure_tracing, install_http_metrics
from app.security import (
    ConfigIntegrityVerifier,
    IntegrityError,
    SignatureError,
    load_integrity_key,
    load_security_profile_by_id,
    load_signature_service,
)
from app.services import CollectionService, CompatibilityService

SWAGGER_UI_STYLES = """
<style>
  /* The OpenAPI models remain available to integrations, but are hidden from
     the operator-oriented interface. */
  .swagger-ui section.models,
  .swagger-ui .models-control {
    display: none !important;
  }

  /* Hide the service version and the OAS badge without removing them from the
     machine-readable OpenAPI document. */
  .swagger-ui .info .title small {
    display: none !important;
  }

  /* Keep the live server response, but hide Swagger's redundant documented
     response heading and example table from the operator interface. */
  .swagger-ui .responses-wrapper > .opblock-section-header,
  .swagger-ui .responses-inner > div > h4:last-child,
  .swagger-ui .responses-inner > .responses-table:not(.live-responses-table) {
    display: none !important;
  }

  .swagger-ui .opblock-summary-method {
    min-width: 150px;
    width: auto;
    padding: 0 12px;
    white-space: nowrap;
    text-transform: none;
    font-size: 13px;
  }

  .swagger-ui .info a.link,
  .swagger-ui .info .link a {
    font-weight: 600;
  }
</style>
"""


SWAGGER_UI_SCRIPT = """
<script>
(() => {
  let localizing = false;

  const operationNames = {
    "/health": "Получить статус",
    "/api/v1/audit/verify": "Проверить аудит",
    "/api/v1/security/integrity": "Проверить конфигурацию",
    "/api/v1/inspection/run": "Запустить анализ",
    "/api/v1/inspection/{inspection_id}": "Получить результат",
    "/api/v1/inspection/{inspection_id}/report": "Открыть отчёт",
    "/api/v1/inspection/{inspection_id}/verify-signature": "Проверить подпись инспекции",
    "/api/v1/baselines/approve": "Утвердить базовую линию",
    "/api/v1/baselines": "Получить базовые линии",
    "/api/v1/baselines/{baseline_id}/revoke": "Отозвать базовую линию",
    "/api/v1/baselines/{baseline_id}/verify-signature": "Проверить подпись базовой линии",
    "/api/v1/security/signing": "Проверить электронную подпись",
    "/api/v1/compatibility/check": "Проверить профиль",
    "/api/v1/compatibility/collect-and-check": "Собрать и сравнить"
  };

  const exactTranslations = {
    "Authorize": "Авторизация",
    "Try it out": "Ввести данные",
    "Execute": "Выполнить",
    "Cancel": "Отмена",
    "Clear": "Очистить",
    "Parameters": "Параметры",
    "No parameters": "Параметры отсутствуют",
    "Request body": "Данные запроса",
    "Responses": "Результат выполнения",
    "Server response": "Ответ сервера",
    "Request URL": "Адрес запроса",
    "Response body": "Тело ответа",
    "Response headers": "Заголовки ответа",
    "Code": "Код",
    "Details": "Описание",
    "Description": "Описание",
    "Example Value": "Пример",
    "Model": "Структура",
    "Schema": "Структура",
    "Download": "Скачать",
    "Successful Response": "Успешный ответ",
    "Media type": "Формат данных",
    "Controls Accept header.": "Определяет заголовок Accept.",
    "Links": "Ссылки",
    "No links": "Ссылки отсутствуют",
    "Curl": "Команда cURL"
  };

  function replaceText(element, value) {
    if (element && element.textContent.trim() !== value) {
      element.textContent = value;
    }
  }

  function localizeSwagger() {
    if (localizing) return;
    localizing = true;
    try {
      document.querySelectorAll(".opblock").forEach((block) => {
        const pathElement = block.querySelector(".opblock-summary-path");
        const path = pathElement?.getAttribute("data-path") || pathElement?.textContent.trim();
        const methodElement = block.querySelector(".opblock-summary-method");
        if (path && operationNames[path]) {
          replaceText(methodElement, operationNames[path]);
          methodElement?.setAttribute("aria-label", operationNames[path]);
        }
      });

      document.querySelectorAll(".info .title small").forEach((element) => element.remove());

      const documentationLink = document.querySelector(
        '.info a.link[href*="/api/openapi.json"], .info .link a[href*="/api/openapi.json"]'
      );
      if (documentationLink) {
        replaceText(documentationLink, "Документация");
        if (documentationLink.title !== "Открыть спецификацию OpenAPI") {
          documentationLink.title = "Открыть спецификацию OpenAPI";
        }
      }

      document.querySelectorAll(
        "button, h4, h5, th, td, p, label, span, .tablinks, .parameters-col_description, " +
        ".response-col_description__inner div"
      ).forEach((element) => {
        const source = element.textContent.trim();
        if (exactTranslations[source]) {
          replaceText(element, exactTranslations[source]);
        }
      });

      document.querySelectorAll('input[placeholder="Filter by tag"]').forEach((element) => {
        element.placeholder = "Фильтр по разделам";
      });
    } finally {
      localizing = false;
    }
  }

  const observer = new MutationObserver(localizeSwagger);
  observer.observe(document.documentElement, {childList: true, characterData: true, subtree: true});
  window.addEventListener("load", localizeSwagger);
  localizeSwagger();
})();
</script>
"""


def create_app(audit_path: Path | None = None) -> FastAPI:
    app = FastAPI(
        title="Анализ безопасности миграции виртуальных машин",
        version="0.2.0-kvm-mvp",
        description=(
            "Интерфейс read-only-анализа совместимости и безопасности "
            "виртуальных машин."
        ),
        docs_url=None,
        redoc_url="/api/redoc",
        openapi_url="/api/openapi.json",
    )
    resolved_audit_path = audit_path or Path(os.getenv("AUDIT_LOG_PATH", "data/audit.jsonl"))
    registry_path = Path(os.getenv("HOST_REGISTRY_PATH", "config/hosts.json"))
    secure_mode = os.getenv("SECURE_MODE", "false").lower() in {"1", "true", "yes", "on"}
    application_root = Path(__file__).resolve().parents[1]
    project_root = Path(os.getenv("SECURITY_PROJECT_ROOT", application_root))
    profile_id = os.getenv("SECURITY_PROFILE", "strict" if secure_mode else "standard")
    profile_directory = Path(
        os.getenv("SECURITY_PROFILE_DIR", application_root / "config" / "security_profiles")
    )
    security_profile = load_security_profile_by_id(profile_directory, profile_id)
    signing_required = os.getenv("RESULT_SIGNING_REQUIRED", "false").lower() in {
        "1", "true", "yes", "on"
    }
    private_key_value = os.getenv("SIGNING_PRIVATE_KEY_FILE")
    public_key_value = os.getenv("SIGNING_PUBLIC_KEY_FILE")
    signature_service = load_signature_service(
        Path(private_key_value) if private_key_value else None,
        Path(public_key_value) if public_key_value else None,
        required=signing_required,
    )
    if signing_required and not signature_service.signing_enabled:
        raise SignatureError("RESULT_SIGNING_REQUIRED requires an Ed25519 private key")
    integrity_enforced = os.getenv("SECURITY_INTEGRITY_ENFORCED", str(secure_mode)).lower() in {
        "1", "true", "yes", "on"
    }
    integrity_key = load_integrity_key(required=secure_mode or integrity_enforced)
    app.state.secure_mode = secure_mode
    app.state.metrics = Observability()
    app.state.metrics.audit_hmac_enabled.set(1 if integrity_key else 0)
    verifier = None
    if integrity_enforced:
        manifest_path = Path(os.getenv("SECURITY_MANIFEST_PATH", project_root / "config/security-manifest.json"))
        verifier = ConfigIntegrityVerifier(project_root, manifest_path, integrity_key or b"")
        report = verifier.verify()
        app.state.metrics.security_config_integrity.set(1 if report.valid else 0)
        if not report.valid:
            raise IntegrityError("Security configuration integrity check failed: " + ", ".join(report.errors))
    else:
        app.state.metrics.security_config_integrity.set(1)
    app.state.security_integrity_verifier = verifier
    app.state.security_profile = security_profile
    app.state.signature_service = signature_service
    audit_logger = AuditLogger(resolved_audit_path, hmac_key=integrity_key, require_hmac=secure_mode)
    app.state.metrics.audit_chain_valid.set(1 if audit_logger.verify_chain() else 0)
    app.state.compatibility_service = CompatibilityService(
        analyzer=PreMigrationAnalyzer.default(
            secure_mode=secure_mode,
            security_profile=security_profile,
        ),
        risk_engine=RiskEngine(security_profile.risk_model),
        policy_engine=PolicyEngine(security_profile.decisions),
        audit_logger=audit_logger,
        metrics=app.state.metrics,
        security_context_provider=lambda: AssessmentSecurityContext(
            configuration_integrity_valid=verifier.verify().valid if verifier is not None else True,
            audit_integrity_valid=audit_logger.verify_chain(),
        ),
        signatures=signature_service,
    )
    app.state.collection_service = CollectionService(
        HostRegistry.from_file(registry_path), metrics=app.state.metrics
    )
    inspection_dir = Path(os.getenv("INSPECTION_DIR", "data/inspections"))
    snapshot_store = InspectionSnapshotStore(inspection_dir)
    baseline_store = ConfigurationBaselineStore(
        Path(os.getenv("BASELINE_DIR", "data/baselines")),
        signatures=signature_service,
        require_signatures=signing_required,
    )
    baseline_manager = BaselineManager(
        baseline_store, snapshot_store, audit_logger, signatures=signature_service
    )
    app.state.baseline_store = baseline_store
    app.state.baseline_manager = baseline_manager
    app.state.inspection_service = InspectionService(
        collection=app.state.collection_service,
        compatibility=app.state.compatibility_service,
        store=snapshot_store,
        metrics=app.state.metrics,
        history=create_history_store(os.getenv("DATABASE_URL")),
        baselines=baseline_manager,
        signatures=signature_service,
    )
    app.include_router(router)

    @app.middleware("http")
    async def enforce_security_configuration(request, call_next):
        verifier = request.app.state.security_integrity_verifier
        protected = request.url.path.startswith("/api/v1/") and request.url.path != "/api/v1/security/integrity"
        if verifier is not None and protected:
            report = verifier.verify()
            request.app.state.metrics.security_config_integrity.set(1 if report.valid else 0)
            if not report.valid:
                return JSONResponse(
                    status_code=503,
                    content={
                        "detail": "Целостность защитной конфигурации нарушена",
                        "errors": list(report.errors),
                    },
                )
        return await call_next(request)
    install_http_metrics(app, app.state.metrics)
    configure_tracing(app)

    @app.get("/api/docs", include_in_schema=False)
    def swagger_docs() -> HTMLResponse:
        """Serve the Russian operator-oriented Swagger UI."""
        page = get_swagger_ui_html(
            openapi_url=app.openapi_url,
            title=f"{app.title} — интерфейс анализа",
            swagger_ui_parameters={"tryItOutEnabled": True},
        )
        body = page.body.replace(b"</head>", SWAGGER_UI_STYLES.encode("utf-8") + b"</head>")
        body = body.replace(b"</body>", SWAGGER_UI_SCRIPT.encode("utf-8") + b"</body>")
        return HTMLResponse(body)

    def documented_openapi() -> dict:
        """Build the OpenAPI contract used for interactive requests and responses."""
        if app.openapi_schema:
            return app.openapi_schema
        schema = get_openapi(
            title=app.title,
            version=app.version,
            description=app.description,
            routes=app.routes,
        )
        app.openapi_schema = schema
        return schema

    app.openapi = documented_openapi  # type: ignore[method-assign]
    return app


app = create_app()
