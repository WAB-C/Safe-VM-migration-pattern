from __future__ import annotations

import argparse
import copy
import json
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from app.analyzer import PolicyEngine, PreMigrationAnalyzer, RiskEngine
from app.audit import AuditLogger
from app.models.migration import MigrationCheckRequest
from app.security.profiles import load_security_profile
from app.services import CompatibilityService

Payload = dict[str, Any]
Mutation = Callable[[Payload], None]


@dataclass(frozen=True)
class ThreatScenario:
    code: str
    title: str
    threat_id: str | None
    expected_status: str | None
    expected_decision: str
    expected_rules: frozenset[str]
    mutation: Mutation


def set_values(**changes: Any) -> Mutation:
    def mutate(payload: Payload) -> None:
        for path, value in changes.items():
            target = payload
            parts = path.split("__")
            for part in parts[:-1]:
                target = target[part]
            target[parts[-1]] = value

    return mutate


def no_changes(payload: Payload) -> None:
    del payload


def complete_strict_profile(source: Path) -> Payload:
    payload = json.loads(source.read_text(encoding="utf-8"))
    payload["migration_transport"] = "ssh"
    payload["migration_transport_encrypted"] = True
    payload["security_context"] = {
        "configuration_integrity_valid": True,
        "audit_integrity_valid": True,
    }
    payload["vm"].update(
        {
            "secure_boot": False,
            "virtual_tpm": False,
            "pci_devices": [],
            "guest_inspection": {
                "status": "AVAILABLE",
                "guest_agent_configured": True,
                "hostname": "experiment-vm",
                "os": {
                    "id": "ubuntu",
                    "name": "Ubuntu",
                    "version_id": "24.04",
                    "kernel_release": "6.8.0",
                },
            },
        }
    )
    payload["destination"].update(
        {
            "qemu_version": "8.2.0",
            "libvirt_version": "10.0.0",
            "secure_boot": True,
            "iommu": True,
            "virtual_tpm_supported": True,
            "connection_transport": "ssh",
            "connection_read_only": True,
            "connection_encrypted": True,
            "peer_identity_verified": True,
            "authentication_method": "ssh-key",
            "management_access_restricted": True,
            "migration_network_isolated": True,
            "trust_level": "trusted",
        }
    )
    fixed_qemu = {
        "CVE-2024-8354": "FIXED",
        "CVE-2025-11234": "FIXED",
        "CVE-2024-3446": "FIXED",
    }
    fixed_libvirt = {
        "CVE-2026-18917": "FIXED",
        "CVE-2026-77158": "FIXED",
        "CVE-2025-13193": "FIXED",
        "CVE-2024-8235": "FIXED",
        "CVE-2023-3750": "FIXED",
    }
    for role in ("source", "destination"):
        payload[role].update(
            {
                "distribution": "ubuntu",
                "distribution_release": "22.04",
                "qemu_vendor_statuses": fixed_qemu,
                "libvirt_vendor_statuses": fixed_libvirt,
            }
        )
    return payload


def scenarios() -> list[ThreatScenario]:
    return [
        ThreatScenario("B00", "Безопасная конфигурация", None, None, "ALLOW", frozenset(), no_changes),
        ThreatScenario(
            "T01",
            "Избыточные права интерфейса libvirt",
            "У-01",
            "DETECTED",
            "BLOCK",
            frozenset({"SEC-08"}),
            set_values(destination__management_access_restricted=False),
        ),
        ThreatScenario(
            "T02",
            "Незашифрованный поток миграции",
            "У-02",
            "DETECTED",
            "BLOCK",
            frozenset({"SEC-06"}),
            set_values(migration_transport_encrypted=False),
        ),
        ThreatScenario(
            "T03",
            "Подлинность целевого узла не подтверждена",
            "У-03",
            "DETECTED",
            "BLOCK",
            frozenset({"SEC-07"}),
            set_values(destination__peer_identity_verified=False),
        ),
        ThreatScenario(
            "T04",
            "Потеря Secure Boot на целевом узле",
            "У-04",
            "DETECTED",
            "BLOCK",
            frozenset({"SEC-01"}),
            set_values(vm__secure_boot=True, destination__secure_boot=False),
        ),
        ThreatScenario(
            "T05",
            "Устаревший QEMU на целевом узле",
            "У-05",
            "DETECTED",
            "BLOCK",
            frozenset({"SEC-09"}),
            set_values(destination__qemu_version="5.2.0"),
        ),
        ThreatScenario(
            "T06",
            "PCI passthrough без IOMMU",
            "У-06",
            "DETECTED",
            "BLOCK",
            frozenset({"SEC-03", "SEC-04"}),
            set_values(vm__pci_devices=["0000:00:01.0"], destination__iommu=False),
        ),
        ThreatScenario(
            "T07",
            "Недостаток оперативной памяти",
            "У-07",
            "DETECTED",
            "BLOCK",
            frozenset({"BR-05"}),
            set_values(destination__memory_mb=2048),
        ),
        ThreatScenario(
            "T08",
            "Сеть миграции не изолирована",
            "У-08",
            "DETECTED",
            "BLOCK",
            frozenset({"SEC-10"}),
            set_values(destination__migration_network_isolated=False),
        ),
        ThreatScenario(
            "T09",
            "Данные гостевой ОС недоступны",
            "У-09",
            "DATA_UNAVAILABLE",
            "BLOCK",
            frozenset({"SEC-13"}),
            set_values(
                vm__guest_inspection={
                    "status": "UNAVAILABLE",
                    "guest_agent_configured": False,
                    "reason": "controlled experiment",
                }
            ),
        ),
        ThreatScenario(
            "T10",
            "Нарушена целостность защитной конфигурации",
            "У-10",
            "DETECTED",
            "BLOCK",
            frozenset({"SEC-12"}),
            set_values(
                security_context__configuration_integrity_valid=False,
                security_context__audit_integrity_valid=True,
            ),
        ),
        ThreatScenario(
            "T11",
            "Конфигурация отличается от утверждённой",
            "У-11",
            "DETECTED",
            "BLOCK",
            frozenset({"SEC-11"}),
            set_values(approved_configuration_digest="sha256:" + "0" * 64),
        ),
        ThreatScenario(
            "T12",
            "Две активные копии ВМ после миграции",
            "У-12",
            "OUT_OF_SCOPE",
            "ALLOW",
            frozenset(),
            no_changes,
        ),
    ]


def build_service(profile_path: Path, audit_path: Path) -> CompatibilityService:
    profile = load_security_profile(profile_path)
    return CompatibilityService(
        analyzer=PreMigrationAnalyzer.default(security_profile=profile),
        risk_engine=RiskEngine(profile.risk_model),
        policy_engine=PolicyEngine(profile.decisions),
        audit_logger=AuditLogger(audit_path, hmac_key=secrets.token_bytes(32), require_hmac=True),
    )


def execute(profile_source: Path, security_profile: Path) -> Payload:
    base = complete_strict_profile(profile_source)
    with TemporaryDirectory(prefix="safe-vm-threat-experiment-") as temp_dir:
        audit_path = Path(temp_dir) / "audit.jsonl"
        service = build_service(security_profile, audit_path)
        results: list[Payload] = []
        for scenario in scenarios():
            payload = copy.deepcopy(base)
            scenario.mutation(payload)
            payload["migration_id"] = f"THREAT-EXPERIMENT-{scenario.code}"
            result = service.check(MigrationCheckRequest.model_validate(payload))
            by_threat = {item.threat_id: item for item in result.threat_assessments}
            actual_rules = {item.rule_id for item in result.issues}
            target = by_threat.get(scenario.threat_id) if scenario.threat_id else None
            if scenario.threat_id is None:
                threat_status_ok = all(
                    item.status.value in {"NOT_DETECTED", "OUT_OF_SCOPE"} for item in result.threat_assessments
                )
            else:
                threat_status_ok = bool(target and target.status.value == scenario.expected_status)
            passed = (
                result.decision.value == scenario.expected_decision
                and scenario.expected_rules.issubset(actual_rules)
                and threat_status_ok
            )
            results.append(
                {
                    "code": scenario.code,
                    "title": scenario.title,
                    "threat_id": scenario.threat_id,
                    "expected_threat_status": scenario.expected_status,
                    "actual_threat_status": target.status.value if target else None,
                    "expected_decision": scenario.expected_decision,
                    "actual_decision": result.decision.value,
                    "expected_rules": sorted(scenario.expected_rules),
                    "actual_rules": sorted(actual_rules),
                    "risk_score": result.risk_score,
                    "evidence_completeness_percent": (target.evidence_completeness_percent if target else None),
                    "passed": passed,
                }
            )
        audit_valid = service.audit_logger.verify_chain()

    blocking = [item for item in results if item["expected_decision"] == "BLOCK"]
    permitted = [item for item in results if item["expected_decision"] != "BLOCK"]
    expected_rule_count = sum(len(item["expected_rules"]) for item in results)
    detected_rule_count = sum(len(set(item["expected_rules"]) & set(item["actual_rules"])) for item in results)
    tested_threats = [item for item in results if item["threat_id"] != "У-12" and item["threat_id"]]
    return {
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "security_profile": "strict",
        "threat_catalog": "migration-threats-1.3",
        "scenarios": len(results),
        "passed": sum(item["passed"] for item in results),
        "failed": sum(not item["passed"] for item in results),
        "audit_chain_valid": audit_valid,
        "metrics": {
            "scenario_accuracy_percent": 100 * sum(item["passed"] for item in results) / len(results),
            "tested_threat_outcome_accuracy_percent": 100
            * sum(item["passed"] for item in tested_threats)
            / len(tested_threats),
            "expected_rule_detection_rate_percent": 100 * detected_rule_count / expected_rule_count,
            "false_allow_rate_percent": 100
            * sum(item["actual_decision"] != "BLOCK" for item in blocking)
            / len(blocking),
            "false_block_rate_percent": 100
            * sum(item["actual_decision"] == "BLOCK" for item in permitted)
            / len(permitted),
        },
        "results": results,
    }


def markdown_report(report: Payload) -> str:
    lines = [
        "# Протокол экспериментальной проверки сценариев угроз",
        "",
        f"Дата выполнения (UTC): {report['executed_at']}",
        "",
        f"Профиль безопасности: `{report['security_profile']}`. Каталог угроз: `{report['threat_catalog']}`.",
        "",
        "| Код | Угроза | Сценарий | Ожидаемый статус | Фактический статус | "
        "Решение | Правила | Полнота доказательств, % | Результат |",
        "|---|---|---|---|---|---|---|---:|---|",
    ]
    for item in report["results"]:
        rules = ", ".join(item["actual_rules"]) or "—"
        expected_status = item["expected_threat_status"] or "без находок"
        actual_status = item["actual_threat_status"] or "без находок"
        evidence = item["evidence_completeness_percent"]
        evidence_text = "—" if evidence is None else f"{evidence:.2f}"
        status = "ПРОЙДЕН" if item["passed"] else "НЕ ПРОЙДЕН"
        lines.append(
            f"| {item['code']} | {item['threat_id'] or '—'} | {item['title']} | "
            f"{expected_status} | {actual_status} | {item['actual_decision']} | {rules} | "
            f"{evidence_text} | {status} |"
        )
    metrics = report["metrics"]
    lines += [
        "",
        "## Итоговые показатели",
        "",
        f"- Выполнено сценариев: {report['scenarios']}; пройдено: {report['passed']}; не пройдено: {report['failed']}.",
        f"- Точность результатов сценариев: {metrics['scenario_accuracy_percent']:.2f}%.",
        f"- Точность классификации проверяемых угроз: {metrics['tested_threat_outcome_accuracy_percent']:.2f}%.",
        f"- Полнота срабатывания ожидаемых правил: {metrics['expected_rule_detection_rate_percent']:.2f}%.",
        f"- Доля ошибочных разрешений: {metrics['false_allow_rate_percent']:.2f}%.",
        f"- Доля ошибочных блокировок: {metrics['false_block_rate_percent']:.2f}%.",
        f"- Целостность изолированного журнала эксперимента: "
        f"{'подтверждена' if report['audit_chain_valid'] else 'нарушена'}.",
        "",
        "Угроза У-12 проверяется как граница применимости: система не выполняет миграцию "
        "и не может подтвердить остановку исходной ВМ после переноса.",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the migration-threat experiment")
    parser.add_argument("--profile", type=Path, default=Path("profiles/compatible.json"))
    parser.add_argument(
        "--security-profile",
        type=Path,
        default=Path("config/security_profiles/strict.yaml"),
    )
    parser.add_argument("--output", type=Path, default=Path("lab/results/threat-experiment.json"))
    parser.add_argument(
        "--markdown-output",
        type=Path,
        default=Path("lab/results/threat-experiment.md"),
    )
    args = parser.parse_args()
    report = execute(args.profile, args.security_profile)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.markdown_output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    args.markdown_output.write_text(markdown_report(report), encoding="utf-8")
    print(json.dumps({key: value for key, value in report.items() if key != "results"}, ensure_ascii=False))
    if report["failed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
