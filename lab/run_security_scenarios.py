from __future__ import annotations

import argparse
import copy
import json
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

Payload = dict[str, Any]


@dataclass(frozen=True)
class Scenario:
    code: str
    title: str
    expected_decision: str
    expected_rules: frozenset[str]
    mutation: Callable[[Payload], None]
    security_relevant: bool = False


def post_json(url: str, payload: Payload) -> Payload:
    request = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def set_values(**changes: Any) -> Callable[[Payload], None]:
    def mutate(payload: Payload) -> None:
        for path, value in changes.items():
            target = payload
            parts = path.split("__")
            for part in parts[:-1]:
                target = target[part]
            target[parts[-1]] = value
    return mutate


def scenarios() -> list[Scenario]:
    none = lambda payload: None
    return [
        Scenario("S01", "Базовый совместимый профиль", "ALLOW", frozenset(), none),
        Scenario("S02", "Доверенное read-only подключение", "ALLOW", frozenset(), set_values(destination__connection_read_only=True, destination__trust_level="trusted", destination__connection_transport="ssh"), True),
        Scenario("S03", "Secure Boot поддерживается", "ALLOW", frozenset(), set_values(vm__secure_boot=True, destination__secure_boot=True), True),
        Scenario("S04", "vTPM поддерживается", "ALLOW", frozenset(), set_values(vm__virtual_tpm=True, destination__virtual_tpm_supported=True), True),
        Scenario("S05", "Secure Boot отсутствует", "BLOCK", frozenset({"SEC-01"}), set_values(vm__secure_boot=True, destination__secure_boot=False), True),
        Scenario("S06", "vTPM отсутствует", "BLOCK", frozenset({"SEC-02"}), set_values(vm__virtual_tpm=True, destination__virtual_tpm_supported=False), True),
        Scenario("S07", "IOMMU выключен для PCI passthrough", "BLOCK", frozenset({"SEC-03", "SEC-04"}), set_values(vm__pci_devices=["0000:00:01.0"], destination__iommu=False), True),
        Scenario("S08", "PCI passthrough требует отдельной оценки", "BLOCK", frozenset({"SEC-04"}), set_values(vm__pci_devices=["0000:00:01.0"], destination__iommu=True), True),
        Scenario("S09", "Подключение libvirt допускает запись", "BLOCK", frozenset({"SEC-05"}), set_values(destination__connection_read_only=False), True),
        Scenario("S10", "Недоверенный целевой узел", "BLOCK", frozenset({"SEC-05"}), set_values(destination__connection_read_only=True, destination__trust_level="untrusted"), True),
        Scenario("S11", "Неизвестный транспорт подключения", "ALLOW_WITH_WARNING", frozenset({"SEC-05"}), set_values(destination__connection_read_only=True, destination__trust_level="trusted", destination__connection_transport="unknown"), True),
        Scenario("S12", "Отсутствует обязательная функция CPU", "BLOCK", frozenset({"BR-01"}), set_values(destination__cpu__features=["nx", "aes", "avx2"])),
        Scenario("S13", "Отсутствует предпочтительная функция CPU", "ALLOW_WITH_WARNING", frozenset({"BR-01"}), set_values(vm__cpu__preferred_features=["aes", "avx2", "sha_ni"])),
        Scenario("S14", "Отсутствует NX/XD", "BLOCK", frozenset({"BR-02"}), set_values(destination__cpu__features=["sse4.2", "aes", "avx2"]), True),
        Scenario("S15", "Отсутствует аппаратное AES", "ALLOW_WITH_WARNING", frozenset({"BR-03"}), set_values(destination__cpu__features=["nx", "sse4.2", "avx2"]), True),
        Scenario("S16", "Несовпадение архитектур", "BLOCK", frozenset({"BR-04"}), set_values(destination__architecture="aarch64")),
        Scenario("S17", "Несовпадение производителей CPU", "BLOCK", frozenset({"BR-04"}), set_values(destination__cpu__vendor="AMD")),
        Scenario("S18", "Недостаточно оперативной памяти", "BLOCK", frozenset({"BR-05"}), set_values(destination__memory_mb=2048)),
        Scenario("S19", "Недостаточно логических CPU", "BLOCK", frozenset({"BR-06"}), set_values(destination__cpu__logical_count=1)),
        Scenario("S20", "Неподдерживаемый гипервизор", "BLOCK", frozenset({"BR-07"}), set_values(destination__hypervisor="xen")),
        Scenario("S21", "Неподдерживаемая версия конфигурации ВМ", "BLOCK", frozenset({"BR-08"}), set_values(vm__configuration_version="pc-q35-99.0")),
        Scenario("S22", "Неподдерживаемая модель устройства", "BLOCK", frozenset({"BR-09"}), set_values(vm__virtual_devices=[{"type": "network", "model": "e1000"}])),
        Scenario("S23", "Отсутствует требуемая сеть", "ALLOW_WITH_WARNING", frozenset({"BR-10"}), set_values(vm__networks=[{"network": "isolated"}])),
        Scenario("S24", "Недостаточный CPU baseline", "BLOCK", frozenset({"BR-11"}), set_values(source__cpu_baselines=[{"model": "baseline", "features": ["nx"]}], destination__cpu_baselines=[{"model": "baseline", "features": ["nx"]}], source__cpu__features=["nx", "sse4.2", "aes", "avx2", "sha_ni"])),
        Scenario("S25", "Недостаточно места в хранилище", "BLOCK", frozenset({"BR-12"}), set_values(vm__disks=[{"target": "vda", "size_mb": 8192}], destination__storage_pools=[{"name": "default", "available_mb": 4096}])),
    ]


def markdown_report(report: Payload) -> str:
    metrics = report["metrics"]
    lines = [
        "# Протокол проверки правил безопасности и совместимости", "",
        f"Дата выполнения (UTC): {report['executed_at']}", "",
        "| Код | Проверяемое условие | Ожидаемое решение | Фактическое решение | Правила | Результат |",
        "|---|---|---|---|---|---|",
    ]
    for item in report["results"]:
        rules = ", ".join(item["actual_rules"]) or "—"
        status = "ПРОЙДЕН" if item["passed"] else "НЕ ПРОЙДЕН"
        lines.append(f"| {item['code']} | {item['title']} | {item['expected_decision']} | {item['actual_decision']} | {rules} | {status} |")
    lines += [
        "", "## Итоговые показатели", "",
        f"- Выполнено сценариев: {report['scenarios']}; успешно: {report['passed']}; ошибок: {report['failed']}.",
        f"- Полнота обнаружения предусмотренных нарушений: {metrics['expected_rule_detection_rate_percent']:.2f}%.",
        f"- Доля ошибочных разрешений: {metrics['false_allow_rate_percent']:.2f}%.",
        f"- Доля ошибочных блокировок: {metrics['false_block_rate_percent']:.2f}%.",
        f"- Точность итогового решения: {metrics['decision_accuracy_percent']:.2f}%.", "",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the 25-scenario security and compatibility protocol")
    parser.add_argument("--url", default="http://localhost:8000/api/v1/compatibility/check")
    parser.add_argument("--profile", type=Path, default=Path("profiles/compatible.json"))
    parser.add_argument("--output", type=Path, default=Path("data/security-scenarios.json"))
    parser.add_argument("--markdown-output", type=Path, default=Path("data/security-scenarios.md"))
    args = parser.parse_args()
    base = json.loads(args.profile.read_text(encoding="utf-8"))
    results = []
    for scenario in scenarios():
        payload = copy.deepcopy(base)
        scenario.mutation(payload)
        payload["migration_id"] = f"SECURITY-PROTOCOL-{scenario.code}"
        result = post_json(args.url, payload)
        actual_rules = {item["rule_id"] for item in result.get("issues", [])}
        passed = result.get("decision") == scenario.expected_decision and scenario.expected_rules.issubset(actual_rules)
        results.append({"code": scenario.code, "title": scenario.title, "security_relevant": scenario.security_relevant, "expected_decision": scenario.expected_decision, "actual_decision": result.get("decision"), "expected_rules": sorted(scenario.expected_rules), "actual_rules": sorted(actual_rules), "passed": passed})
    unsafe = [item for item in results if item["expected_decision"] == "BLOCK"]
    safe = [item for item in results if item["expected_decision"] != "BLOCK"]
    expected_rules = sum(len(item["expected_rules"]) for item in results)
    detected_rules = sum(len(set(item["expected_rules"]) & set(item["actual_rules"])) for item in results)
    report = {
        "executed_at": datetime.now(timezone.utc).isoformat(), "scenarios": len(results),
        "passed": sum(item["passed"] for item in results), "failed": sum(not item["passed"] for item in results),
        "metrics": {
            "expected_rule_detection_rate_percent": 100.0 * detected_rules / expected_rules if expected_rules else 100.0,
            "false_allow_rate_percent": 100.0 * sum(item["actual_decision"] != "BLOCK" for item in unsafe) / len(unsafe),
            "false_block_rate_percent": 100.0 * sum(item["actual_decision"] == "BLOCK" for item in safe) / len(safe),
            "decision_accuracy_percent": 100.0 * sum(item["passed"] for item in results) / len(results),
        }, "results": results,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.markdown_output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    args.markdown_output.write_text(markdown_report(report), encoding="utf-8")
    print(json.dumps({key: value for key, value in report.items() if key != "results"}, ensure_ascii=False))
    if report["failed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
