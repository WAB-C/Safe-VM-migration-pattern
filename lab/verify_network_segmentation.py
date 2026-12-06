from __future__ import annotations

import argparse
import json
import subprocess
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path


@dataclass(frozen=True)
class Check:
    source: str
    destination: str
    port: int
    expected: str


MATRIX = [
    Check("grafana", "prometheus", 9090, "ALLOW"),
    Check("grafana", "loki", 3100, "ALLOW"),
    Check("grafana", "tempo", 3200, "ALLOW"),
    Check("grafana", "postgres", 5432, "ALLOW"),
    Check("prometheus", "alertmanager", 9093, "ALLOW"),
    Check("alloy", "loki", 3100, "ALLOW"),
    Check("prometheus", "postgres", 5432, "DENY"),
    Check("prometheus", "loki", 3100, "DENY"),
    Check("prometheus", "tempo", 3200, "DENY"),
    Check("alloy", "postgres", 5432, "DENY"),
    Check("alloy", "prometheus", 9090, "DENY"),
    Check("alertmanager", "loki", 3100, "DENY"),
]


def command(*args: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=False)


def container_id(compose: list[str], service: str) -> str:
    result = command(*compose, "ps", "-q", service)
    value = result.stdout.strip()
    if result.returncode or not value:
        raise RuntimeError(f"Container for {service} is not running: {result.stderr.strip()}")
    return value


def probe(source_id: str, destination: str, port: int, image: str) -> bool:
    result = command(
        "docker", "run", "--rm", "--network", f"container:{source_id}", image,
        "sh", "-c", f"nc -z -w 2 {destination} {port}", timeout=20,
    )
    return result.returncode == 0


def to_markdown(report: dict) -> str:
    lines = [
        "# Протокол проверки сетевой сегментации", "",
        f"Дата выполнения (UTC): {report['executed_at']}", "",
        "| Источник | Назначение | Порт | Ожидание | Фактический доступ | Результат |",
        "|---|---|---:|---|---|---|",
    ]
    for item in report["results"]:
        lines.append(
            f"| {item['source']} | {item['destination']} | {item['port']} | {item['expected']} | "
            f"{item['actual']} | {'ПРОЙДЕН' if item['passed'] else 'НЕ ПРОЙДЕН'} |"
        )
    lines += ["", f"Итог: {report['passed']} из {report['checks']} проверок пройдено.", ""]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify allowed and denied container network paths")
    parser.add_argument("--compose-file", default="compose.lab.yaml")
    parser.add_argument("--env-file", default=".env.lab")
    parser.add_argument("--probe-image", default="alpine:3.20")
    parser.add_argument("--output", type=Path, default=Path("data/network-segmentation.json"))
    parser.add_argument("--markdown-output", type=Path, default=Path("data/network-segmentation.md"))
    args = parser.parse_args()
    compose = ["docker", "compose", "--env-file", args.env_file, "-f", args.compose_file]
    sources = {item.source for item in MATRIX}
    ids = {service: container_id(compose, service) for service in sources}
    results = []
    for check in MATRIX:
        reachable = probe(ids[check.source], check.destination, check.port, args.probe_image)
        actual = "ALLOW" if reachable else "DENY"
        results.append({**asdict(check), "actual": actual, "passed": actual == check.expected})
    report = {
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "checks": len(results),
        "passed": sum(item["passed"] for item in results),
        "failed": sum(not item["passed"] for item in results),
        "results": results,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.markdown_output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    args.markdown_output.write_text(to_markdown(report), encoding="utf-8")
    print(json.dumps({key: value for key, value in report.items() if key != "results"}, ensure_ascii=False))
    if report["failed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
