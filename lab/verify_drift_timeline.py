from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psycopg

PREFIX = "DEMO-DRIFT-"
EXPECTED_STAGES = [f"С{index}" for index in range(8)]
EXPECTED_CHANGES = [
    "baseline",
    "resources",
    "disk",
    "network",
    "device",
    "security",
    "cpu",
    "remediation",
]
EXPECTED_SCORES = [0, 1, 2, 3, 4, 5, 6, 0]


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate the С0-С7 configuration drift demonstration")
    parser.add_argument("--output", type=Path, default=Path("data/drift-timeline-verification.json"))
    args = parser.parse_args()

    database_url = os.getenv("DATABASE_URL")
    if not database_url:
        raise SystemExit("DATABASE_URL is not set. Load .env.lab before running the script.")

    with psycopg.connect(database_url) as connection:
        rows = connection.execute(
            """SELECT inspection_id, inspected_at, payload
            FROM inspection_history WHERE inspection_id LIKE %s ORDER BY inspected_at""",
            (f"{PREFIX}%",),
        ).fetchall()
        real_count = connection.execute(
            "SELECT count(*) FROM inspection_history WHERE inspection_id NOT LIKE %s",
            (f"{PREFIX}%",),
        ).fetchone()[0]

    stages = [row[2].get("demo_stage") for row in rows]
    changes = [row[2].get("demo_change") for row in rows]
    scores = [row[2].get("demo_drift_score") for row in rows]
    vm_names = [row[2].get("request", {}).get("vm", {}).get("name") for row in rows]
    demo_flags = [row[2].get("demo") is True for row in rows]
    c0_vm = rows[0][2].get("request", {}).get("vm") if rows else None
    c7_vm = rows[-1][2].get("request", {}).get("vm") if rows else None

    checks = {
        "eight_snapshots": len(rows) == 8,
        "stages_c0_to_c7": stages == EXPECTED_STAGES,
        "expected_changes": changes == EXPECTED_CHANGES,
        "drift_curve_0_to_6_to_0": scores == EXPECTED_SCORES,
        "all_records_marked_demo": all(demo_flags) and len(demo_flags) == 8,
        "single_demo_vm": len(set(vm_names)) == 1 and vm_names[0] == "nir4-drift-demo",
        "c7_restores_c0_configuration": c0_vm is not None and c0_vm == c7_vm,
        "real_history_preserved": int(real_count) > 0,
    }

    print("Этап | Время | Изменение | Уровень дрейфа | Идентификатор")
    for inspection_id, inspected_at, payload in rows:
        print(
            f"{payload.get('demo_stage')} | {inspected_at} | {payload.get('demo_change')} | "
            f"{payload.get('demo_drift_score')} | {inspection_id}"
        )
    print("\nКонтрольные проверки:")
    for name, passed in checks.items():
        print(f"{name}: {'PASS' if passed else 'FAIL'}")

    report: dict[str, Any] = {
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "snapshots": len(rows),
        "transitions": max(0, len(rows) - 1),
        "real_history_rows": int(real_count),
        "stages": [
            {
                "inspection_id": row[0],
                "inspected_at": row[1].isoformat(),
                "stage": row[2].get("demo_stage"),
                "change": row[2].get("demo_change"),
                "drift_score": row[2].get("demo_drift_score"),
            }
            for row in rows
        ],
        "checks": checks,
        "passed": all(checks.values()),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"\nМашинно-читаемый протокол: {args.output}")
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
