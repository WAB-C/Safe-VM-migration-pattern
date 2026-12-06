from __future__ import annotations

import argparse
import hashlib
import json
import os
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

import psycopg


def table_state(connection: psycopg.Connection[Any]) -> tuple[int, str]:
    count, checksum = connection.execute(
        """SELECT count(*), md5(COALESCE(
        string_agg(inspection_id || '|' || payload::text, E'\\n' ORDER BY inspection_id), ''))
        FROM inspection_history"""
    ).fetchone()
    return int(count), str(checksum)


def latest_rows(connection: psycopg.Connection[Any], limit: int = 5) -> list[tuple[Any, ...]]:
    return connection.execute(
        """SELECT inspection_id, inspected_at, status, decision, risk_level
        FROM inspection_history ORDER BY inspected_at DESC LIMIT %s""",
        (limit,),
    ).fetchall()


def print_rows(title: str, rows: list[tuple[Any, ...]]) -> None:
    print(f"\n{title}")
    print("inspection_id | inspected_at | status | decision | risk_level")
    if not rows:
        print("<таблица пуста>")
        return
    for row in rows:
        print(" | ".join("NULL" if value is None else str(value) for value in row))


def request_json(url: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"} if data is not None else {},
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        if response.status != 200:
            raise RuntimeError(f"Unexpected HTTP status: {response.status}")
        return json.load(response)


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify PostgreSQL history before and after one inspection")
    parser.add_argument("--api-base", default="http://127.0.0.1:8000")
    parser.add_argument("--request", type=Path, default=Path("lab/inspection-request-persistence.json"))
    parser.add_argument("--output-dir", type=Path, default=Path("data"))
    parser.add_argument(
        "--pause-after-before",
        action="store_true",
        help="Pause after printing the initial database state so it can be captured on a screenshot",
    )
    args = parser.parse_args()

    database_url = os.getenv("DATABASE_URL")
    if not database_url:
        raise SystemExit("DATABASE_URL is not set. Load .env.lab before running the script.")

    payload = json.loads(args.request.read_text(encoding="utf-8"))
    run_suffix = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:8]
    inspection_id = f"{payload['migration_id']}-{run_suffix}"
    payload["migration_id"] = inspection_id

    with psycopg.connect(database_url) as connection:
        before_count, before_checksum = table_state(connection)
        before_rows = latest_rows(connection)

    print("=== СОСТОЯНИЕ POSTGRESQL ДО ИНСПЕКЦИИ ===")
    print(f"Количество записей: {before_count}")
    print(f"Контрольная сумма таблицы: {before_checksum}")
    print_rows("Последние записи до инспекции:", before_rows)
    print(f"\nИдентификатор новой инспекции: {inspection_id}")

    if args.pause_after_before:
        input("\nСделайте снимок состояния ДО и нажмите Enter для запуска инспекции...")

    api_result = request_json(f"{args.api_base.rstrip('/')}/api/v1/inspection/run", payload)
    audit_result = request_json(f"{args.api_base.rstrip('/')}/api/v1/audit/verify")

    with psycopg.connect(database_url) as connection:
        after_count, after_checksum = table_state(connection)
        after_rows = latest_rows(connection)
        stored_row = connection.execute(
            """SELECT inspection_id, inspected_at, status, decision, risk_level, payload
            FROM inspection_history WHERE inspection_id = %s""",
            (inspection_id,),
        ).fetchone()

    stored_payload = stored_row[5] if stored_row else None
    payload_hash = (
        hashlib.sha256(
            json.dumps(stored_payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        if stored_payload is not None
        else None
    )
    checks = {
        "api_status_complete": api_result.get("status") == "COMPLETE",
        "row_count_increased_by_one": after_count == before_count + 1,
        "table_checksum_changed": after_checksum != before_checksum,
        "new_row_found": stored_row is not None,
        "database_status_matches_api": stored_row is not None and stored_row[2] == api_result.get("status"),
        "database_decision_matches_api": (
            stored_row is not None and stored_row[3] == api_result.get("result", {}).get("decision")
        ),
        "stored_payload_matches_id": (
            stored_payload is not None and stored_payload.get("inspection_id") == inspection_id
        ),
        "audit_chain_valid": audit_result.get("valid") is True,
    }

    print("\n=== СОСТОЯНИЕ POSTGRESQL ПОСЛЕ ИНСПЕКЦИИ ===")
    print(f"Количество записей: {after_count}")
    print(f"Контрольная сумма таблицы: {after_checksum}")
    print(f"Изменение числа записей: {after_count - before_count:+d}")
    print_rows("Последние записи после инспекции:", after_rows)
    print("\nНовая запись:")
    if stored_row:
        print("inspection_id | inspected_at | status | decision | risk_level | payload_sha256")
        print(" | ".join(str(value) for value in stored_row[:5]) + f" | {payload_hash}")
    else:
        print("<не найдена>")

    print("\nКонтрольные проверки:")
    for name, passed in checks.items():
        print(f"{name}: {'PASS' if passed else 'FAIL'}")

    report = {
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "inspection_id": inspection_id,
        "before": {"row_count": before_count, "table_checksum": before_checksum},
        "after": {"row_count": after_count, "table_checksum": after_checksum},
        "new_record": {
            "status": stored_row[2] if stored_row else None,
            "decision": stored_row[3] if stored_row else None,
            "risk_level": stored_row[4] if stored_row else None,
            "payload_sha256": payload_hash,
        },
        "checks": checks,
        "passed": all(checks.values()),
    }
    args.output_dir.mkdir(parents=True, exist_ok=True)
    output_path = args.output_dir / f"history-persistence-{inspection_id}.json"
    output_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"\nМашинно-читаемый протокол: {output_path}")
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
