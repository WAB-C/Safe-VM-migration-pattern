from __future__ import annotations

import json
import logging
from typing import Any, Protocol


class HistoryStore(Protocol):
    def save(self, snapshot: dict[str, Any]) -> None: ...
    def list(self, limit: int = 100) -> list[dict[str, Any]]: ...


class NullHistoryStore:
    def save(self, snapshot: dict[str, Any]) -> None:
        return None

    def list(self, limit: int = 100) -> list[dict[str, Any]]:
        return []


class PostgresHistoryStore:
    def __init__(self, dsn: str) -> None:
        import psycopg

        self.psycopg = psycopg
        self.dsn = dsn
        with self.psycopg.connect(self.dsn) as connection:
            connection.execute("""CREATE TABLE IF NOT EXISTS inspection_history (
                inspection_id text PRIMARY KEY, inspected_at timestamptz NOT NULL, status text NOT NULL,
                decision text, risk_level text, correlation_id text, payload jsonb NOT NULL)""")

    def save(self, snapshot: dict[str, Any]) -> None:
        result = snapshot.get("result", {})
        with self.psycopg.connect(self.dsn) as connection:
            connection.execute("""INSERT INTO inspection_history
                (inspection_id, inspected_at, status, decision, risk_level, correlation_id, payload)
                VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
                ON CONFLICT (inspection_id) DO UPDATE SET inspected_at=EXCLUDED.inspected_at,
                status=EXCLUDED.status, decision=EXCLUDED.decision, risk_level=EXCLUDED.risk_level,
                correlation_id=EXCLUDED.correlation_id, payload=EXCLUDED.payload""",
                (snapshot["inspection_id"], snapshot["inspected_at"], snapshot["status"], result.get("decision"),
                 result.get("risk_level"), result.get("correlation_id"),
                 json.dumps(snapshot, ensure_ascii=False, default=str)))

    def list(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.psycopg.connect(self.dsn) as connection:
            rows = connection.execute("""SELECT inspection_id, inspected_at, status, decision, risk_level,
                correlation_id FROM inspection_history ORDER BY inspected_at DESC LIMIT %s""", (limit,)).fetchall()
        return [{"inspection_id": r[0], "inspected_at": r[1].isoformat(), "status": r[2], "decision": r[3],
                 "risk_level": r[4], "correlation_id": r[5]} for r in rows]


def create_history_store(dsn: str | None) -> HistoryStore:
    if not dsn:
        return NullHistoryStore()
    try:
        return PostgresHistoryStore(dsn)
    except Exception:
        logging.getLogger(__name__).exception("PostgreSQL history unavailable; continuing without it")
        return NullHistoryStore()
