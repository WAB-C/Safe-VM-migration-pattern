from __future__ import annotations

import json
import os
import re
from pathlib import Path
from urllib.parse import quote

import psycopg


def expand_time_macros(sql: str) -> str:
    sql = sql.replace("${vm:sqlstring}", "'nir4-test-vm'")
    sql = re.sub(
        r"\$__timeFilter\(inspected_at\)",
        "inspected_at BETWEEN now() - interval '24 hours' AND now()",
        sql,
    )
    return re.sub(
        r"\$__timeGroupAlias\(inspected_at,\s*'5m'\)",
        "date_bin(interval '5 minutes', inspected_at, "
        "timestamp with time zone '1970-01-01 00:00:00+00') AS time",
        sql,
    )


def main() -> None:
    password = os.environ["GRAFANA_DB_PASSWORD"]
    dsn = f"postgresql://grafana_reader:{quote(password)}@127.0.0.1:55432/vm_analysis"
    dashboard_dir = Path("docker/observability/grafana/dashboards")
    checked = 0
    with psycopg.connect(dsn) as connection:
        role, can_select, can_insert = connection.execute(
            "SELECT current_user, "
            "has_table_privilege(current_user, 'inspection_history', 'SELECT'), "
            "has_table_privilege(current_user, 'inspection_history', 'INSERT')"
        ).fetchone()
        if role != "grafana_reader" or not can_select or can_insert:
            raise RuntimeError("Grafana PostgreSQL role does not have the expected read-only privileges")
        print(f"Database role: {role}; SELECT={can_select}; INSERT={can_insert}")
        for path in sorted(dashboard_dir.glob("*.json")):
            dashboard = json.loads(path.read_text(encoding="utf-8"))
            for panel in dashboard.get("panels", []):
                for target in panel.get("targets", []):
                    if panel.get("datasource", {}).get("uid") != "postgresql" or "rawSql" not in target:
                        continue
                    rows = connection.execute(expand_time_macros(target["rawSql"])).fetchall()
                    print(f"{path.name}: {panel['title']}: rows={len(rows)}")
                    checked += 1
    print(f"PostgreSQL dashboard queries checked: {checked}")


if __name__ == "__main__":
    main()
