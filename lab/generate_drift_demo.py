from __future__ import annotations

import argparse
import copy
import os
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import psycopg

PREFIX = "DEMO-DRIFT-"
DEMO_VM_NAME = "nir4-drift-demo"


def load_baseline(connection: psycopg.Connection) -> dict:
    row = connection.execute(
        "SELECT payload FROM inspection_history "
        "WHERE inspection_id NOT LIKE %s AND status <> 'COLLECTION_ERROR' "
        "ORDER BY inspected_at DESC LIMIT 1",
        (f"{PREFIX}%",),
    ).fetchone()
    if row is None:
        raise RuntimeError("A successful real inspection is required before generating the demo")
    return row[0]


def save_snapshot(connection: psycopg.Connection, payload: dict) -> None:
    result = payload.get("result", {})
    connection.execute(
        """INSERT INTO inspection_history
        (inspection_id, inspected_at, status, decision, risk_level, correlation_id, payload)
        VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
        ON CONFLICT (inspection_id) DO UPDATE SET inspected_at=EXCLUDED.inspected_at,
        status=EXCLUDED.status, decision=EXCLUDED.decision, risk_level=EXCLUDED.risk_level,
        correlation_id=EXCLUDED.correlation_id, payload=EXCLUDED.payload""",
        (
            payload["inspection_id"],
            payload["inspected_at"],
            payload["status"],
            result.get("decision"),
            result.get("risk_level"),
            result.get("correlation_id"),
            psycopg.types.json.Jsonb(payload),
        ),
    )


def generate(connection: psycopg.Connection) -> None:
    baseline = copy.deepcopy(load_baseline(connection))
    deleted = connection.execute(
        "DELETE FROM inspection_history WHERE inspection_id LIKE %s", (f"{PREFIX}%",)
    ).rowcount
    vm = baseline["request"]["vm"]
    vm["id"] = None
    vm["name"] = DEMO_VM_NAME
    baseline["demo"] = True
    baseline["demo_scenario"] = "configuration-drift-dashboard"
    baseline["status"] = "DEMO"
    baseline.setdefault("result", {})["decision"] = "DEMO"
    baseline["result"]["risk_level"] = "DEMO"
    baseline["result"]["status"] = "DEMO"

    baseline_vm = copy.deepcopy(baseline["request"]["vm"])
    snapshots: list[tuple[str, str, int, dict]] = [
        ("С0", "baseline", 0, copy.deepcopy(baseline))
    ]

    current = copy.deepcopy(baseline)
    current["request"]["vm"]["vcpu_count"] = int(current["request"]["vm"].get("vcpu_count", 1)) + 1
    current["request"]["vm"]["memory_mb"] = int(current["request"]["vm"].get("memory_mb", 512)) + 256
    snapshots.append(("С1", "resources", 1, copy.deepcopy(current)))

    current["request"]["vm"].setdefault("disks", []).append(
        {"target": "vdb", "bus": "virtio", "source": "/demo/drift-disk.qcow2",
         "format": "qcow2", "size_mb": 128, "required": True}
    )
    snapshots.append(("С2", "disk", 2, copy.deepcopy(current)))

    current["request"]["vm"].setdefault("networks", []).append(
        {"network": "isolated-demo", "required": True}
    )
    snapshots.append(("С3", "network", 3, copy.deepcopy(current)))

    current["request"]["vm"].setdefault("virtual_devices", []).append(
        {"type": "tpm", "model": "tpm-crb", "required": True}
    )
    snapshots.append(("С4", "device", 4, copy.deepcopy(current)))

    current["request"]["vm"]["secure_boot"] = True
    current["request"]["vm"]["virtual_tpm"] = True
    snapshots.append(("С5", "security", 5, copy.deepcopy(current)))

    features = current["request"]["vm"].setdefault("cpu", {}).setdefault("required_features", [])
    if "aes" not in features:
        features.append("aes")
    snapshots.append(("С6", "cpu", 6, copy.deepcopy(current)))

    current["request"]["vm"] = copy.deepcopy(baseline_vm)
    snapshots.append(("С7", "remediation", 0, copy.deepcopy(current)))

    started_at = datetime.now(timezone.utc) - timedelta(minutes=len(snapshots))
    for index, (stage, scenario, drift_score, snapshot) in enumerate(snapshots):
        snapshot["inspection_id"] = f"{PREFIX}{index:02d}-{stage}-{scenario.upper()}"
        snapshot["inspected_at"] = (started_at + timedelta(minutes=index)).isoformat()
        snapshot["demo_stage"] = stage
        snapshot["demo_change"] = scenario
        snapshot["demo_drift_score"] = drift_score
        snapshot["result"]["migration_id"] = snapshot["inspection_id"]
        snapshot["result"]["correlation_id"] = str(uuid4())
        save_snapshot(connection, snapshot)
    print(
        f"Replaced {deleted} previous DEMO snapshots. "
        f"Generated {len(snapshots)} DEMO snapshots (С0-С7), "
        f"{len(snapshots) - 1} transitions and a remediation point"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate clearly marked configuration-drift demo snapshots")
    parser.add_argument("--cleanup", action="store_true", help="Delete only DEMO-DRIFT-* snapshots")
    args = parser.parse_args()
    with psycopg.connect(os.environ["DATABASE_URL"]) as connection:
        if args.cleanup:
            deleted = connection.execute(
                "DELETE FROM inspection_history WHERE inspection_id LIKE %s", (f"{PREFIX}%",)
            ).rowcount
            print(f"Deleted {deleted} DEMO snapshots")
        else:
            generate(connection)


if __name__ == "__main__":
    main()
