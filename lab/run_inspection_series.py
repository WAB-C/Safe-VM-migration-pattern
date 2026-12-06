from __future__ import annotations

import argparse
import json
import statistics
import time
import urllib.request
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description="Run a repeatable series of read-only VM inspections")
    parser.add_argument("--url", default="http://localhost:8000/api/v1/inspection/run")
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=30)
    parser.add_argument("--output", type=Path, default=Path("data/inspection-series.json"))
    args = parser.parse_args()
    base = json.loads(args.request.read_text(encoding="utf-8"))
    samples: list[dict] = []
    for index in range(args.runs):
        payload = dict(base)
        payload["migration_id"] = f"{base['migration_id']}-{index + 1:03d}"
        body = json.dumps(payload).encode()
        started = time.perf_counter()
        request = urllib.request.Request(args.url, data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=120) as response:
            result = json.load(response)
        samples.append({"run": index + 1, "duration_seconds": time.perf_counter() - started,
                        "status": result.get("status"), "http_status": response.status})
    durations = sorted(sample["duration_seconds"] for sample in samples)
    p95 = durations[max(0, int(len(durations) * 0.95) - 1)]
    report = {"runs": args.runs, "mean_seconds": statistics.mean(durations), "p95_seconds": p95, "samples": samples}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "samples"}, ensure_ascii=False))


if __name__ == "__main__":
    main()
