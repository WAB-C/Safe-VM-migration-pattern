"""Wait until the optional PostgreSQL history backend is ready."""

from __future__ import annotations

import argparse
import os
import sys
import time

import psycopg


def wait_for_postgres(database_url: str, timeout: float, interval: float) -> bool:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with psycopg.connect(database_url, connect_timeout=3):
                return True
        except psycopg.Error as exc:
            last_error = exc
            time.sleep(interval)
    if last_error is not None:
        print(f"PostgreSQL did not become ready: {last_error}", file=sys.stderr)
    return False


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--interval", type=float, default=2.0)
    args = parser.parse_args()

    database_url = os.getenv("DATABASE_URL")
    if not database_url:
        print("DATABASE_URL is not set; PostgreSQL readiness check skipped")
        return 0
    if wait_for_postgres(database_url, args.timeout, args.interval):
        print("PostgreSQL is ready")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
