from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app

PROJECT_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def load_profile():
    def _load(name: str) -> dict:
        return json.loads((PROJECT_ROOT / "profiles" / name).read_text(encoding="utf-8"))

    return _load


@pytest.fixture
def client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(tmp_path / "audit.jsonl"))
