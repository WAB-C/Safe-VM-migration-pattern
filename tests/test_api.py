import json


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_invalid_request_returns_422(client, load_profile):
    payload = load_profile("compatible.json")
    payload["vm"]["memory_mb"] = 0
    assert client.post("/api/v1/compatibility/check", json=payload).status_code == 422


def test_multiple_issues_and_audit(client, load_profile, tmp_path):
    payload = load_profile("compatible.json")
    payload["destination"]["cpu"]["features"] = []
    payload["destination"]["memory_mb"] = 1
    result = client.post("/api/v1/compatibility/check", json=payload).json()
    assert result["decision"] == "BLOCK"
    assert len(result["issues"]) >= 3
    audit_file = tmp_path / "audit.jsonl"
    records = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()]
    assert records[-1]["migration_id"] == payload["migration_id"]
    assert records[-1]["decision"] == "BLOCK"


def test_openapi_uses_requested_docs_path(client):
    docs = client.get("/api/docs")
    assert docs.status_code == 200
    assert "Получить статус" in docs.text
    assert "Проверить аудит" in docs.text
    assert "Документация" in docs.text
    assert "section.models" in docs.text
    assert ".responses-table:not(.live-responses-table)" in docs.text
    assert '"tryItOutEnabled": true' in docs.text
    openapi = client.get("/api/openapi.json")
    assert openapi.status_code == 200
    assert "200" in openapi.json()["paths"]["/api/v1/compatibility/check"]["post"]["responses"]
    assert openapi.json()["info"]["title"] == client.app.title


def test_request_from_mvp_specification_blocks_missing_avx2(client):
    payload = {
        "migration_id": "MIG-001",
        "vm": {
            "name": "test-vm",
            "os": "Ubuntu 24.04",
            "memory_mb": 4096,
            "cpu": {
                "vendor": "Intel",
                "model": "Xeon",
                "features": ["sse4.2", "avx", "avx2", "aes", "nx"],
            },
        },
        "source": {"host": "kvm-source", "hypervisor": "kvm", "version": "8.2"},
        "destination": {
            "host": "kvm-destination",
            "hypervisor": "kvm",
            "version": "8.2",
            "cpu": {
                "vendor": "Intel",
                "model": "Xeon",
                "features": ["sse4.2", "avx", "aes", "nx"],
            },
        },
    }
    response = client.post("/api/v1/compatibility/check", json=payload)
    assert response.status_code == 200
    result = response.json()
    assert result["migration_id"] == "MIG-001"
    assert result["decision"] == "BLOCK"
    assert result["risk_level"] == "CRITICAL"
    assert result["compatibility"] is False
    assert any(item["rule_id"] == "BR-01" and "avx2" in item["message"] for item in result["issues"])
