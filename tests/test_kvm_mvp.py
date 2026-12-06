import hashlib
import json

from app.audit import AuditLogger
from app.collectors import HostRegistry, RegisteredHost
from app.main import create_app
from app.security import ConfigIntegrityVerifier, generate_manifest
from app.services import CollectionService
from tests.test_collection_api import FakeCollector


def test_vmware_and_hyperv_are_out_of_scope(client, load_profile):
    payload = load_profile("compatible.json")
    payload["destination"]["hypervisor"] = "vmware"
    response = client.post("/api/v1/compatibility/check", json=payload)
    assert response.status_code == 200
    result = response.json()
    assert result["decision"] == "BLOCK"
    assert any(item["rule_id"] == "BR-07" for item in result["issues"])


def test_audit_chain_is_verifiable(client, load_profile, tmp_path):
    payload = load_profile("compatible.json")
    client.post("/api/v1/compatibility/check", json=payload)
    payload["migration_id"] = "MIG-SECOND"
    client.post("/api/v1/compatibility/check", json=payload)
    audit_path = tmp_path / "audit.jsonl"
    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert records[0]["previous_hash"] is None
    assert records[1]["previous_hash"] == records[0]["record_hash"]
    assert AuditLogger(audit_path).verify_chain() is True
    assert client.get("/api/v1/audit/verify").json() == {"valid": True}

    tampered = audit_path.read_text(encoding="utf-8").replace('"decision":"ALLOW"', '"decision":"BLOCK"', 1)
    audit_path.write_text(tampered, encoding="utf-8")
    assert AuditLogger(audit_path).verify_chain() is False


def test_secure_mode_blocks_incomplete_destination(load_profile, tmp_path, monkeypatch):
    monkeypatch.setenv("SECURE_MODE", "true")
    monkeypatch.setenv("SECURITY_INTEGRITY_KEY", "test-integrity-key-0123456789abcdef")
    monkeypatch.setenv("SECURITY_PROJECT_ROOT", str(tmp_path))
    matrix = tmp_path / "config" / "compatibility_matrix.json"
    hosts = tmp_path / "config" / "hosts.json"
    matrix.parent.mkdir(parents=True)
    matrix.write_text("{}\n", encoding="utf-8")
    hosts.write_text('{"hosts": []}\n', encoding="utf-8")
    key = b"test-integrity-key-0123456789abcdef"
    generate_manifest(tmp_path, [matrix, hosts], tmp_path / "config" / "security-manifest.json", key)
    app = create_app(tmp_path / "audit.jsonl")
    from fastapi.testclient import TestClient

    payload = load_profile("compatible.json")
    payload["destination"].pop("memory_mb")
    response = TestClient(app).post("/api/v1/compatibility/check", json=payload)
    assert response.status_code == 200
    result = response.json()
    assert result["decision"] == "BLOCK"
    assert any(item["rule_id"] == "BR-00" for item in result["issues"])


def test_hmac_audit_rejects_tampering_and_plain_hash_recalculation(load_profile, tmp_path):
    from app.analyzer import PolicyEngine, PreMigrationAnalyzer, RiskEngine
    from app.models.migration import MigrationCheckRequest
    from app.observability import Observability
    from app.services import CompatibilityService

    key = b"audit-test-key-0123456789abcdef0123"
    path = tmp_path / "audit-hmac.jsonl"
    logger = AuditLogger(path, hmac_key=key, require_hmac=True)
    service = CompatibilityService(
        analyzer=PreMigrationAnalyzer.default(), risk_engine=RiskEngine(), policy_engine=PolicyEngine(),
        audit_logger=logger, metrics=Observability(),
    )
    service.check(MigrationCheckRequest.model_validate(load_profile("compatible.json")))
    assert logger.verify_chain() is True

    record = json.loads(path.read_text(encoding="utf-8"))
    record["decision"] = "BLOCK"
    record["integrity_algorithm"] = "SHA-256"
    unsigned = dict(record)
    unsigned.pop("record_hash", None)
    payload = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    record["record_hash"] = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    path.write_text(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    assert logger.verify_chain() is False


def test_security_manifest_detects_protected_file_tampering(tmp_path):
    key = b"manifest-test-key-0123456789abcdef01"
    protected = tmp_path / "config" / "compatibility_matrix.json"
    protected.parent.mkdir(parents=True)
    protected.write_text('{"version": 1}\n', encoding="utf-8")
    manifest = tmp_path / "config" / "security-manifest.json"
    generate_manifest(tmp_path, [protected], manifest, key)
    verifier = ConfigIntegrityVerifier(tmp_path, manifest, key)
    assert verifier.verify().valid is True

    protected.write_text('{"version": 2}\n', encoding="utf-8")
    report = verifier.verify()
    assert report.valid is False
    assert "file_digest_invalid:config/compatibility_matrix.json" in report.errors


def test_secure_api_fails_closed_after_configuration_tampering(load_profile, tmp_path, monkeypatch):
    key_text = "runtime-integrity-key-0123456789abcdef"
    monkeypatch.setenv("SECURE_MODE", "true")
    monkeypatch.setenv("SECURITY_INTEGRITY_KEY", key_text)
    monkeypatch.setenv("SECURITY_PROJECT_ROOT", str(tmp_path))
    matrix = tmp_path / "config" / "compatibility_matrix.json"
    hosts = tmp_path / "config" / "hosts.json"
    matrix.parent.mkdir(parents=True)
    matrix.write_text("{}\n", encoding="utf-8")
    hosts.write_text('{"hosts": []}\n', encoding="utf-8")
    generate_manifest(tmp_path, [matrix, hosts], tmp_path / "config" / "security-manifest.json", key_text.encode())
    from fastapi.testclient import TestClient

    client = TestClient(create_app(tmp_path / "audit.jsonl"))
    assert client.get("/api/v1/security/integrity").json()["valid"] is True
    matrix.write_text('{"tampered": true}\n', encoding="utf-8")
    integrity = client.get("/api/v1/security/integrity").json()
    assert integrity["valid"] is False
    response = client.post("/api/v1/compatibility/check", json=load_profile("compatible.json"))
    assert response.status_code == 503
    assert response.json()["detail"] == "Целостность защитной конфигурации нарушена"


def test_inspection_snapshot_and_html_report(tmp_path):
    app = create_app(tmp_path / "audit.jsonl")
    collection = CollectionService(
        HostRegistry(
            hosts=[
                RegisteredHost(id="source", uri="source"),
                RegisteredHost(id="destination", uri="destination"),
            ]
        ),
        collector_factory=FakeCollector,
    )
    app.state.collection_service = collection
    app.state.inspection_service.collection = collection
    from fastapi.testclient import TestClient

    request = {
        "migration_id": "INSPECT-001",
        "vm_ref": "vm-001",
        "source_host_id": "source",
        "destination_host_id": "destination",
    }
    client = TestClient(app)
    response = client.post("/api/v1/inspection/run", json=request)
    assert response.status_code == 200
    assert response.json()["status"] == "COMPLETE"
    assert client.get("/api/v1/inspection/INSPECT-001").status_code == 200
    report = client.get("/api/v1/inspection/INSPECT-001/report")
    assert report.status_code == 200
    assert "Инспекция виртуальной машины" in report.text
    metrics = client.get("/metrics").text
    assert 'assessment_decisions_total{decision="ALLOW_WITH_WARNING"} 1.0' in metrics


def test_inspection_saves_collection_error_for_unknown_host(tmp_path):
    app = create_app(tmp_path / "audit.jsonl")
    from fastapi.testclient import TestClient

    client = TestClient(app)
    response = client.post(
        "/api/v1/inspection/run",
        json={
            "migration_id": "INSPECT-ERROR-001",
            "vm_ref": "vm-001",
            "source_host_id": "unknown",
            "destination_host_id": "unknown",
        },
    )

    assert response.status_code == 200
    assert response.json()["status"] == "COLLECTION_ERROR"
    saved = client.get("/api/v1/inspection/INSPECT-ERROR-001")
    assert saved.status_code == 200
    assert saved.json()["status"] == "COLLECTION_ERROR"


def test_security_findings_block_insecure_destination(client, load_profile):
    payload = load_profile("compatible.json")
    payload["vm"]["secure_boot"] = True
    payload["vm"]["virtual_tpm"] = True
    payload["vm"]["pci_devices"] = ["0000:00:01.0"]
    payload["destination"]["secure_boot"] = False
    payload["destination"]["virtual_tpm_supported"] = False
    payload["destination"]["iommu"] = False
    payload["destination"]["connection_read_only"] = False
    payload["destination"]["trust_level"] = "untrusted"
    result = client.post("/api/v1/compatibility/check", json=payload).json()
    assert result["security_decision"] == "BLOCK"
    assert result["security_risk"] == "CRITICAL"
    assert result["decision"] == "BLOCK"
    assert {item["rule_id"] for item in result["security_findings"]} >= {
        "SEC-01", "SEC-02", "SEC-03", "SEC-04", "SEC-05"
    }


def test_all_25_protocol_scenarios_return_expected_decisions(client, load_profile):
    import copy

    from lab.run_security_scenarios import scenarios

    base = load_profile("compatible.json")
    suite = scenarios()
    assert len(suite) == 25
    assert len({item.code for item in suite}) == 25
    for scenario in suite:
        payload = copy.deepcopy(base)
        scenario.mutation(payload)
        payload["migration_id"] = f"TEST-{scenario.code}"
        response = client.post("/api/v1/compatibility/check", json=payload)
        assert response.status_code == 200, scenario.code
        result = response.json()
        rules = {item["rule_id"] for item in result["issues"]}
        assert result["decision"] == scenario.expected_decision, scenario.code
        assert scenario.expected_rules.issubset(rules), scenario.code
