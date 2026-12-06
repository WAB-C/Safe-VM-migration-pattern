import json

import pytest

from app.analyzer import PolicyEngine, PreMigrationAnalyzer, RiskEngine
from app.audit import AuditLogger
from app.baselines import BaselineManager, ConfigurationBaselineStore
from app.inspection import InspectionService, InspectionSnapshotStore
from app.models.baseline import BaselineApprovalRequest
from app.models.migration import CollectedCompatibilityRequest, MigrationCheckRequest
from app.security import (
    SignatureError,
    generate_key_pair,
    load_signature_service,
)
from app.services import CollectionOutcome, CompatibilityService


@pytest.fixture
def signature_service(tmp_path):
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    generate_key_pair(private_key, public_key)
    return load_signature_service(private_key, public_key, required=True)


def test_ed25519_signature_detects_payload_change(signature_service):
    payload = {"inspection_id": "I-1", "decision": "ALLOW", "score": 12.5}

    signature = signature_service.sign(payload)

    assert signature_service.verify(payload, signature) is True
    payload["decision"] = "BLOCK"
    assert signature_service.verify(payload, signature) is False


def test_public_key_verifies_without_private_key(tmp_path):
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    generate_key_pair(private_key, public_key)
    signer = load_signature_service(private_key, public_key)
    verifier = load_signature_service(None, public_key, required=True)
    payload = {"value": "protected"}

    signature = signer.sign(payload)

    assert verifier.signing_enabled is False
    assert verifier.verify(payload, signature) is True


def test_key_generation_does_not_overwrite_existing_keys(tmp_path):
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    generate_key_pair(private_key, public_key)

    with pytest.raises(SignatureError, match="Refusing to overwrite"):
        generate_key_pair(private_key, public_key)


def test_compatibility_result_is_signed(signature_service, load_profile, tmp_path):
    service = CompatibilityService(
        analyzer=PreMigrationAnalyzer.default(),
        risk_engine=RiskEngine(),
        policy_engine=PolicyEngine(),
        audit_logger=AuditLogger(tmp_path / "audit.jsonl"),
        signatures=signature_service,
    )

    result = service.check(MigrationCheckRequest.model_validate(load_profile("compatible.json")))

    assert result.signature is not None
    assert signature_service.verify(result.model_dump(mode="json"), result.signature) is True
    changed = result.model_dump(mode="json")
    changed["decision"] = "BLOCK"
    assert signature_service.verify(changed, result.signature) is False


def test_signed_baseline_rejects_file_tampering(signature_service, tmp_path):
    snapshots = InspectionSnapshotStore(tmp_path / "inspections")
    store = ConfigurationBaselineStore(
        tmp_path / "baselines", signatures=signature_service, require_signatures=True
    )
    audit = AuditLogger(tmp_path / "audit.jsonl")
    manager = BaselineManager(store, snapshots, audit, signatures=signature_service)
    snapshots.save("INSPECT-1", {
        "inspection_id": "INSPECT-1",
        "status": "COMPLETE",
        "inspection_request": {
            "migration_id": "INSPECT-1",
            "vm_ref": "demo-vm",
            "source_host_id": "source",
            "destination_host_id": "destination",
        },
        "result": {
            "decision": "ALLOW",
            "configuration_digest": "sha256:configuration",
        },
    })
    baseline = manager.approve(BaselineApprovalRequest(
        inspection_id="INSPECT-1", approved_by="administrator"
    ))
    path = tmp_path / "baselines" / f"{baseline.baseline_id}.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["approved_by"] = "attacker"
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    with pytest.raises(SignatureError, match="signature is invalid"):
        store.load(baseline.baseline_id)


def test_full_inspection_snapshot_is_signed(signature_service, load_profile, tmp_path):
    canonical = MigrationCheckRequest.model_validate(load_profile("compatible.json"))

    class StaticCollection:
        @staticmethod
        def collect_with_metadata(request):
            return CollectionOutcome(canonical.model_copy(update={
                "migration_id": request.migration_id,
                "approved_configuration_digest": request.approved_configuration_digest,
            }), [])

    audit = AuditLogger(tmp_path / "audit.jsonl")
    compatibility = CompatibilityService(
        analyzer=PreMigrationAnalyzer.default(),
        risk_engine=RiskEngine(),
        policy_engine=PolicyEngine(),
        audit_logger=audit,
        signatures=signature_service,
    )
    store = InspectionSnapshotStore(tmp_path / "inspections")
    inspection = InspectionService(
        collection=StaticCollection(),
        compatibility=compatibility,
        store=store,
        signatures=signature_service,
    )

    snapshot = inspection.run(CollectedCompatibilityRequest(
        migration_id="SIGNED-INSPECTION",
        vm_ref="demo-vm",
        source_host_id="source",
        destination_host_id="destination",
    ))
    saved = store.load("SIGNED-INSPECTION")

    assert snapshot["signature"] == saved["signature"]
    assert signature_service.verify(saved, saved["signature"]) is True
    saved["result"]["decision"] = "BLOCK"
    assert signature_service.verify(saved, saved["signature"]) is False
