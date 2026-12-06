from pathlib import Path

import pytest

from app.analyzer import PolicyEngine, PreMigrationAnalyzer, RiskEngine
from app.audit import AuditLogger
from app.baselines import BaselineError, BaselineManager, ConfigurationBaselineStore
from app.inspection import InspectionService, InspectionSnapshotStore
from app.models.baseline import (
    BaselineApprovalRequest,
    BaselineRevocationRequest,
    BaselineStatus,
)
from app.models.migration import CollectedCompatibilityRequest, MigrationCheckRequest
from app.security import configuration_digest
from app.services import CollectionOutcome, CompatibilityService


def _snapshot(inspection_id: str, digest: str, decision: str = "ALLOW", status: str = "COMPLETE") -> dict:
    return {
        "inspection_id": inspection_id,
        "status": status,
        "inspection_request": {
            "migration_id": inspection_id,
            "vm_ref": "demo-vm",
            "source_host_id": "source",
            "destination_host_id": "destination",
        },
        "result": {
            "decision": decision,
            "configuration_digest": digest,
            "security_profile_id": "standard",
            "security_profile_version": "1.0.0",
            "threat_catalog_version": "migration-threats-1.0",
        },
    }


@pytest.fixture
def baseline_components(tmp_path: Path):
    snapshots = InspectionSnapshotStore(tmp_path / "inspections")
    store = ConfigurationBaselineStore(tmp_path / "baselines")
    audit = AuditLogger(tmp_path / "audit.jsonl")
    return snapshots, store, audit, BaselineManager(store, snapshots, audit)


def test_approve_and_automatically_select_active_baseline(baseline_components):
    snapshots, store, audit, manager = baseline_components
    snapshots.save("INSPECT-1", _snapshot("INSPECT-1", "sha256:first"))

    baseline = manager.approve(BaselineApprovalRequest(
        inspection_id="INSPECT-1",
        approved_by="administrator",
        comment="Initial approved state",
    ))
    request = CollectedCompatibilityRequest(
        migration_id="INSPECT-2",
        vm_ref="demo-vm",
        source_host_id="source",
        destination_host_id="destination",
    )
    effective, selected = manager.apply_active(request)

    assert baseline.status is BaselineStatus.ACTIVE
    assert store.active_for("demo-vm", "source", "destination") == baseline
    assert selected == baseline
    assert effective.approved_configuration_digest == "sha256:first"
    assert audit.verify_chain() is True


def test_new_approval_supersedes_previous_baseline(baseline_components):
    snapshots, store, _, manager = baseline_components
    snapshots.save("INSPECT-1", _snapshot("INSPECT-1", "sha256:first"))
    first = manager.approve(BaselineApprovalRequest(
        inspection_id="INSPECT-1", approved_by="administrator"
    ))
    snapshots.save("INSPECT-2", _snapshot("INSPECT-2", "sha256:second"))

    second = manager.approve(BaselineApprovalRequest(
        inspection_id="INSPECT-2", approved_by="administrator"
    ))

    previous = store.load(first.baseline_id)
    assert previous.status is BaselineStatus.SUPERSEDED
    assert previous.superseded_by == second.baseline_id
    assert store.active_for("demo-vm", "source", "destination") == second


def test_revoked_baseline_is_not_selected(baseline_components):
    snapshots, store, audit, manager = baseline_components
    snapshots.save("INSPECT-1", _snapshot("INSPECT-1", "sha256:first"))
    baseline = manager.approve(BaselineApprovalRequest(
        inspection_id="INSPECT-1", approved_by="administrator"
    ))

    revoked = manager.revoke(baseline.baseline_id, BaselineRevocationRequest(
        revoked_by="security-officer",
        reason="Configuration is no longer approved",
    ))

    assert revoked.status is BaselineStatus.REVOKED
    assert store.active_for("demo-vm", "source", "destination") is None
    assert audit.verify_chain() is True


@pytest.mark.parametrize(
    ("decision", "status"),
    [("BLOCK", "COMPLETE"), ("ALLOW", "DATA_UNAVAILABLE")],
)
def test_unsafe_or_incomplete_inspection_cannot_be_approved(
    baseline_components, decision, status
):
    snapshots, _, _, manager = baseline_components
    snapshots.save("INSPECT-BAD", _snapshot("INSPECT-BAD", "sha256:bad", decision, status))

    with pytest.raises(BaselineError):
        manager.approve(BaselineApprovalRequest(
            inspection_id="INSPECT-BAD", approved_by="administrator"
        ))


def test_active_server_baseline_overrides_client_supplied_digest(baseline_components):
    snapshots, _, _, manager = baseline_components
    snapshots.save("INSPECT-1", _snapshot("INSPECT-1", "sha256:stored"))
    manager.approve(BaselineApprovalRequest(
        inspection_id="INSPECT-1", approved_by="administrator"
    ))
    request = CollectedCompatibilityRequest(
        migration_id="INSPECT-2",
        vm_ref="demo-vm",
        source_host_id="source",
        destination_host_id="destination",
        approved_configuration_digest="sha256:explicit",
    )

    effective, selected = manager.apply_active(request)

    assert effective.approved_configuration_digest == "sha256:stored"
    assert selected is not None


def test_inspection_automatically_detects_drift_from_active_baseline(
    baseline_components, load_profile
):
    snapshots, _, audit, manager = baseline_components
    original = MigrationCheckRequest.model_validate(load_profile("compatible.json"))
    snapshots.save("INSPECT-1", _snapshot(
        "INSPECT-1", configuration_digest(original)
    ))
    baseline = manager.approve(BaselineApprovalRequest(
        inspection_id="INSPECT-1", approved_by="administrator"
    ))
    changed = original.model_copy(deep=True)
    changed.vm.memory_mb += 512

    class ChangedCollection:
        @staticmethod
        def collect_with_metadata(request):
            canonical = changed.model_copy(update={
                "migration_id": request.migration_id,
                "approved_configuration_digest": request.approved_configuration_digest,
            })
            return CollectionOutcome(canonical, [])

    compatibility = CompatibilityService(
        analyzer=PreMigrationAnalyzer.default(),
        risk_engine=RiskEngine(),
        policy_engine=PolicyEngine(),
        audit_logger=audit,
    )
    inspection = InspectionService(
        collection=ChangedCollection(),
        compatibility=compatibility,
        store=snapshots,
        baselines=manager,
    )

    result = inspection.run(CollectedCompatibilityRequest(
        migration_id="INSPECT-2",
        vm_ref="demo-vm",
        source_host_id="source",
        destination_host_id="destination",
    ))

    assert result["selected_baseline"]["baseline_id"] == baseline.baseline_id
    assert "SEC-11" in {item["rule_id"] for item in result["result"]["issues"]}
    assert result["result"]["decision"] == "BLOCK"
