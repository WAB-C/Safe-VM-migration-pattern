from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol
from uuid import uuid4

from app.audit import AuditLogger
from app.models.baseline import (
    BaselineApprovalRequest,
    BaselineRevocationRequest,
    BaselineStatus,
    ConfigurationBaseline,
)
from app.models.migration import CollectedCompatibilityRequest
from app.security import Ed25519SignatureService, SignatureError


class BaselineError(ValueError):
    pass


class SnapshotReader(Protocol):
    def load(self, inspection_id: str) -> dict[str, Any]: ...


class ConfigurationBaselineStore:
    def __init__(
        self,
        directory: Path,
        signatures: Ed25519SignatureService | None = None,
        require_signatures: bool = False,
    ) -> None:
        self.directory = directory
        self.signatures = signatures
        self.require_signatures = require_signatures
        self.directory.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    def save(self, baseline: ConfigurationBaseline) -> None:
        with self._lock:
            self._verify(baseline)
            target = self.directory / f"{baseline.baseline_id}.json"
            temporary = target.with_suffix(".json.tmp")
            temporary.write_text(
                json.dumps(baseline.model_dump(mode="json"), ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            temporary.replace(target)

    def load(self, baseline_id: str) -> ConfigurationBaseline:
        if not re.fullmatch(r"BASE-[0-9a-f-]{36}", baseline_id):
            raise BaselineError("Invalid baseline identifier")
        path = self.directory / f"{baseline_id}.json"
        if not path.is_file():
            raise FileNotFoundError(baseline_id)
        baseline = ConfigurationBaseline.model_validate_json(path.read_text(encoding="utf-8"))
        self._verify(baseline)
        return baseline

    def list(self) -> list[ConfigurationBaseline]:
        with self._lock:
            items = []
            for path in self.directory.glob("BASE-*.json"):
                baseline = ConfigurationBaseline.model_validate_json(path.read_text(encoding="utf-8"))
                self._verify(baseline)
                items.append(baseline)
        return sorted(items, key=lambda item: item.approved_at, reverse=True)

    def active_for(
        self,
        vm_ref: str,
        source_host_id: str,
        destination_host_id: str,
    ) -> ConfigurationBaseline | None:
        return next((
            item for item in self.list()
            if item.status is BaselineStatus.ACTIVE
            and item.vm_ref == vm_ref
            and item.source_host_id == source_host_id
            and item.destination_host_id == destination_host_id
        ), None)

    def _verify(self, baseline: ConfigurationBaseline) -> None:
        if baseline.signature is None:
            if self.require_signatures:
                raise SignatureError("Configuration baseline is not signed")
            return
        if self.signatures is None or not self.signatures.verify(
            baseline.model_dump(mode="json"), baseline.signature
        ):
            raise SignatureError("Configuration baseline signature is invalid")


class BaselineManager:
    def __init__(
        self,
        store: ConfigurationBaselineStore,
        snapshots: SnapshotReader,
        audit: AuditLogger,
        signatures: Ed25519SignatureService | None = None,
    ) -> None:
        self.store = store
        self.snapshots = snapshots
        self.audit = audit
        self.signatures = signatures
        self._lock = threading.RLock()

    def approve(self, request: BaselineApprovalRequest) -> ConfigurationBaseline:
        snapshot = self.snapshots.load(request.inspection_id)
        result = snapshot.get("result") or {}
        if snapshot.get("status") != "COMPLETE":
            raise BaselineError("Only a COMPLETE inspection can become a baseline")
        if result.get("decision") == "BLOCK":
            raise BaselineError("A blocked inspection cannot become an approved baseline")
        digest = result.get("configuration_digest")
        if not isinstance(digest, str):
            raise BaselineError("Inspection does not contain a configuration digest")
        vm_ref, source_host_id, destination_host_id = self._identity(snapshot)
        now = datetime.now(timezone.utc)
        baseline = ConfigurationBaseline(
            baseline_id=f"BASE-{uuid4()}",
            status=BaselineStatus.ACTIVE,
            vm_ref=vm_ref,
            source_host_id=source_host_id,
            destination_host_id=destination_host_id,
            configuration_digest=digest,
            source_inspection_id=request.inspection_id,
            approved_at=now,
            approved_by=request.approved_by,
            comment=request.comment,
            security_profile_id=result.get("security_profile_id"),
            security_profile_version=result.get("security_profile_version"),
            threat_catalog_version=result.get("threat_catalog_version"),
        )
        with self._lock:
            previous = self.store.active_for(vm_ref, source_host_id, destination_host_id)
            if previous is not None:
                previous.status = BaselineStatus.SUPERSEDED
                previous.superseded_by = baseline.baseline_id
                self._sign(previous)
                self.store.save(previous)
            self._sign(baseline)
            self.store.save(baseline)
            self.audit.write_control_event("BASELINE_APPROVED", baseline.model_dump(mode="json"))
        return baseline

    def revoke(
        self,
        baseline_id: str,
        request: BaselineRevocationRequest,
    ) -> ConfigurationBaseline:
        with self._lock:
            baseline = self.store.load(baseline_id)
            if baseline.status is not BaselineStatus.ACTIVE:
                raise BaselineError("Only an active baseline can be revoked")
            baseline.status = BaselineStatus.REVOKED
            baseline.revoked_at = datetime.now(timezone.utc)
            baseline.revoked_by = request.revoked_by
            baseline.revocation_reason = request.reason
            self._sign(baseline)
            self.store.save(baseline)
            self.audit.write_control_event("BASELINE_REVOKED", baseline.model_dump(mode="json"))
        return baseline

    def apply_active(
        self,
        request: CollectedCompatibilityRequest,
    ) -> tuple[CollectedCompatibilityRequest, ConfigurationBaseline | None]:
        baseline = self.store.active_for(
            request.vm_ref,
            request.source_host_id,
            request.destination_host_id,
        )
        if baseline is None:
            return request, None
        return request.model_copy(update={
            "approved_configuration_digest": baseline.configuration_digest,
        }), baseline

    def _sign(self, baseline: ConfigurationBaseline) -> None:
        if self.signatures is not None and self.signatures.signing_enabled:
            baseline.signature = self.signatures.sign(baseline.model_dump(mode="json"))

    @staticmethod
    def _identity(snapshot: dict[str, Any]) -> tuple[str, str, str]:
        original = snapshot.get("inspection_request") or {}
        if all(original.get(item) for item in ("vm_ref", "source_host_id", "destination_host_id")):
            return original["vm_ref"], original["source_host_id"], original["destination_host_id"]
        canonical = snapshot.get("request") or {}
        vm = canonical.get("vm") or {}
        source = canonical.get("source") or {}
        destination = canonical.get("destination") or {}
        vm_ref = vm.get("id") or vm.get("name")
        source_id = source.get("hostname")
        destination_id = destination.get("hostname")
        if not all((vm_ref, source_id, destination_id)):
            raise BaselineError("Inspection does not contain baseline identity fields")
        return str(vm_ref), str(source_id), str(destination_id)
