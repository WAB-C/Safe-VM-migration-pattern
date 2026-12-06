from __future__ import annotations

import hashlib
import json

from app.models.migration import MigrationCheckRequest


def configuration_digest(request: MigrationCheckRequest) -> str:
    """Return a stable digest of configuration-relevant VM and host inventory."""
    payload = {
        "vm": _stable_vm(request.vm.model_dump(mode="python")),
        "source": _stable_host(request.source.model_dump(mode="python")),
        "destination": _stable_host(request.destination.model_dump(mode="python")),
        "migration_plan": {
            "transport": request.migration_transport,
            "encrypted": request.migration_transport_encrypted,
        },
    }
    canonical = json.dumps(_normalize(payload), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _stable_host(host: dict) -> dict:
    # Free memory changes during normal operation and is not configuration drift.
    host.pop("available_memory_mb", None)
    return host


def _stable_vm(vm: dict) -> dict:
    # Guest agent data includes volatile IP addresses and filesystem usage.
    # It is evidence for an inspection, not part of the VM configuration baseline.
    vm.pop("guest_inspection", None)
    return vm


def _normalize(value):
    if isinstance(value, dict):
        return {key: _normalize(item) for key, item in value.items()}
    if isinstance(value, set | frozenset):
        return sorted((_normalize(item) for item in value), key=lambda item: str(item))
    if isinstance(value, list | tuple):
        return [_normalize(item) for item in value]
    return value
