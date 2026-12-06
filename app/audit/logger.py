from __future__ import annotations

import hashlib
import hmac
import json
import threading
from datetime import datetime, timezone
from pathlib import Path

from app.models.migration import MigrationCheckRequest
from app.models.result import CompatibilityResult


class AuditLogger:
    """Append-only JSON Lines audit sink for the MVP."""

    def __init__(self, path: Path, hmac_key: bytes | None = None, require_hmac: bool = False) -> None:
        self.path = path
        self.hmac_key = hmac_key
        self.require_hmac = require_hmac
        self._lock = threading.Lock()

    def write(
        self,
        request: MigrationCheckRequest,
        result: CompatibilityResult,
        source_type: str = "json",
    ) -> None:
        with self._lock:
            previous_hash = self._last_hash()
            record = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "migration_id": request.migration_id,
                "correlation_id": result.correlation_id,
                "rule_set_version": result.rule_set_version,
                "security_profile_id": result.security_profile_id,
                "security_profile_version": result.security_profile_version,
                "threat_catalog_version": result.threat_catalog_version,
                "configuration_digest": result.configuration_digest,
                "status": result.status.value,
                "data_gaps": result.data_gaps,
                "technical_risk": result.technical_risk.value,
                "security_risk": result.security_risk.value,
                "risk_score": result.risk_score,
                "technical_risk_score": result.technical_risk_score,
                "security_risk_score": result.security_risk_score,
                "security_decision": result.security_decision.value,
                "vm_id": request.vm.id,
                "vm_name": request.vm.name,
                "source_host": request.source.hostname,
                "destination_host": request.destination.hostname,
                "source_type": source_type,
                "decision": result.decision.value,
                "risk": result.risk_level.value,
                "compatibility": result.compatibility,
                "rules": sorted({item.rule_id for item in result.issues}),
                "issues": [item.model_dump(mode="json") for item in result.issues],
                "result_signature": (
                    result.signature.model_dump(mode="json") if result.signature is not None else None
                ),
                "previous_hash": previous_hash,
                "integrity_algorithm": "HMAC-SHA256" if self.hmac_key else "SHA-256",
            }
            digest_payload = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            record["record_hash"] = self._digest(digest_payload)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
            with self.path.open("a", encoding="utf-8", newline="") as stream:
                stream.write(line)
                stream.flush()

    def write_control_event(self, event_type: str, payload: dict) -> None:
        """Append a non-assessment security event to the same protected chain."""
        with self._lock:
            previous_hash = self._last_hash()
            record = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event_type": event_type,
                "payload": payload,
                "previous_hash": previous_hash,
                "integrity_algorithm": "HMAC-SHA256" if self.hmac_key else "SHA-256",
            }
            digest_payload = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            record["record_hash"] = self._digest(digest_payload)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8", newline="") as stream:
                stream.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
                stream.flush()

    def _last_hash(self) -> str | None:
        if not self.path.exists():
            return None
        last: str | None = None
        with self.path.open("r", encoding="utf-8") as stream:
            for line in stream:
                if line.strip():
                    try:
                        last = json.loads(line).get("record_hash")
                    except json.JSONDecodeError:
                        last = None
        return last

    def verify_chain(self) -> bool:
        """Verify the chained digest and require keyed records in secure mode."""
        if not self.path.exists():
            return True
        previous: str | None = None
        try:
            with self.path.open("r", encoding="utf-8") as stream:
                for line in stream:
                    record = json.loads(line)
                    if record.get("previous_hash") != previous:
                        return False
                    expected = record.pop("record_hash", None)
                    algorithm = record.get("integrity_algorithm", "SHA-256")
                    if self.require_hmac and algorithm != "HMAC-SHA256":
                        return False
                    payload = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                    actual = self._digest(payload, algorithm=algorithm)
                    if not isinstance(expected, str) or actual is None or not hmac.compare_digest(expected, actual):
                        return False
                    previous = expected
        except (OSError, TypeError, ValueError, json.JSONDecodeError):
            return False
        return True

    def _digest(self, payload: str, algorithm: str | None = None) -> str | None:
        selected = algorithm or ("HMAC-SHA256" if self.hmac_key else "SHA-256")
        encoded = payload.encode("utf-8")
        if selected == "HMAC-SHA256":
            if self.hmac_key is None:
                return None
            return hmac.new(self.hmac_key, encoded, hashlib.sha256).hexdigest()
        if selected == "SHA-256" and not self.require_hmac:
            return hashlib.sha256(encoded).hexdigest()
        return None
