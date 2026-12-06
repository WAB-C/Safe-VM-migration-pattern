from __future__ import annotations

from datetime import datetime

from app.models.common import CanonicalModel


class DigitalSignature(CanonicalModel):
    algorithm: str = "Ed25519"
    key_id: str
    signed_at: datetime
    payload_sha256: str
    value: str
