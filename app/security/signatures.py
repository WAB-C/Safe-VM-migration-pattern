from __future__ import annotations

import base64
import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.models.signature import DigitalSignature


class SignatureError(ValueError):
    pass


class Ed25519SignatureService:
    def __init__(
        self,
        private_key: Ed25519PrivateKey | None,
        public_key: Ed25519PublicKey | None,
        required: bool = False,
    ) -> None:
        self.private_key = private_key
        self.public_key = public_key or (private_key.public_key() if private_key else None)
        self.required = required
        if required and self.public_key is None:
            raise SignatureError("An Ed25519 signing or verification key is required")
        if private_key is not None and public_key is not None:
            derived = private_key.public_key().public_bytes_raw()
            supplied = public_key.public_bytes_raw()
            if not hmac.compare_digest(derived, supplied):
                raise SignatureError("The Ed25519 private and public keys do not match")

    @property
    def signing_enabled(self) -> bool:
        return self.private_key is not None

    @property
    def verification_enabled(self) -> bool:
        return self.public_key is not None

    @property
    def key_id(self) -> str | None:
        if self.public_key is None:
            return None
        digest = hashlib.sha256(self.public_key.public_bytes_raw()).hexdigest()
        return f"sha256:{digest}"

    def sign(self, payload: dict[str, Any]) -> DigitalSignature:
        if self.private_key is None or self.key_id is None:
            raise SignatureError("The Ed25519 private key is not configured")
        encoded = canonical_payload(payload)
        return DigitalSignature(
            key_id=self.key_id,
            signed_at=datetime.now(timezone.utc),
            payload_sha256="sha256:" + hashlib.sha256(encoded).hexdigest(),
            value=base64.b64encode(self.private_key.sign(encoded)).decode("ascii"),
        )

    def verify(self, payload: dict[str, Any], signature: DigitalSignature | dict | None) -> bool:
        if self.public_key is None or signature is None:
            return False
        try:
            parsed = (
                signature
                if isinstance(signature, DigitalSignature)
                else DigitalSignature.model_validate(signature)
            )
            if parsed.algorithm != "Ed25519" or parsed.key_id != self.key_id:
                return False
            encoded = canonical_payload(payload)
            digest = "sha256:" + hashlib.sha256(encoded).hexdigest()
            if not hmac.compare_digest(digest, parsed.payload_sha256):
                return False
            self.public_key.verify(base64.b64decode(parsed.value, validate=True), encoded)
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False

    def require_valid(self, payload: dict[str, Any], signature: DigitalSignature | dict | None) -> None:
        if not self.verify(payload, signature):
            raise SignatureError("Ed25519 signature verification failed")


def canonical_payload(payload: dict[str, Any]) -> bytes:
    unsigned = dict(payload)
    unsigned.pop("signature", None)
    try:
        serialized = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise SignatureError("Signed payload must be JSON serializable") from exc
    return serialized.encode("utf-8")


def load_signature_service(
    private_key_path: Path | None,
    public_key_path: Path | None,
    required: bool = False,
) -> Ed25519SignatureService:
    private_key = _load_private_key(private_key_path) if private_key_path else None
    public_key = _load_public_key(public_key_path) if public_key_path else None
    return Ed25519SignatureService(private_key, public_key, required=required)


def generate_key_pair(private_key_path: Path, public_key_path: Path) -> str:
    if private_key_path.exists() or public_key_path.exists():
        raise SignatureError("Refusing to overwrite an existing signing key")
    private_key = Ed25519PrivateKey.generate()
    private_key_path.parent.mkdir(parents=True, exist_ok=True)
    public_key_path.parent.mkdir(parents=True, exist_ok=True)
    private_key_path.write_bytes(private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    public_key_path.write_bytes(private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    try:
        private_key_path.chmod(0o600)
        public_key_path.chmod(0o644)
    except OSError:
        pass
    service = Ed25519SignatureService(private_key, private_key.public_key())
    assert service.key_id is not None
    return service.key_id


def _load_private_key(path: Path) -> Ed25519PrivateKey:
    try:
        data = path.read_bytes()
        try:
            key = serialization.load_pem_private_key(data, password=None)
        except ValueError:
            key = serialization.load_ssh_private_key(data, password=None)
    except (OSError, ValueError, TypeError) as exc:
        raise SignatureError(f"Unable to load Ed25519 private key: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise SignatureError("The private key is not Ed25519")
    return key


def _load_public_key(path: Path) -> Ed25519PublicKey:
    try:
        data = path.read_bytes()
        try:
            key = serialization.load_pem_public_key(data)
        except ValueError:
            key = serialization.load_ssh_public_key(data)
    except (OSError, ValueError, TypeError) as exc:
        raise SignatureError(f"Unable to load Ed25519 public key: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise SignatureError("The public key is not Ed25519")
    return key
