from __future__ import annotations

import hashlib
import hmac
import json
import os
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path


class IntegrityError(RuntimeError):
    """Raised when protected security configuration cannot be trusted."""


@dataclass(frozen=True)
class IntegrityReport:
    valid: bool
    errors: tuple[str, ...]
    checked_files: int


def load_integrity_key(*, required: bool = False) -> bytes | None:
    """Load the HMAC key without embedding it in the project or manifest."""
    value = os.getenv("SECURITY_INTEGRITY_KEY")
    key_file = os.getenv("SECURITY_INTEGRITY_KEY_FILE")
    if value and key_file:
        raise IntegrityError("Set only one of SECURITY_INTEGRITY_KEY or SECURITY_INTEGRITY_KEY_FILE")
    if key_file:
        try:
            value = Path(key_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise IntegrityError(f"Unable to read the security integrity key: {exc}") from exc
    if not value:
        if required:
            raise IntegrityError("SECURITY_INTEGRITY_KEY or SECURITY_INTEGRITY_KEY_FILE is required")
        return None
    key = value.encode("utf-8")
    if len(key) < 32:
        raise IntegrityError("The security integrity key must contain at least 32 characters")
    return key


def _canonical(value: dict) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generate_manifest(project_root: Path, files: Iterable[Path], output: Path, key: bytes) -> dict:
    root = project_root.resolve()
    protected: dict[str, str] = {}
    for item in files:
        resolved = item.resolve()
        try:
            relative = resolved.relative_to(root).as_posix()
        except ValueError as exc:
            raise IntegrityError(f"Protected file is outside the project root: {resolved}") from exc
        if not resolved.is_file():
            raise IntegrityError(f"Protected file does not exist: {relative}")
        protected[relative] = _file_digest(resolved)
    body = {"version": 1, "algorithm": "HMAC-SHA256", "files": dict(sorted(protected.items()))}
    body["manifest_hmac"] = hmac.new(key, _canonical(body), hashlib.sha256).hexdigest()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(body, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return body


class ConfigIntegrityVerifier:
    def __init__(self, project_root: Path, manifest_path: Path, key: bytes) -> None:
        self.project_root = project_root.resolve()
        self.manifest_path = manifest_path.resolve()
        self.key = key

    def verify(self) -> IntegrityReport:
        errors: list[str] = []
        try:
            manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return IntegrityReport(False, (f"manifest_unavailable:{exc}",), 0)
        if manifest.get("version") != 1 or manifest.get("algorithm") != "HMAC-SHA256":
            errors.append("unsupported_manifest_format")
        supplied_hmac = manifest.pop("manifest_hmac", None)
        expected_hmac = hmac.new(self.key, _canonical(manifest), hashlib.sha256).hexdigest()
        if not isinstance(supplied_hmac, str) or not hmac.compare_digest(supplied_hmac, expected_hmac):
            errors.append("manifest_hmac_invalid")
        files = manifest.get("files")
        if not isinstance(files, dict) or not files:
            errors.append("protected_file_list_empty")
            files = {}
        for relative, expected_digest in files.items():
            candidate = (self.project_root / relative).resolve()
            try:
                candidate.relative_to(self.project_root)
            except ValueError:
                errors.append(f"path_outside_project:{relative}")
                continue
            if not candidate.is_file():
                errors.append(f"file_missing:{relative}")
                continue
            actual_digest = _file_digest(candidate)
            if not isinstance(expected_digest, str) or not hmac.compare_digest(actual_digest, expected_digest):
                errors.append(f"file_digest_invalid:{relative}")
        return IntegrityReport(not errors, tuple(errors), len(files))
