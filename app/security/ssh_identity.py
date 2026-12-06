from __future__ import annotations

import base64
import hashlib
import hmac
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse


def verify_ssh_host_fingerprint(uri: str, expected: str) -> bool | None:
    parsed = urlparse(uri)
    if "+ssh" not in parsed.scheme or not parsed.hostname:
        return None
    query = parse_qs(parsed.query)
    configured_path = query.get("known_hosts", [None])[0]
    known_hosts = (
        Path(unquote(configured_path)).expanduser()
        if configured_path else Path.home() / ".ssh" / "known_hosts"
    )
    try:
        lines = known_hosts.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    candidates = {parsed.hostname}
    if parsed.port:
        candidates.add(f"[{parsed.hostname}]:{parsed.port}")
    found_host = False
    for line in lines:
        parts = line.strip().split()
        if len(parts) < 3 or parts[0].startswith("#") or parts[0].startswith("|"):
            continue
        if not candidates.intersection(parts[0].split(",")):
            continue
        found_host = True
        try:
            key = base64.b64decode(parts[2], validate=True)
        except (ValueError, TypeError):
            continue
        actual = "SHA256:" + base64.b64encode(hashlib.sha256(key).digest()).decode("ascii").rstrip("=")
        if hmac.compare_digest(actual, expected):
            return True
    return False if found_host else None
