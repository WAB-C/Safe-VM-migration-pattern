import base64
import hashlib
from urllib.parse import quote

from app.security.ssh_identity import verify_ssh_host_fingerprint


def test_registered_ssh_fingerprint_is_compared_with_known_hosts(tmp_path):
    encoded_key = "AAAAC3NzaC1lZDI1NTE5AAAAIN+y2DBiqUw5M+U2SoAscTcGgC81G3ORVs6x2oRheebV"
    key = base64.b64decode(encoded_key)
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(key).digest()).decode().rstrip("=")
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text(f"kvm-target ssh-ed25519 {encoded_key}\n", encoding="utf-8")
    uri = f"qemu+ssh://kvm-target/system?known_hosts={quote(known_hosts.as_posix(), safe='/:')}"

    assert verify_ssh_host_fingerprint(uri, fingerprint) is True
    assert verify_ssh_host_fingerprint(uri, "SHA256:wrong") is False


def test_missing_known_hosts_evidence_is_unknown(tmp_path):
    missing = quote((tmp_path / "missing").as_posix(), safe="/:")
    uri = f"qemu+ssh://unknown/system?known_hosts={missing}"

    assert verify_ssh_host_fingerprint(uri, "SHA256:any") is None
