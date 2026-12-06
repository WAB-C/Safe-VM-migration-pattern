from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.security import ConfigIntegrityVerifier, generate_manifest, load_integrity_key


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate or verify the signed security configuration manifest")
    parser.add_argument("action", choices=["generate", "verify"])
    parser.add_argument("--project-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--manifest", type=Path, default=Path("config/security-manifest.json"))
    parser.add_argument("--file", action="append", dest="files")
    args = parser.parse_args()

    root = args.project_root.resolve()
    manifest = args.manifest if args.manifest.is_absolute() else root / args.manifest
    key = load_integrity_key(required=True)
    assert key is not None
    host_registry = "config/hosts.json" if (root / "config/hosts.json").is_file() else "config/hosts.example.json"
    protected = args.files or [
        "config/compatibility_matrix.json",
        "config/threat_catalog.yaml",
        "config/vulnerability_catalog.json",
        "config/security_profiles/basic.yaml",
        "config/security_profiles/standard.yaml",
        "config/security_profiles/strict.yaml",
        host_registry,
    ]

    if args.action == "generate":
        body = generate_manifest(root, [root / item for item in protected], manifest, key)
        print(json.dumps({"manifest": str(manifest), "files": len(body["files"]), "valid": True}, ensure_ascii=False))
        return

    report = ConfigIntegrityVerifier(root, manifest, key).verify()
    print(json.dumps({
        "manifest": str(manifest),
        "files": report.checked_files,
        "valid": report.valid,
        "errors": list(report.errors),
    }, ensure_ascii=False))
    if not report.valid:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
