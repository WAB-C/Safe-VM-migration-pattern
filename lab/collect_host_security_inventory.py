from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.security.host_inventory import collect_local_security_inventory, save_security_inventory
from app.security.signatures import load_signature_service
from app.security.vulnerabilities import load_vulnerability_catalog


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Read-only сбор сведений о пакетах QEMU/libvirt на локальном Linux-узле"
    )
    parser.add_argument("--catalog", type=Path, default=Path("config/vulnerability_catalog.json"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--private-key", type=Path)
    parser.add_argument("--public-key", type=Path)
    args = parser.parse_args()

    catalog = load_vulnerability_catalog(args.catalog)
    signature_service = None
    if args.private_key is not None or args.public_key is not None:
        signature_service = load_signature_service(
            args.private_key,
            args.public_key,
            required=args.private_key is not None,
        )
    inventory = collect_local_security_inventory(catalog)
    inventory = save_security_inventory(inventory, args.output, signature_service)
    summary = {
        "output": str(args.output),
        "hostname": inventory.hostname,
        "distribution": f"{inventory.distribution} {inventory.distribution_release}",
        "qemu_package": (
            inventory.qemu_package.model_dump(mode="json") if inventory.qemu_package else None
        ),
        "libvirt_package": (
            inventory.libvirt_package.model_dump(mode="json") if inventory.libvirt_package else None
        ),
        "qemu_vendor_statuses": {
            key: value.value for key, value in inventory.qemu_vendor_statuses.items()
        },
        "libvirt_vendor_statuses": {
            key: value.value for key, value in inventory.libvirt_vendor_statuses.items()
        },
        "signed": inventory.signature is not None,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
