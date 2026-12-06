import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.collectors import HostRegistry, RegisteredHost
from app.models.migration import CollectedCompatibilityRequest
from app.models.security_inventory import HostSecurityInventory, InstalledPackage
from app.models.vulnerability import VendorSecurityStatus, VirtualizationComponent
from app.security.host_inventory import (
    collect_local_security_inventory,
    derive_distribution_statuses,
    load_security_inventory,
    parse_os_release,
    save_security_inventory,
)
from app.security.signatures import SignatureError, generate_key_pair, load_signature_service
from app.security.vulnerabilities import load_vulnerability_catalog
from app.services import CollectionService
from tests.test_collection_api import FakeCollector

CATALOG_PATH = Path("config/vulnerability_catalog.json")


def test_registry_requires_pinned_inventory_key_id() -> None:
    with pytest.raises(ValidationError, match="security_inventory_key_id"):
        RegisteredHost(
            id="source",
            uri="qemu:///system",
            security_inventory_public_key_file=Path("inventory-public.pem"),
        )


def test_os_release_parser_requires_distribution_and_release() -> None:
    assert parse_os_release('ID="ubuntu"\nVERSION_ID="22.04"\n') == ("ubuntu", "22.04")
    with pytest.raises(ValueError, match="ID and VERSION_ID"):
        parse_os_release("ID=ubuntu\n")


def test_distribution_advisories_are_compared_with_native_package_semantics() -> None:
    catalog = load_vulnerability_catalog(CATALOG_PATH)
    comparisons: list[tuple[str, str]] = []

    def at_least(installed: str, fixed: str) -> bool:
        comparisons.append((installed, fixed))
        return installed == "1:6.2+dfsg-2ubuntu6.28"

    statuses, sources = derive_distribution_statuses(
        catalog,
        VirtualizationComponent.QEMU,
        "ubuntu",
        "22.04",
        InstalledPackage(name="qemu-system-x86", version="1:6.2+dfsg-2ubuntu6.28"),
        at_least,
    )

    assert statuses == {
        "CVE-2024-8354": VendorSecurityStatus.FIXED,
        "CVE-2025-11234": VendorSecurityStatus.FIXED,
        "CVE-2024-3446": VendorSecurityStatus.FIXED,
    }
    assert set(sources) == set(statuses)
    assert len(comparisons) == 3


def test_local_collector_uses_only_fixed_read_only_commands(tmp_path: Path) -> None:
    os_release = tmp_path / "os-release"
    os_release.write_text("ID=ubuntu\nVERSION_ID=22.04\n", encoding="utf-8")
    calls: list[list[str]] = []

    def runner(arguments: list[str]) -> tuple[int, str, str]:
        calls.append(arguments)
        if arguments[:2] == ["dpkg-query", "-W"] and arguments[-1] == "qemu-system-x86":
            return 0, "1:6.2+dfsg-2ubuntu6.28", ""
        if arguments[:2] == ["dpkg-query", "-W"] and arguments[-1] == "libvirt-daemon-system":
            return 0, "8.0.0-1ubuntu7.10", ""
        if arguments[:2] == ["dpkg", "--compare-versions"]:
            return 0, "", ""
        return 1, "", "unexpected command"

    inventory = collect_local_security_inventory(
        load_vulnerability_catalog(CATALOG_PATH),
        runner=runner,
        os_release_path=os_release,
        hostname="kvm-source",
        collected_at=datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc),
    )

    assert inventory.qemu_package.version == "1:6.2+dfsg-2ubuntu6.28"
    assert inventory.libvirt_package.version == "8.0.0-1ubuntu7.10"
    assert inventory.qemu_vendor_statuses["CVE-2024-8354"] is VendorSecurityStatus.FIXED
    assert all(call[0] in {"dpkg-query", "dpkg"} for call in calls)


def test_signed_inventory_is_verified_and_tampering_is_rejected(tmp_path: Path) -> None:
    private_key = tmp_path / "inventory-private.pem"
    public_key = tmp_path / "inventory-public.pem"
    generate_key_pair(private_key, public_key)
    signer = load_signature_service(private_key, public_key, required=True)
    assert signer.key_id is not None
    verifier = load_signature_service(None, public_key, required=True)
    inventory_path = tmp_path / "inventory.json"
    inventory = HostSecurityInventory(
        hostname="kvm-source",
        collected_at=datetime.now(timezone.utc),
        distribution="ubuntu",
        distribution_release="22.04",
        qemu_package=InstalledPackage(
            name="qemu-system-x86",
            version="1:6.2+dfsg-2ubuntu6.28",
        ),
        qemu_vendor_statuses={"CVE-2024-8354": VendorSecurityStatus.FIXED},
    )
    save_security_inventory(inventory, inventory_path, signer)

    loaded = load_security_inventory(
        inventory_path,
        signature_service=verifier,
        require_signature=True,
        max_age=timedelta(hours=1),
    )
    assert loaded.signature is not None

    payload = json.loads(inventory_path.read_text(encoding="utf-8"))
    payload["qemu_package"]["version"] = "1:6.2+dfsg-2ubuntu6.1"
    inventory_path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(SignatureError, match="verification failed"):
        load_security_inventory(
            inventory_path,
            signature_service=verifier,
            require_signature=True,
        )


def test_stale_inventory_is_rejected(tmp_path: Path) -> None:
    inventory_path = tmp_path / "inventory.json"
    save_security_inventory(
        HostSecurityInventory(
            hostname="kvm-source",
            collected_at=datetime(2026, 12, 1, tzinfo=timezone.utc),
            distribution="ubuntu",
            distribution_release="22.04",
        ),
        inventory_path,
    )
    with pytest.raises(ValueError, match="stale"):
        load_security_inventory(
            inventory_path,
            max_age=timedelta(hours=24),
            now=datetime(2026, 12, 3, tzinfo=timezone.utc),
        )


def test_collection_service_imports_verified_inventory(tmp_path: Path) -> None:
    private_key = tmp_path / "inventory-private.pem"
    public_key = tmp_path / "inventory-public.pem"
    generate_key_pair(private_key, public_key)
    signer = load_signature_service(private_key, public_key, required=True)
    inventory_path = tmp_path / "source-inventory.json"
    save_security_inventory(
        HostSecurityInventory(
            hostname="kvm-source",
            collected_at=datetime.now(timezone.utc),
            distribution="ubuntu",
            distribution_release="22.04",
            qemu_package=InstalledPackage(
                name="qemu-system-x86",
                version="1:6.2+dfsg-2ubuntu6.28",
            ),
            qemu_vendor_statuses={"CVE-2024-8354": VendorSecurityStatus.FIXED},
        ),
        inventory_path,
        signer,
    )
    registry = HostRegistry(hosts=[
        RegisteredHost(
            id="source",
            uri="source",
            security_inventory_path=inventory_path,
            security_inventory_public_key_file=public_key,
            security_inventory_key_id=signer.key_id,
            expected_inventory_hostname="kvm-source",
        ),
        RegisteredHost(id="destination", uri="destination"),
    ])
    collection = CollectionService(registry, collector_factory=FakeCollector)

    request = collection.collect(CollectedCompatibilityRequest(
        migration_id="SIGNED-INVENTORY-001",
        vm_ref="vm-001",
        source_host_id="source",
        destination_host_id="destination",
    ))

    assert request.source.security_inventory_signature_valid is True
    assert request.source.qemu_package_version == "1:6.2+dfsg-2ubuntu6.28"
    assert request.source.qemu_vendor_statuses["CVE-2024-8354"] is VendorSecurityStatus.FIXED
