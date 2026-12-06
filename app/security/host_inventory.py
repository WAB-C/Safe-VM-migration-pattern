from __future__ import annotations

import json
import socket
import subprocess
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.models.security_inventory import HostSecurityInventory, InstalledPackage
from app.models.vulnerability import (
    VendorSecurityStatus,
    VirtualizationComponent,
    VulnerabilityCatalog,
)
from app.security.signatures import Ed25519SignatureService, SignatureError

CommandRunner = Callable[[list[str]], tuple[int, str, str]]
VersionComparator = Callable[[str, str], bool]


def _run_command(arguments: list[str]) -> tuple[int, str, str]:
    completed = subprocess.run(arguments, check=False, capture_output=True, text=True)
    return completed.returncode, completed.stdout.strip(), completed.stderr.strip()


def parse_os_release(text: str) -> tuple[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        if not line or line.lstrip().startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", maxsplit=1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    distribution = values.get("ID")
    release = values.get("VERSION_ID")
    if not distribution or not release:
        raise ValueError("/etc/os-release does not contain ID and VERSION_ID")
    return distribution.lower(), release


def _installed_package(name: str, runner: CommandRunner) -> InstalledPackage | None:
    code, stdout, _ = runner(["dpkg-query", "-W", "-f=${Version}", name])
    if code != 0 or not stdout:
        return None
    return InstalledPackage(name=name, version=stdout)


def _dpkg_version_at_least(installed: str, fixed: str, runner: CommandRunner) -> bool:
    code, _, stderr = runner(["dpkg", "--compare-versions", installed, "ge", fixed])
    if code not in {0, 1}:
        raise ValueError(f"dpkg could not compare package versions: {stderr or 'unknown error'}")
    return code == 0


def derive_distribution_statuses(
    catalog: VulnerabilityCatalog,
    component: VirtualizationComponent,
    distribution: str,
    release: str,
    package: InstalledPackage | None,
    version_at_least: VersionComparator,
) -> tuple[dict[str, VendorSecurityStatus], dict[str, str]]:
    statuses: dict[str, VendorSecurityStatus] = {}
    sources: dict[str, str] = {}
    for record in catalog.vulnerabilities:
        if record.component is not component:
            continue
        advisory = next(
            (
                item
                for item in record.distribution_advisories
                if item.distribution.casefold() == distribution.casefold()
                and item.release.casefold() == release.casefold()
                and (package is None or item.package_name == package.name)
            ),
            None,
        )
        if advisory is None:
            continue
        sources[record.id] = str(advisory.source_url)
        if advisory.status is VendorSecurityStatus.NOT_AFFECTED:
            statuses[record.id] = VendorSecurityStatus.NOT_AFFECTED
        elif (
            advisory.status is VendorSecurityStatus.FIXED
            and advisory.fixed_package_version is not None
            and package is not None
        ):
            statuses[record.id] = (
                VendorSecurityStatus.FIXED
                if version_at_least(package.version, advisory.fixed_package_version)
                else VendorSecurityStatus.VULNERABLE
            )
    return statuses, sources


def collect_local_security_inventory(
    catalog: VulnerabilityCatalog,
    runner: CommandRunner = _run_command,
    os_release_path: Path = Path("/etc/os-release"),
    hostname: str | None = None,
    collected_at: datetime | None = None,
) -> HostSecurityInventory:
    distribution, release = parse_os_release(os_release_path.read_text(encoding="utf-8"))
    qemu_package = _installed_package("qemu-system-x86", runner)
    libvirt_package = _installed_package("libvirt-daemon-system", runner)
    def comparator(installed: str, fixed: str) -> bool:
        return _dpkg_version_at_least(installed, fixed, runner)
    qemu_statuses, qemu_sources = derive_distribution_statuses(
        catalog,
        VirtualizationComponent.QEMU,
        distribution,
        release,
        qemu_package,
        comparator,
    )
    libvirt_statuses, libvirt_sources = derive_distribution_statuses(
        catalog,
        VirtualizationComponent.LIBVIRT,
        distribution,
        release,
        libvirt_package,
        comparator,
    )
    return HostSecurityInventory(
        hostname=hostname or socket.gethostname(),
        collected_at=collected_at or datetime.now(timezone.utc),
        distribution=distribution,
        distribution_release=release,
        qemu_package=qemu_package,
        libvirt_package=libvirt_package,
        qemu_vendor_statuses=qemu_statuses,
        libvirt_vendor_statuses=libvirt_statuses,
        advisory_sources={**qemu_sources, **libvirt_sources},
    )


def save_security_inventory(
    inventory: HostSecurityInventory,
    path: Path,
    signature_service: Ed25519SignatureService | None = None,
) -> HostSecurityInventory:
    payload = inventory.model_dump(mode="json", exclude={"signature"})
    if signature_service is not None:
        if not signature_service.signing_enabled:
            raise SignatureError("Inventory signing requires an Ed25519 private key")
        inventory = inventory.model_copy(update={"signature": signature_service.sign(payload)})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(inventory.model_dump(mode="json"), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return inventory


def load_security_inventory(
    path: Path,
    signature_service: Ed25519SignatureService | None = None,
    require_signature: bool = False,
    max_age: timedelta | None = None,
    now: datetime | None = None,
) -> HostSecurityInventory:
    try:
        inventory = HostSecurityInventory.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"Unable to load host security inventory: {exc}") from exc
    if require_signature:
        if signature_service is None or not signature_service.verification_enabled:
            raise SignatureError("A public key is required to verify host security inventory")
        payload = inventory.model_dump(mode="json", exclude={"signature"})
        signature_service.require_valid(payload, inventory.signature)
    elif signature_service is not None and inventory.signature is not None:
        payload = inventory.model_dump(mode="json", exclude={"signature"})
        signature_service.require_valid(payload, inventory.signature)
    if max_age is not None:
        current = now or datetime.now(timezone.utc)
        if inventory.collected_at > current + timedelta(minutes=5):
            raise ValueError("Host security inventory collection time is in the future")
        if current - inventory.collected_at > max_age:
            raise ValueError("Host security inventory is stale")
    return inventory
