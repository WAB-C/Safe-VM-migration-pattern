from __future__ import annotations

import platform
import socket
import xml.etree.ElementTree as ET
from contextlib import AbstractContextManager
from types import ModuleType
from typing import Any
from urllib.parse import parse_qs, urlparse
from uuid import UUID

from app.collectors.base import Collector, CollectorError
from app.models.environment import CPUBaseline, CPUInfo, HostInfo, NetworkAttachment, StoragePoolInfo, VirtualDevice
from app.models.migration import (
    DiskInfo,
    GuestFilesystemInfo,
    GuestInspectionInfo,
    GuestInspectionStatus,
    GuestIPAddress,
    GuestNetworkInterface,
    GuestOSInfo,
    VMCPURequirements,
    VMInfo,
)


class LibvirtCollector(AbstractContextManager["LibvirtCollector"], Collector):
    """Read-only KVM/libvirt adapter. The libvirt dependency is optional for JSON-only operation."""

    def __init__(self, uri: str = "qemu:///system", libvirt_module: ModuleType | None = None) -> None:
        self.uri = uri
        self._libvirt = libvirt_module
        self._connection: Any = None

    def __enter__(self) -> LibvirtCollector:
        try:
            if self._libvirt is None:
                import libvirt  # type: ignore[import-not-found]

                self._libvirt = libvirt
            self._connection = self._libvirt.openReadOnly(self.uri)
            if self._connection is None:
                raise CollectorError(f"Unable to connect to libvirt URI: {self.uri}")
            return self
        except (ImportError, OSError) as exc:
            raise CollectorError("libvirt-python and a reachable libvirt daemon are required") from exc

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def _require_connection(self) -> Any:
        if self._connection is None:
            raise CollectorError("Collector must be used as a context manager")
        return self._connection

    def collect_host(self) -> HostInfo:
        connection = self._require_connection()
        capabilities = ET.fromstring(connection.getCapabilities())
        features = {
            name for node in capabilities.findall("./host/cpu/feature") if (name := node.get("name")) is not None
        }
        cpu_node = capabilities.find("./host/cpu")
        features = self._expanded_cpu_features(connection, cpu_node, features)
        vendor = (cpu_node.findtext("vendor") if cpu_node is not None else None) or "unknown"
        model = (cpu_node.findtext("model") if cpu_node is not None else None) or "unknown"
        architecture = (cpu_node.findtext("arch") if cpu_node is not None else None) or platform.machine()
        info = connection.getInfo()
        available_memory = None
        if hasattr(connection, "getFreeMemory"):
            try:
                # virConnect.getFreeMemory() returns bytes.
                available_memory = max(0, int(connection.getFreeMemory()) // (1024 * 1024))
            except Exception:
                available_memory = None
        networks = self._collect_networks(connection)
        storage_pools = self._collect_storage_pools(connection)
        transport = self._transport()
        return HostInfo(
            hostname=self._remote_hostname(connection),
            hypervisor="kvm",
            hypervisor_version=self._format_version(connection.getVersion()),
            architecture=architecture,
            cpu=CPUInfo(vendor=vendor, model=model, features=features, logical_count=int(info[2])),
            # virConnect.getInfo()[1] is already expressed in MiB.
            memory_mb=max(0, int(info[1])),
            available_memory_mb=available_memory,
            supported_device_models=self._collect_device_models(connection),
            networks=networks,
            storage_pools=storage_pools,
            cpu_baselines=[CPUBaseline(model=model, features=features)],
            qemu_version=self._safe_version(connection, "getVersion"),
            libvirt_version=self._safe_version(connection, "getLibVersion"),
            connection_transport=transport,
            connection_read_only=True,
            connection_encrypted=transport in {"local", "ssh", "tls"} if transport != "unknown" else None,
            peer_identity_verified=self._peer_identity_verified(transport),
            authentication_method=self._authentication_method(transport),
            virtual_tpm_supported=self._supports_capability(connection, "tpm"),
            iommu=self._supports_capability(connection, "iommu"),
        )

    def collect_vm(self, identifier: str) -> VMInfo:
        connection = self._require_connection()
        try:
            normalized_uuid = str(UUID(identifier))
        except ValueError:
            domain = connection.lookupByName(identifier)
        else:
            try:
                domain = connection.lookupByUUIDString(normalized_uuid)
            except Exception:
                domain = connection.lookupByName(identifier)
        root = ET.fromstring(domain.XMLDesc(0))
        memory_kib = int(root.findtext("memory", "0"))
        cpu = root.find("cpu")
        required_features = {
            element.get("name", "")
            for element in (cpu.findall("feature") if cpu is not None else [])
            if element.get("policy", "require") == "require" and element.get("name")
        }
        devices = [
            VirtualDevice(type=node.tag, model=self._device_model(node))
            for node in root.findall("./devices/*")
            if node.tag in {"disk", "interface", "controller", "video"}
        ]
        disks: list[DiskInfo] = []
        for node in root.findall("./devices/disk"):
            target = node.find("target")
            source = node.find("source")
            driver = node.find("driver")
            target_name = target.get("dev") if target is not None else node.tag
            size_mb = None
            if hasattr(domain, "blockInfo"):
                try:
                    size_mb = max(0, int(domain.blockInfo(target_name, 0)[0]) // (1024 * 1024))
                except Exception:
                    size_mb = None
            disks.append(DiskInfo(
                target=target_name,
                bus=target.get("bus") if target is not None else None,
                source=(source.get("file") or source.get("dev")) if source is not None else None,
                format=driver.get("type") if driver is not None else None,
                size_mb=size_mb,
            ))
        networks = [
            NetworkAttachment(network=source.get("network"))
            for source in root.findall("./devices/interface/source")
            if source.get("network")
        ]
        os_name = root.findtext("./metadata/os/name") or "unknown"
        machine_type = None
        os_type = root.find("./os/type")
        if os_type is not None:
            machine_type = os_type.get("machine")
        firmware = os_type.text if os_type is not None else None
        secure_boot = root.find("./os/loader") is not None and root.find("./os/nvram") is not None
        virtual_tpm = root.find("./devices/tpm") is not None
        pci_devices = [
            address.get("bus", "")
            for address in root.findall("./devices/hostdev/address")
            if address.get("bus")
        ]
        guest_inspection = self._collect_guest_inspection(domain, root)
        display_protocols = {
            node.get("type", "unknown")
            for node in root.findall("./devices/graphics")
        }
        cpu_model = None
        if cpu is not None:
            model_node = cpu.find("model")
            cpu_model = (model_node.text or "").strip() if model_node is not None else None
            cpu_model = cpu_model or cpu.get("mode")
        return VMInfo(
            id=domain.UUIDString(),
            name=domain.name(),
            os=os_name,
            memory_mb=max(1, memory_kib // 1024),
            vcpu_count=int(root.findtext("vcpu", "1")),
            cpu=VMCPURequirements(
                model=cpu_model or "host-model", required_features=required_features
            ),
            configuration_version=machine_type,
            virtual_devices=devices,
            device_inventory_complete=True,
            networks=networks,
            disks=disks,
            firmware=firmware,
            secure_boot=secure_boot,
            virtual_tpm=virtual_tpm,
            # The VM-side declaration is known from XML; host capability is
            # populated when domain capabilities expose a TPM model.
            pci_devices=pci_devices,
            display_protocols=display_protocols,
            guest_inspection=guest_inspection,
        )

    def _collect_guest_inspection(
        self, domain: Any, domain_xml: ET.Element
    ) -> GuestInspectionInfo:
        configured = any(
            target.get("name") == "org.qemu.guest_agent.0"
            for target in domain_xml.findall("./devices/channel/target")
        )
        if not configured:
            return GuestInspectionInfo(
                status=GuestInspectionStatus.NOT_CONFIGURED,
                guest_agent_configured=False,
                reason="Канал QEMU Guest Agent не настроен в конфигурации ВМ.",
            )
        return GuestInspectionInfo(
            status=GuestInspectionStatus.UNAVAILABLE,
            guest_agent_configured=True,
            reason=(
                "Канал агента настроен, но отдельное подключение для анализа гостевой ОС "
                "не задано. Основное соединение libvirt остаётся read-only."
            ),
        )

    def _query_guest_inspection(self, domain: Any) -> GuestInspectionInfo:
        if not hasattr(domain, "guestInfo"):
            return GuestInspectionInfo(
                status=GuestInspectionStatus.NOT_SUPPORTED,
                guest_agent_configured=True,
                reason="Установленная версия libvirt не предоставляет безопасный API guestInfo.",
            )

        requested_types = self._guest_info_types()
        if requested_types == 0:
            return GuestInspectionInfo(
                status=GuestInspectionStatus.NOT_SUPPORTED,
                guest_agent_configured=True,
                reason="Модуль libvirt не содержит констант для ограниченного сбора гостевых данных.",
            )
        try:
            payload = domain.guestInfo(requested_types, 0)
        except Exception:
            return GuestInspectionInfo(
                status=GuestInspectionStatus.UNAVAILABLE,
                guest_agent_configured=True,
                reason="QEMU Guest Agent не ответил на запрос libvirt.",
            )
        if not isinstance(payload, dict) or not payload:
            return GuestInspectionInfo(
                status=GuestInspectionStatus.UNAVAILABLE,
                guest_agent_configured=True,
                reason="QEMU Guest Agent вернул пустой набор данных.",
            )

        return GuestInspectionInfo(
            status=GuestInspectionStatus.AVAILABLE,
            guest_agent_configured=True,
            hostname=self._optional_text(payload.get("hostname")),
            timezone=self._optional_text(payload.get("timezone.name")),
            timezone_offset_seconds=self._optional_int(payload.get("timezone.offset")),
            os=self._guest_os(payload),
            interfaces=self._guest_interfaces(payload),
            filesystems=self._guest_filesystems(payload),
        )

    def _guest_info_types(self) -> int:
        names = (
            "VIR_DOMAIN_GUEST_INFO_OS",
            "VIR_DOMAIN_GUEST_INFO_TIMEZONE",
            "VIR_DOMAIN_GUEST_INFO_HOSTNAME",
            "VIR_DOMAIN_GUEST_INFO_FILESYSTEM",
            "VIR_DOMAIN_GUEST_INFO_INTERFACES",
        )
        return sum(int(getattr(self._libvirt, name, 0)) for name in names)

    @staticmethod
    def _guest_os(payload: dict[str, Any]) -> GuestOSInfo | None:
        if not any(str(key).startswith("os.") for key in payload):
            return None
        return GuestOSInfo(
            id=LibvirtCollector._optional_text(payload.get("os.id")),
            name=LibvirtCollector._optional_text(payload.get("os.name")),
            pretty_name=LibvirtCollector._optional_text(payload.get("os.pretty-name")),
            version=LibvirtCollector._optional_text(payload.get("os.version")),
            version_id=LibvirtCollector._optional_text(payload.get("os.version-id")),
            kernel_release=LibvirtCollector._optional_text(payload.get("os.kernel-release")),
            kernel_version=LibvirtCollector._optional_text(payload.get("os.kernel-version")),
            machine=LibvirtCollector._optional_text(payload.get("os.machine")),
        )

    @staticmethod
    def _guest_interfaces(payload: dict[str, Any]) -> list[GuestNetworkInterface]:
        interfaces: list[GuestNetworkInterface] = []
        for index in range(LibvirtCollector._optional_int(payload.get("if.count")) or 0):
            prefix = f"if.{index}"
            name = LibvirtCollector._optional_text(payload.get(f"{prefix}.name"))
            if not name:
                continue
            addresses = []
            address_count = LibvirtCollector._optional_int(payload.get(f"{prefix}.addr.count")) or 0
            for address_index in range(address_count):
                address_prefix = f"{prefix}.addr.{address_index}"
                address = LibvirtCollector._optional_text(payload.get(f"{address_prefix}.addr"))
                if address:
                    addresses.append(
                        GuestIPAddress(
                            type=LibvirtCollector._optional_text(
                                payload.get(f"{address_prefix}.type")
                            ),
                            address=address,
                            prefix=LibvirtCollector._optional_int(
                                payload.get(f"{address_prefix}.prefix")
                            ),
                        )
                    )
            interfaces.append(
                GuestNetworkInterface(
                    name=name,
                    hardware_address=LibvirtCollector._optional_text(
                        payload.get(f"{prefix}.hwaddr")
                    ),
                    addresses=addresses,
                )
            )
        return interfaces

    @staticmethod
    def _guest_filesystems(payload: dict[str, Any]) -> list[GuestFilesystemInfo]:
        filesystems: list[GuestFilesystemInfo] = []
        for index in range(LibvirtCollector._optional_int(payload.get("fs.count")) or 0):
            prefix = f"fs.{index}"
            mountpoint = LibvirtCollector._optional_text(payload.get(f"{prefix}.mountpoint"))
            if not mountpoint:
                continue
            filesystems.append(
                GuestFilesystemInfo(
                    name=LibvirtCollector._optional_text(payload.get(f"{prefix}.name")),
                    mountpoint=mountpoint,
                    filesystem_type=LibvirtCollector._optional_text(
                        payload.get(f"{prefix}.fstype")
                    ),
                    total_bytes=LibvirtCollector._optional_int(
                        payload.get(f"{prefix}.total-bytes")
                    ),
                    used_bytes=LibvirtCollector._optional_int(
                        payload.get(f"{prefix}.used-bytes")
                    ),
                )
            )
        return filesystems

    @staticmethod
    def _optional_text(value: Any) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        return text or None

    @staticmethod
    def _optional_int(value: Any) -> int | None:
        if value is None:
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    def _transport(self) -> str:
        if self.uri.startswith("qemu+ssh://"):
            return "ssh"
        if self.uri.startswith("qemu+tls://"):
            return "tls"
        if self.uri.startswith("qemu+tcp://"):
            return "tcp"
        if self.uri.startswith("qemu://"):
            return "local"
        return "unknown"

    def _peer_identity_verified(self, transport: str) -> bool | None:
        if transport == "local":
            return True
        query = parse_qs(urlparse(self.uri).query)
        if transport == "ssh":
            verify = query.get("known_hosts_verify", ["normal"])[0].lower()
            return False if verify == "ignore" else None
        if transport == "tls":
            return query.get("no_verify", ["0"])[0] not in {"1", "true", "yes"}
        if transport == "tcp":
            return False
        return None

    @staticmethod
    def _authentication_method(transport: str) -> str | None:
        return {
            "local": "local-socket",
            "ssh": "ssh",
            "tls": "x509",
            "tcp": "tcp",
        }.get(transport)

    @staticmethod
    def _safe_version(connection: Any, method: str) -> str | None:
        try:
            raw = getattr(connection, method)()
            if isinstance(raw, int):
                return LibvirtCollector._format_version(int(raw))
            if isinstance(raw, tuple):
                return ".".join(str(item) for item in raw)
            return str(raw)
        except Exception:
            return None

    @staticmethod
    def _remote_hostname(connection: Any) -> str:
        try:
            hostname = str(connection.getHostname()).strip()
            if hostname:
                return hostname
        except Exception:
            pass
        return socket.gethostname()

    @staticmethod
    def _collect_networks(connection: Any) -> set[str]:
        try:
            return {network.name() for network in connection.listAllNetworks()}
        except Exception:
            return set()

    @staticmethod
    def _collect_storage_pools(connection: Any) -> list[StoragePoolInfo]:
        pools: list[StoragePoolInfo] = []
        try:
            for pool in connection.listAllStoragePools():
                info = pool.info()
                pool_type = None
                try:
                    pool_type = ET.fromstring(pool.XMLDesc(0)).get("type")
                except Exception:
                    pass
                pools.append(StoragePoolInfo(
                    name=pool.name(),
                    capacity_mb=max(0, int(info[1]) // (1024 * 1024)) if len(info) > 1 else None,
                    available_mb=max(0, int(info[3]) // (1024 * 1024)) if len(info) > 3 else None,
                    pool_type=pool_type,
                ))
        except Exception:
            return []
        return pools

    @staticmethod
    def _collect_device_models(connection: Any) -> set[str]:
        models = {
            "virtio", "ide", "sata", "scsi", "e1000", "rtl8139",
            "pci-root", "pcie-root", "piix3-uhci", "qemu-xhci",
        }
        try:
            xml = connection.getDomainCapabilities(None, None, None, None, 0)
            root = ET.fromstring(xml)
            for node in root.findall(".//enum[@name='model']/value"):
                if node.text:
                    models.add(node.text)
        except Exception:
            pass
        return models

    def _expanded_cpu_features(
        self,
        connection: Any,
        cpu_node: ET.Element | None,
        fallback: set[str],
    ) -> set[str]:
        """Expand features inherited from a named libvirt CPU model using a read-only API."""
        if cpu_node is None or not hasattr(connection, "baselineCPU"):
            return fallback
        try:
            flag = getattr(self._libvirt, "VIR_CONNECT_BASELINE_CPU_EXPAND_FEATURES", 1)
            cpu_xml = ET.tostring(cpu_node, encoding="unicode")
            expanded = ET.fromstring(connection.baselineCPU([cpu_xml], flag))
            features = {
                name
                for node in expanded.findall("./feature")
                if (name := node.get("name")) is not None
            }
            return fallback | features
        except Exception:
            return fallback

    @staticmethod
    def _supports_capability(connection: Any, token: str) -> bool | None:
        try:
            xml = connection.getDomainCapabilities(None, None, None, None, 0)
            return token.lower() in xml.lower()
        except Exception:
            return None

    @staticmethod
    def _format_version(raw: int) -> str:
        major = raw // 1_000_000
        minor = (raw % 1_000_000) // 1_000
        patch = raw % 1_000
        return f"{major}.{minor}.{patch}"

    @staticmethod
    def _device_model(node: ET.Element) -> str:
        model = node.find("model")
        if model is not None and model.get("type"):
            return model.get("type", node.tag)
        target = node.find("target")
        if target is not None and target.get("bus"):
            return target.get("bus", node.tag)
        return node.get("model") or node.get("type") or node.tag


class LibvirtGuestInspector(AbstractContextManager["LibvirtGuestInspector"]):
    """Opt-in adapter for the fixed, non-mutating virDomainGetGuestInfo API.

    Libvirt classifies this query as ``domain:write``. It is deliberately kept
    separate from the main read-only inventory connection and must be enabled
    with a dedicated URI in the host registry.
    """

    def __init__(self, uri: str, libvirt_module: ModuleType | None = None) -> None:
        self.uri = uri
        self._libvirt = libvirt_module
        self._connection: Any = None

    def __enter__(self) -> LibvirtGuestInspector:
        try:
            if self._libvirt is None:
                import libvirt  # type: ignore[import-not-found]

                self._libvirt = libvirt
            self._connection = self._libvirt.open(self.uri)
            if self._connection is None:
                raise CollectorError(f"Unable to connect to guest inspection URI: {self.uri}")
            return self
        except (ImportError, OSError) as exc:
            raise CollectorError(
                "libvirt-python and a dedicated guest inspection connection are required"
            ) from exc

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def inspect(self, identifier: str) -> GuestInspectionInfo:
        if self._connection is None:
            raise CollectorError("Guest inspector must be used as a context manager")
        try:
            normalized_uuid = str(UUID(identifier))
        except ValueError:
            domain = self._connection.lookupByName(identifier)
        else:
            try:
                domain = self._connection.lookupByUUIDString(normalized_uuid)
            except Exception:
                domain = self._connection.lookupByName(identifier)
        helper = LibvirtCollector(self.uri, self._libvirt)
        return helper._query_guest_inspection(domain)
