from app.collectors import LibvirtCollector, LibvirtGuestInspector

CAPABILITIES = """
<capabilities>
  <host>
    <cpu>
      <arch>x86_64</arch><model>Skylake-Server</model><vendor>Intel</vendor>
      <feature name="aes"/><feature name="avx2"/>
    </cpu>
  </host>
</capabilities>
"""

DOMAIN_XML = """
<domain type="kvm">
  <name>demo-vm</name><uuid>11111111-2222-3333-4444-555555555555</uuid>
  <memory unit="KiB">4194304</memory><vcpu>2</vcpu>
  <cpu mode="custom"><model>Skylake-Server</model><feature policy="require" name="nx"/></cpu>
  <os><type machine="pc-q35-8.2">hvm</type></os>
  <devices>
    <disk type="file" device="disk"><target dev="vda" bus="virtio"/></disk>
    <interface type="network"><source network="prod"/><model type="virtio"/></interface>
    <graphics type="vnc" port="-1"/>
  </devices>
</domain>
"""


class FakeDomain:
    def XMLDesc(self, flags):
        return DOMAIN_XML

    def UUIDString(self):
        return "11111111-2222-3333-4444-555555555555"

    def name(self):
        return "demo-vm"


class FakeConnection:
    closed = False

    def getCapabilities(self):
        return CAPABILITIES

    def getInfo(self):
        return ["x86_64", 32 * 1024, 16, 2500, 1, 1, 8, 2]

    def getFreeMemory(self):
        return 8 * 1024 * 1024 * 1024

    def getHostname(self):
        return "kvm-source.example.test"

    def getLibVersion(self):
        return 8_000_000

    def getVersion(self):
        return 8_002_001

    def baselineCPU(self, cpus, flags):
        assert flags == 1
        assert "Skylake-Server" in cpus[0]
        return '<cpu><model>Skylake-Server</model><feature policy="require" name="nx"/></cpu>'

    def lookupByUUIDString(self, identifier):
        raise RuntimeError("not a UUID")

    def lookupByName(self, identifier):
        assert identifier == "demo-vm"
        return FakeDomain()

    def close(self):
        self.closed = True


class FakeLibvirt:
    VIR_CONNECT_BASELINE_CPU_EXPAND_FEATURES = 1

    def __init__(self):
        self.connection = FakeConnection()

    def openReadOnly(self, uri):
        assert uri == "qemu:///system"
        return self.connection


def test_collects_host_and_vm_into_canonical_models():
    module = FakeLibvirt()
    with LibvirtCollector(libvirt_module=module) as collector:
        host = collector.collect_host()
        vm = collector.collect_vm("demo-vm")

    assert host.hypervisor == "kvm"
    assert host.hypervisor_version == "8.2.1"
    assert host.libvirt_version == "8.0.0"
    assert host.hostname == "kvm-source.example.test"
    assert host.memory_mb == 32768
    assert host.available_memory_mb == 8192
    assert host.cpu is not None
    assert host.cpu.features == {"nx", "aes", "avx2"}
    assert vm.memory_mb == 4096
    assert vm.cpu.model == "Skylake-Server"
    assert vm.cpu.required_features == {"nx"}
    assert {device.model for device in vm.virtual_devices} == {"virtio"}
    assert vm.device_inventory_complete is True
    assert vm.display_protocols == {"vnc"}
    assert vm.networks[0].network == "prod"
    assert vm.guest_inspection is not None
    assert vm.guest_inspection.status.value == "NOT_CONFIGURED"
    assert module.connection.closed is True


def test_connection_security_is_derived_from_libvirt_uri():
    ssh = LibvirtCollector("qemu+ssh://host/system?known_hosts_verify=ignore")
    tls = LibvirtCollector("qemu+tls://host/system?no_verify=1")
    tcp = LibvirtCollector("qemu+tcp://host/system")
    local = LibvirtCollector("qemu:///system")

    assert ssh._transport() == "ssh"
    assert ssh._peer_identity_verified("ssh") is False
    assert tls._transport() == "tls"
    assert tls._peer_identity_verified("tls") is False
    assert tcp._transport() == "tcp"
    assert tcp._peer_identity_verified("tcp") is False
    assert local._transport() == "local"
    assert local._peer_identity_verified("local") is True


GUEST_DOMAIN_XML = DOMAIN_XML.replace(
    "</devices>",
    '<channel type="unix"><target type="virtio" name="org.qemu.guest_agent.0"/></channel></devices>',
)


class FakeGuestDomain(FakeDomain):
    def XMLDesc(self, flags):
        return GUEST_DOMAIN_XML

    def guestInfo(self, types, flags):
        assert types == 31
        assert flags == 0
        return {
            "hostname": "guest.example.test",
            "timezone.name": "Europe/Moscow",
            "timezone.offset": 10800,
            "os.id": "ubuntu",
            "os.pretty-name": "Ubuntu 24.04 LTS",
            "os.version-id": "24.04",
            "os.kernel-release": "6.8.0-88-generic",
            "os.machine": "x86_64",
            "if.count": 1,
            "if.0.name": "ens3",
            "if.0.hwaddr": "52:54:00:11:22:33",
            "if.0.addr.count": 1,
            "if.0.addr.0.type": "ipv4",
            "if.0.addr.0.addr": "192.0.2.10",
            "if.0.addr.0.prefix": 24,
            "fs.count": 1,
            "fs.0.name": "/dev/vda2",
            "fs.0.mountpoint": "/",
            "fs.0.fstype": "ext4",
            "fs.0.total-bytes": 20_000_000_000,
            "fs.0.used-bytes": 8_000_000_000,
        }


class FakeGuestConnection(FakeConnection):
    def lookupByName(self, identifier):
        assert identifier == "demo-vm"
        return FakeGuestDomain()


class FakeGuestLibvirt(FakeLibvirt):
    VIR_DOMAIN_GUEST_INFO_OS = 1
    VIR_DOMAIN_GUEST_INFO_TIMEZONE = 2
    VIR_DOMAIN_GUEST_INFO_HOSTNAME = 4
    VIR_DOMAIN_GUEST_INFO_FILESYSTEM = 8
    VIR_DOMAIN_GUEST_INFO_INTERFACES = 16

    def __init__(self):
        self.connection = FakeGuestConnection()

    def open(self, uri):
        assert uri == "qemu:///system"
        return self.connection


def test_collects_limited_guest_os_information_through_typed_libvirt_api():
    with LibvirtGuestInspector(
        "qemu:///system", libvirt_module=FakeGuestLibvirt()
    ) as inspector:
        guest = inspector.inspect("demo-vm")

    assert guest.status.value == "AVAILABLE"
    assert guest.hostname == "guest.example.test"
    assert guest.os is not None
    assert guest.os.pretty_name == "Ubuntu 24.04 LTS"
    assert guest.os.kernel_release == "6.8.0-88-generic"
    assert guest.interfaces[0].addresses[0].address == "192.0.2.10"
    assert guest.filesystems[0].mountpoint == "/"


class UnavailableGuestDomain(FakeGuestDomain):
    def guestInfo(self, types, flags):
        raise RuntimeError("agent is not responding")


class UnavailableGuestConnection(FakeGuestConnection):
    def lookupByName(self, identifier):
        return UnavailableGuestDomain()


class UnavailableGuestLibvirt(FakeGuestLibvirt):
    def __init__(self):
        self.connection = UnavailableGuestConnection()


def test_guest_agent_failure_is_explicit_but_does_not_abort_vm_inventory():
    with LibvirtGuestInspector(
        "qemu:///system", libvirt_module=UnavailableGuestLibvirt()
    ) as inspector:
        guest = inspector.inspect("demo-vm")

    assert guest.status.value == "UNAVAILABLE"
    assert "не ответил" in (guest.reason or "")


def test_read_only_collector_does_not_query_privileged_guest_api():
    with LibvirtCollector(libvirt_module=FakeGuestLibvirt()) as collector:
        vm = collector.collect_vm("demo-vm")

    assert vm.guest_inspection is not None
    assert vm.guest_inspection.status.value == "UNAVAILABLE"
    assert "read-only" in (vm.guest_inspection.reason or "")
