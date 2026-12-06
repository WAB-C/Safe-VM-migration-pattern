from __future__ import annotations

from pathlib import Path

from app.collectors import HostRegistry, RegisteredHost
from app.main import create_app
from app.services import CollectionService


class FakeCollector:
    def __init__(self, uri):
        self.uri = uri

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return None

    def collect_host(self):
        from app.models.environment import CPUInfo, HostInfo

        destination = "destination" in self.uri
        return HostInfo(
            hostname="kvm-destination" if destination else "kvm-source",
            hypervisor="kvm",
            hypervisor_version="8.2",
            architecture="x86_64",
            cpu=CPUInfo(
                vendor="Intel",
                model="Xeon",
                features={"nx", "sse4.2"} if destination else {"nx", "sse4.2", "avx2"},
                logical_count=8,
            ),
            memory_mb=16384,
        )

    def collect_vm(self, identifier):
        from app.models.migration import VMCPURequirements, VMInfo

        return VMInfo(
            id=identifier,
            name=identifier,
            os="Ubuntu 24.04",
            memory_mb=4096,
            vcpu_count=2,
            cpu=VMCPURequirements(required_features={"nx"}, preferred_features={"avx2"}),
        )


class IncompleteDestinationCollector(FakeCollector):
    def collect_host(self):
        host = super().collect_host()
        if "destination" in self.uri:
            host.cpu = None
            host.memory_mb = None
            host.networks = set()
            host.supported_device_models = set()
            host.storage_pools = []
        return host

    def collect_vm(self, identifier):
        from app.models.environment import NetworkAttachment, VirtualDevice
        from app.models.migration import DiskInfo

        vm = super().collect_vm(identifier)
        vm.networks = [NetworkAttachment(network="default")]
        vm.virtual_devices = [VirtualDevice(type="interface", model="virtio")]
        vm.disks = [DiskInfo(target="vda", bus="virtio", size_mb=128)]
        return vm


def test_collect_and_check_uses_two_registered_collectors(tmp_path: Path):
    app = create_app(tmp_path / "audit.jsonl")
    app.state.collection_service = CollectionService(
        HostRegistry(
            hosts=[
                RegisteredHost(id="source", uri="qemu:///system"),
                RegisteredHost(id="destination", uri="qemu+ssh://destination/system"),
            ]
        ),
        collector_factory=FakeCollector,
        metrics=app.state.metrics,
    )
    from fastapi.testclient import TestClient

    response = TestClient(app).post(
        "/api/v1/compatibility/collect-and-check",
        json={
            "migration_id": "MIG-COLLECT-001",
            "vm_ref": "vm-001",
            "source_host_id": "source",
            "destination_host_id": "destination",
        },
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "ALLOW_WITH_WARNING"
    assert response.json()["issues"][0]["rule_id"] == "BR-01"
    metrics = TestClient(app).get("/metrics").text
    assert 'libvirt_connection_attempts_total{result="success",role="source",transport="local"} 1.0' in metrics
    assert 'libvirt_connection_attempts_total{result="success",role="destination",transport="ssh"} 1.0' in metrics


def test_collect_and_check_marks_incomplete_inventory_as_data_unavailable(tmp_path: Path):
    app = create_app(tmp_path / "audit.jsonl")
    app.state.collection_service = CollectionService(
        HostRegistry(
            hosts=[
                RegisteredHost(id="source", uri="source"),
                RegisteredHost(id="destination", uri="destination"),
            ]
        ),
        collector_factory=IncompleteDestinationCollector,
    )
    from fastapi.testclient import TestClient

    response = TestClient(app).post(
        "/api/v1/compatibility/collect-and-check",
        json={
            "migration_id": "MIG-INCOMPLETE-001",
            "vm_ref": "vm-001",
            "source_host_id": "source",
            "destination_host_id": "destination",
        },
    )

    assert response.status_code == 200
    result = response.json()
    assert result["status"] == "DATA_UNAVAILABLE"
    assert set(result["data_gaps"]) == {
        "destination.cpu",
        "destination.memory_mb",
        "destination.networks",
        "destination.supported_device_models",
        "destination.storage_pools",
    }


def test_collect_and_check_returns_503_for_unknown_host(client):
    response = client.post(
        "/api/v1/compatibility/collect-and-check",
        json={
            "migration_id": "MIG-COLLECT-002",
            "vm_ref": "vm-001",
            "source_host_id": "unknown",
            "destination_host_id": "unknown",
        },
    )
    assert response.status_code == 503
