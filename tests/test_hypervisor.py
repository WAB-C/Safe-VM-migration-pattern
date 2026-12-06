def test_unsupported_hypervisor_blocks(client, load_profile):
    payload = load_profile("compatible.json")
    payload["destination"]["hypervisor"] = "virtualbox"
    result = client.post("/api/v1/compatibility/check", json=payload).json()
    assert result["decision"] == "BLOCK"
    assert "BR-07" in {item["rule_id"] for item in result["issues"]}


def test_unsupported_configuration_version_blocks(client, load_profile):
    payload = load_profile("compatible.json")
    payload["vm"]["configuration_version"] = "pc-q35-99.0"
    result = client.post("/api/v1/compatibility/check", json=payload).json()
    assert result["decision"] == "BLOCK"
    assert "BR-08" in {item["rule_id"] for item in result["issues"]}


def test_aliases_are_normalized(client, load_profile):
    payload = load_profile("compatible.json")
    payload["destination"]["hypervisor"] = "QEMU/KVM"
    payload["destination"]["architecture"] = "x64"
    result = client.post("/api/v1/compatibility/check", json=payload).json()
    assert result["decision"] == "ALLOW"
