def test_unsupported_required_device_blocks(client, load_profile):
    payload = load_profile("compatible.json")
    payload["vm"]["virtual_devices"].append({"type": "disk", "model": "scsi-legacy"})
    result = client.post("/api/v1/compatibility/check", json=payload).json()
    assert result["decision"] == "BLOCK"
    assert "BR-09" in {item["rule_id"] for item in result["issues"]}


def test_missing_network_warns(client, load_profile):
    payload = load_profile("compatible.json")
    payload["vm"]["networks"] = [{"network": "isolated"}]
    result = client.post("/api/v1/compatibility/check", json=payload).json()
    assert result["decision"] == "ALLOW_WITH_WARNING"
    assert "BR-10" in {item["rule_id"] for item in result["issues"]}
