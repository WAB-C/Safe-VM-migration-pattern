def test_different_architecture_blocks(client, load_profile):
    result = client.post("/api/v1/compatibility/check", json=load_profile("different_architecture.json")).json()
    assert result["decision"] == "BLOCK"
    assert "BR-04" in {item["rule_id"] for item in result["issues"]}


def test_insufficient_memory_blocks(client, load_profile):
    result = client.post("/api/v1/compatibility/check", json=load_profile("insufficient_memory.json")).json()
    assert result["decision"] == "BLOCK"
    assert "BR-05" in {item["rule_id"] for item in result["issues"]}


def test_insufficient_vcpu_blocks(client, load_profile):
    payload = load_profile("compatible.json")
    payload["vm"]["vcpu_count"] = 32
    result = client.post("/api/v1/compatibility/check", json=payload).json()
    assert result["decision"] == "BLOCK"
    assert "BR-06" in {item["rule_id"] for item in result["issues"]}


def test_resource_check_is_skipped_when_capacity_unknown(client, load_profile):
    payload = load_profile("compatible.json")
    del payload["destination"]["memory_mb"]
    del payload["destination"]["cpu"]["logical_count"]
    result = client.post("/api/v1/compatibility/check", json=payload).json()
    assert result["decision"] == "ALLOW"
