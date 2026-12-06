from copy import deepcopy


def test_compatible_environment(client, load_profile):
    response = client.post("/api/v1/compatibility/check", json=load_profile("compatible.json"))
    assert response.status_code == 200
    assert response.json()["decision"] == "ALLOW"
    assert response.json()["issues"] == []


def test_missing_required_cpu_feature_blocks(client, load_profile):
    payload = load_profile("compatible.json")
    payload["vm"]["cpu"]["required_features"].append("avx512f")
    response = client.post("/api/v1/compatibility/check", json=payload)
    result = response.json()
    assert result["decision"] == "BLOCK"
    assert any(item["rule_id"] == "BR-01" and "avx512f" in item["message"] for item in result["issues"])


def test_legacy_features_alias_is_required(client, load_profile):
    payload = deepcopy(load_profile("compatible.json"))
    payload["vm"]["cpu"] = {"model": "host-model", "features": ["nx", "avx512f"]}
    result = client.post("/api/v1/compatibility/check", json=payload).json()
    assert result["decision"] == "BLOCK"


def test_missing_nx_is_critical(client, load_profile):
    result = client.post("/api/v1/compatibility/check", json=load_profile("missing_nx.json")).json()
    assert result["risk_level"] == "CRITICAL"
    assert {item["rule_id"] for item in result["issues"]} == {"BR-02"}


def test_missing_aes_is_warning(client, load_profile):
    payload = load_profile("compatible.json")
    payload["destination"]["cpu"]["features"].remove("aes")
    result = client.post("/api/v1/compatibility/check", json=payload).json()
    assert result["decision"] == "ALLOW_WITH_WARNING"
    assert {item["rule_id"] for item in result["issues"]} == {"BR-03"}
