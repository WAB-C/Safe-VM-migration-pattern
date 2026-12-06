import pytest


@pytest.mark.parametrize(
    ("profile", "decision"),
    [
        ("compatible.json", "ALLOW"),
        ("missing_avx2.json", "ALLOW_WITH_WARNING"),
        ("missing_nx.json", "BLOCK"),
        ("insufficient_memory.json", "BLOCK"),
        ("different_architecture.json", "BLOCK"),
    ],
)
def test_demo_profiles(client, load_profile, profile, decision):
    result = client.post("/api/v1/compatibility/check", json=load_profile(profile)).json()
    assert result["decision"] == decision
