from pathlib import Path

from lab.run_threat_experiment import execute, scenarios


def test_threat_experiment_covers_catalog_and_safe_baseline():
    configured = scenarios()
    assert configured[0].code == "B00"
    assert {item.threat_id for item in configured if item.threat_id} == {f"У-{number:02d}" for number in range(1, 13)}


def test_threat_experiment_passes_all_controlled_scenarios():
    report = execute(
        Path("profiles/compatible.json"),
        Path("config/security_profiles/strict.yaml"),
    )
    assert report["scenarios"] == 13
    assert report["passed"] == 13
    assert report["failed"] == 0
    assert report["audit_chain_valid"] is True
    assert report["metrics"]["expected_rule_detection_rate_percent"] == 100
    assert report["metrics"]["false_allow_rate_percent"] == 0
    assert report["metrics"]["false_block_rate_percent"] == 0
