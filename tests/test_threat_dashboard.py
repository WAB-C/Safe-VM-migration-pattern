import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_threat_dashboard_has_unique_panels_and_required_metrics():
    dashboard = json.loads(
        (ROOT / "docker/observability/grafana/dashboards/threat-monitoring.json").read_text(
            encoding="utf-8"
        )
    )
    panels = dashboard["panels"]
    queries = "\n".join(
        target.get("expr", "")
        for panel in panels
        for target in panel.get("targets", [])
    )

    assert dashboard["uid"] == "safe-vm-threats"
    assert dashboard["style"] == "light"
    assert len({panel["id"] for panel in panels}) == len(panels)
    for metric in {
        "threat_assessment_results_total",
        "threat_findings_total",
        "threat_risk_score",
        "threat_evidence_completeness_percent",
        "threat_rule_coverage_percent",
        "configuration_drift_detected",
        "guest_inspection_results_total",
    }:
        assert metric in queries


def test_threat_alerts_are_present():
    payload = yaml.safe_load(
        (ROOT / "docker/observability/alerts.yml").read_text(encoding="utf-8")
    )
    names = {
        rule["alert"]
        for group in payload["groups"]
        for rule in group["rules"]
    }

    assert {
        "MigrationThreatDetected",
        "ThreatEvidenceIncomplete",
        "ConfigurationDriftDetected",
    } <= names
