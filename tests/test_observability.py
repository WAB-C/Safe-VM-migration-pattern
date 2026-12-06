from __future__ import annotations


def test_metrics_endpoint_records_http_requests(client, load_profile):
    client.get("/health")
    response = client.get("/metrics")
    assert response.status_code == 200
    assert "inspection_requests_total" in response.text
    assert 'http_requests_total{method="GET",route="/health",status="200"} 1.0' in response.text

    payload = load_profile("compatible.json")
    payload["vm"]["secure_boot"] = True
    payload["destination"]["secure_boot"] = False
    assessment = client.post("/api/v1/compatibility/check", json=payload)

    assert assessment.status_code == 200
    assert assessment.json()["security_decision"] == "BLOCK"
    metrics = client.get("/metrics").text
    assert 'assessment_decisions_total{decision="BLOCK"} 1.0' in metrics
    assert 'security_findings_total{rule_id="SEC-01",severity="CRITICAL"} 1.0' in metrics
    assert 'threat_assessment_results_total{status="DETECTED",threat_id="У-04"} 1.0' in metrics
    assert 'threat_findings_total{severity="CRITICAL",threat_id="У-04"} 1.0' in metrics
    assert 'threat_risk_score{threat_id="У-04"}' in metrics
    assert 'threat_evidence_completeness_percent{threat_id="У-04"} 100.0' in metrics
    assert "threat_catalog_coverage_percent" in metrics
    assert "assessment_evidence_completeness_percent" in metrics


def test_audit_verification_updates_metric(client):
    assert client.get("/api/v1/audit/verify").json() == {"valid": True}
    metrics = client.get("/metrics").text
    assert "audit_chain_valid 1.0" in metrics


def test_history_endpoint_is_available_without_database(client):
    response = client.get("/api/v1/inspection/history?limit=10")
    assert response.status_code == 200
    assert response.json() == []


def test_configuration_drift_metrics_are_recorded(client, load_profile):
    payload = load_profile("compatible.json")
    payload["approved_configuration_digest"] = "sha256:outdated"

    response = client.post("/api/v1/compatibility/check", json=payload)

    assert response.status_code == 200
    assert any(item["rule_id"] == "SEC-11" for item in response.json()["security_findings"])
    metrics = client.get("/metrics").text
    assert "configuration_drift_detected 1.0" in metrics
    assert 'configuration_drift_events_total{severity="CRITICAL"} 1.0' in metrics
