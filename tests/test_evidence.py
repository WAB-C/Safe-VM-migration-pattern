import json

from app.analyzer import PolicyEngine, PreMigrationAnalyzer, RiskEngine
from app.audit import AuditLogger
from app.inspection import render_html
from app.models.migration import MigrationCheckRequest
from app.services import CompatibilityService


def test_generated_findings_include_structured_evidence(load_profile, tmp_path):
    service = CompatibilityService(
        analyzer=PreMigrationAnalyzer.default(),
        risk_engine=RiskEngine(),
        policy_engine=PolicyEngine(),
        audit_logger=AuditLogger(tmp_path / "audit.jsonl"),
    )
    request = MigrationCheckRequest.model_validate(load_profile("different_architecture.json"))

    result = service.check(request)
    findings = result.model_dump(mode="json")["issues"]
    assert findings
    assert all(finding["evidence"] for finding in findings)
    assert all(
        fact["collection_source"] == "json" and fact["observed_at"]
        for finding in findings
        for fact in finding["evidence"]
    )
    architecture = next(item for item in findings if item["rule_id"] == "BR-04")
    assert architecture["threat_ids"] == ["У-07"]
    fact = architecture["evidence"][0]
    assert fact["field_path"] == "destination.architecture"
    assert fact["comparison"] == "equals"
    assert fact["outcome"] == "MISMATCH"
    assert result.security_profile_id == "standard"
    assert result.security_profile_version == "1.3.0"
    assert result.threat_catalog_version == "migration-threats-1.3"
    assert result.vulnerability_catalog_version == "virtualization-vulnerabilities-1.1"
    assert result.risk_score > 0
    assert result.technical_risk_score > 0
    assert all(item.risk is not None for item in result.issues)
    audit = json.loads((tmp_path / "audit.jsonl").read_text(encoding="utf-8"))
    assert audit["risk_score"] == result.risk_score


def test_html_report_displays_evidence():
    snapshot = {
        "inspection_id": "INSPECT-EVIDENCE",
        "inspected_at": "2026-12-02T12:00:00+00:00",
        "status": "COMPLETE",
        "result": {
            "decision": "BLOCK",
            "risk_level": "CRITICAL",
            "technical_risk": "CRITICAL",
            "security_risk": "ACCEPTABLE",
            "security_decision": "ALLOW",
            "risk_score": 80,
            "technical_risk_score": 80,
            "security_risk_score": 0,
            "data_gaps": [],
            "issues": [{
                "rule_id": "BR-05",
                "threat_ids": ["У-07"],
                "severity": "CRITICAL",
                "message": "Недостаточно памяти",
                "remediation": "Увеличить объём памяти",
                "risk": {
                    "likelihood": 4,
                    "impact": 5,
                    "confidence": "HIGH",
                    "base_score": 80,
                    "uncertainty_multiplier": 1,
                    "applied_controls": [],
                    "reduction_percent": 0,
                    "score": 80,
                },
                "evidence": [{
                    "field_path": "destination.memory_mb",
                    "observed_value": 1024,
                    "expected_value": 2048,
                    "comparison": "greater_than_or_equal",
                    "outcome": "MISMATCH",
                }],
            }],
        },
    }

    report = render_html(snapshot)

    assert "Доказательства" in report
    assert "destination.memory_mb" in report
    assert "У-07" in report
    assert "1024" in report
    assert "2048" in report
    assert "80/100" in report
    assert "P=4" in report

