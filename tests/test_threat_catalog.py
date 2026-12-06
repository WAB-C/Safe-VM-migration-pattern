from pathlib import Path

import pytest
from pydantic import ValidationError

from app.analyzer import PreMigrationAnalyzer
from app.security.threats import ThreatCatalog, ThreatCoverage, load_threat_catalog

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_project_threat_catalog_is_valid_and_versioned():
    catalog = load_threat_catalog(PROJECT_ROOT / "config" / "threat_catalog.yaml")

    assert catalog.version == "migration-threats-1.3"
    assert len(catalog.threats) == 12
    assert catalog.by_id("У-02").coverage is ThreatCoverage.PRECONDITION
    assert "SEC-06" in catalog.by_id("У-02").related_rules
    assert catalog.by_id("У-12").coverage is ThreatCoverage.OUT_OF_SCOPE
    assert catalog.by_id("У-12").boundary


def test_catalog_maps_every_current_rule_to_at_least_one_threat():
    analyzer = PreMigrationAnalyzer.default(secure_mode=True)
    mapped_rules = {
        rule_id
        for threat in analyzer.threat_catalog.threats
        for rule_id in threat.related_rules
    }

    assert {rule.id for rule in analyzer.rules} <= mapped_rules


def test_catalog_rejects_duplicate_identifiers():
    threat = {
        "id": "У-01",
        "title": "Проверяемая угроза",
        "description": "Описание",
        "assets": ["актив"],
        "phases": ["PLANNING"],
        "consequences": ["последствие"],
        "conditions": ["условие"],
        "coverage": "DIRECT",
        "sources": [{"title": "NIST", "url": "https://csrc.nist.gov/"}],
    }

    with pytest.raises(ValidationError, match="identifiers must be unique"):
        ThreatCatalog.model_validate({
            "version": "test-1",
            "title": "Тест",
            "scope": "Тестовая область",
            "threats": [threat, threat],
        })


def test_out_of_scope_threat_requires_boundary():
    with pytest.raises(ValidationError, match="must explain the assessment boundary"):
        ThreatCatalog.model_validate({
            "version": "test-1",
            "title": "Тест",
            "scope": "Тестовая область",
            "threats": [{
                "id": "У-01",
                "title": "Внешняя угроза",
                "description": "Описание",
                "assets": ["актив"],
                "phases": ["POST_MIGRATION"],
                "consequences": ["последствие"],
                "conditions": ["условие"],
                "coverage": "OUT_OF_SCOPE",
                "sources": [{"title": "NIST", "url": "https://csrc.nist.gov/"}],
            }],
        })
