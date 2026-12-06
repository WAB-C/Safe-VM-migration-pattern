from __future__ import annotations

import json
from pathlib import Path

from packaging.version import InvalidVersion, Version

from app.models.vulnerability import (
    AffectedVersionRange,
    ComponentSecurityEvidence,
    DistributionAdvisory,
    VendorSecurityStatus,
    VersionBasis,
    VulnerabilityAssessment,
    VulnerabilityCatalog,
    VulnerabilityRecord,
    VulnerabilityStatus,
)


def load_vulnerability_catalog(path: Path) -> VulnerabilityCatalog:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Vulnerability catalog must be a JSON object")
    return VulnerabilityCatalog.model_validate(payload)


def _parse_upstream_version(value: str) -> Version:
    try:
        return Version(value)
    except InvalidVersion as exc:
        raise ValueError(f"Invalid upstream version: {value}") from exc


def _is_in_range(version: Version, affected: AffectedVersionRange) -> bool:
    if affected.introduced is not None and version < _parse_upstream_version(affected.introduced):
        return False
    if affected.fixed is not None and version >= _parse_upstream_version(affected.fixed):
        return False
    return True


def _matching_distribution_advisory(
    record: VulnerabilityRecord,
    evidence: ComponentSecurityEvidence,
) -> DistributionAdvisory | None:
    if evidence.distribution is None or evidence.distribution_release is None:
        return None
    distribution = evidence.distribution.casefold()
    release = evidence.distribution_release.casefold()
    return next(
        (
            advisory
            for advisory in record.distribution_advisories
            if advisory.distribution.casefold() == distribution and advisory.release.casefold() == release
        ),
        None,
    )


def assess_vulnerability(
    record: VulnerabilityRecord,
    evidence: ComponentSecurityEvidence,
) -> VulnerabilityAssessment:
    if record.component is not evidence.component:
        raise ValueError(f"Evidence for {evidence.component.value} cannot assess {record.component.value}")

    explicit_status = evidence.vendor_status_by_cve.get(record.id)
    if explicit_status in {VendorSecurityStatus.FIXED, VendorSecurityStatus.NOT_AFFECTED}:
        return _assessment(
            record,
            evidence,
            VulnerabilityStatus.NOT_VULNERABLE,
            f"Поставщик ОС подтвердил состояние {explicit_status.value} для установленного пакета.",
        )
    if explicit_status is VendorSecurityStatus.VULNERABLE:
        return _assessment(
            record,
            evidence,
            VulnerabilityStatus.VULNERABLE,
            "Поставщик ОС подтвердил уязвимость установленного пакета.",
        )

    distribution_advisory = _matching_distribution_advisory(record, evidence)
    if distribution_advisory is not None:
        if distribution_advisory.status is VendorSecurityStatus.NOT_AFFECTED:
            return _assessment(
                record,
                evidence,
                VulnerabilityStatus.NOT_VULNERABLE,
                "В бюллетене поставщика указано, что данный выпуск ОС не затронут.",
            )
        if (
            distribution_advisory.status is VendorSecurityStatus.FIXED
            and evidence.package_version == distribution_advisory.fixed_package_version
        ):
            return _assessment(
                record,
                evidence,
                VulnerabilityStatus.NOT_VULNERABLE,
                "Установленная версия пакета точно совпадает с исправленной версией из бюллетеня поставщика.",
            )

    if record.version_basis is VersionBasis.UPSTREAM_RANGE and evidence.upstream_version is not None:
        observed = _parse_upstream_version(evidence.upstream_version)
        if not any(_is_in_range(observed, affected) for affected in record.affected_ranges):
            return _assessment(
                record,
                evidence,
                VulnerabilityStatus.NOT_VULNERABLE,
                "Установленная upstream-версия находится вне известных уязвимых диапазонов.",
            )

    reason = (
        "Версия попадает в upstream-диапазон, но состояние исправлений пакета не подтверждено поставщиком ОС."
        if record.version_basis is VersionBasis.UPSTREAM_RANGE and evidence.upstream_version is not None
        else "Недостаточно данных поставщика ОС для определения применимости уязвимости."
    )
    return _assessment(record, evidence, VulnerabilityStatus.UPDATE_STATUS_UNKNOWN, reason)


def assess_component(
    catalog: VulnerabilityCatalog,
    evidence: ComponentSecurityEvidence,
) -> list[VulnerabilityAssessment]:
    return [
        assess_vulnerability(record, evidence)
        for record in catalog.vulnerabilities
        if record.component is evidence.component
    ]


def _assessment(
    record: VulnerabilityRecord,
    evidence: ComponentSecurityEvidence,
    status: VulnerabilityStatus,
    reason: str,
) -> VulnerabilityAssessment:
    return VulnerabilityAssessment(
        vulnerability_id=record.id,
        component=record.component,
        title=record.title,
        severity=record.severity,
        status=status,
        reason=reason,
        attack_surface=record.attack_surface,
        impact=record.impact,
        remediation=record.remediation,
        observed_upstream_version=evidence.upstream_version,
        observed_package_version=evidence.package_version,
        source_url=record.source_url,
    )
