"""Normalization Engine (4.2): unifica ativos e deduplica descobertas de vários scanners."""

from __future__ import annotations

from oracle.domain.models import Asset, Evidence, Finding
from oracle.ingestion.base import IngestionResult


class Normalizer:
    def __init__(self) -> None:
        self.assets: dict[str, Asset] = {}  # address -> Asset
        self.findings: dict[tuple[str, str | None, str], Finding] = {}
        self.evidence: dict[str, Evidence] = {}
        self._asset_alias: dict[str, str] = {}  # id de origem -> id canônico

    def merge(self, result: IngestionResult) -> None:
        for asset in result.assets:
            canonical = self.assets.get(asset.address)
            if canonical is None:
                self.assets[asset.address] = asset
                self._asset_alias[asset.id] = asset.id
                continue
            self._asset_alias[asset.id] = canonical.id
            canonical.hostname = canonical.hostname or asset.hostname
            canonical.os = canonical.os or asset.os
            known = {s.key for s in canonical.services}
            canonical.services.extend(s for s in asset.services if s.key not in known)

        for ev in result.evidence:
            ev.asset_id = self._asset_alias.get(ev.asset_id, ev.asset_id)
            self.evidence[ev.id] = ev

        for finding in result.findings:
            finding.asset_id = self._asset_alias.get(finding.asset_id, finding.asset_id)
            existing = self.findings.get(finding.dedup_key)
            if existing is None:
                # tenta casar com finding do mesmo CVE no mesmo ativo sem serviço definido
                existing = self._match_loose(finding)
            if existing is None:
                self.findings[finding.dedup_key] = finding
            else:
                existing.sources = sorted(set(existing.sources) | set(finding.sources))
                existing.evidence_ids.extend(
                    e for e in finding.evidence_ids if e not in existing.evidence_ids
                )
                existing.scanner_severity = existing.scanner_severity or finding.scanner_severity
                existing.service_key = existing.service_key or finding.service_key

    def _match_loose(self, finding: Finding) -> Finding | None:
        if not finding.cve_id:
            return None
        for f in self.findings.values():
            if (
                f.asset_id == finding.asset_id
                and f.cve_id == finding.cve_id
                and (f.service_key is None or finding.service_key is None)
            ):
                return f
        return None

    def evidence_for(self, finding: Finding) -> list[Evidence]:
        return [self.evidence[e] for e in finding.evidence_ids if e in self.evidence]

    def asset(self, asset_id: str) -> Asset | None:
        return next((a for a in self.assets.values() if a.id == asset_id), None)
