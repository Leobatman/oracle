"""Orquestra o ciclo do MVP: ingestão -> normalização -> intel -> evidência -> raciocínio."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from oracle.config import Settings, get_settings
from oracle.domain.models import (
    Asset,
    AssetCriticality,
    Exposure,
    RiskAssessment,
)
from oracle.evidence.store import EvidenceStore, aggregate_status
from oracle.ingestion import ADAPTERS
from oracle.intelligence.sources import IntelAggregator
from oracle.normalization.normalizer import Normalizer
from oracle.reasoning.exploitability import ExploitabilityContext, assess_exploitability
from oracle.reasoning.risk import assess_risk


@dataclass
class AnalysisResult:
    assets: list[Asset]
    assessments: list[RiskAssessment]
    warnings: list[str] = field(default_factory=list)


class Pipeline:
    def __init__(self, intel: IntelAggregator, settings: Settings | None = None):
        self.intel = intel
        self.settings = settings or get_settings()
        self.normalizer = Normalizer()
        self.store = EvidenceStore()
        self.warnings: list[str] = []

    def ingest(self, scanner: str, raw: bytes) -> None:
        if scanner not in ADAPTERS:
            raise ValueError(f"Scanner não suportado: {scanner}. Use: {', '.join(ADAPTERS)}")
        result = ADAPTERS[scanner]().parse(raw)
        self.warnings += [f"[{scanner}] {w}" for w in result.warnings]
        self.normalizer.merge(result)

    def apply_asset_context(self, context: dict[str, dict[str, Any]]) -> None:
        """context = {"10.0.0.5": {"criticality": "HIGH", "exposure": "INTERNET"}}"""
        for address, ctx in context.items():
            asset = self.normalizer.assets.get(address)
            if asset is None:
                self.warnings.append(f"Contexto para ativo desconhecido ignorado: {address}")
                continue
            if "criticality" in ctx:
                asset.criticality = AssetCriticality(ctx["criticality"].upper())
            if "exposure" in ctx:
                asset.exposure = Exposure(ctx["exposure"].upper())
            if "environment" in ctx:
                asset.environment = ctx["environment"]

    def analyze(self) -> AnalysisResult:
        for ev in self.normalizer.evidence.values():
            self.store.add(ev)

        assessments: list[RiskAssessment] = []
        for finding in self.normalizer.findings.values():
            asset = self.normalizer.asset(finding.asset_id)
            if asset is None:
                continue
            evidence = [self.store.get(e) for e in finding.evidence_ids]
            intel = self.intel.lookup(finding.cve_id) if finding.cve_id else None
            status = aggregate_status(evidence)

            exploitability, confidence = assess_exploitability(
                ExploitabilityContext(
                    finding=finding,
                    asset=asset,
                    evidence=evidence,
                    intel=intel,
                    min_confidence=self.settings.min_confidence,
                )
            )
            assessments.append(
                assess_risk(
                    finding,
                    asset,
                    intel,
                    exploitability,
                    status,
                    confidence,
                    min_confidence=self.settings.min_confidence,
                    always_review=self.settings.always_review_levels,
                )
            )

        assessments.sort(key=lambda r: r.score, reverse=True)
        self.warnings += [f"[intel] {e}" for e in self.intel.errors]
        return AnalysisResult(
            assets=list(self.normalizer.assets.values()),
            assessments=assessments,
            warnings=self.warnings,
        )
