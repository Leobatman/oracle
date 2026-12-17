"""Risk Decision Engine (seção 7).

Modelo conceitual do documento: R = S × E × A × X × C.

Implementação: usamos a MÉDIA GEOMÉTRICA (R ** 1/5). Ela preserva exatamente a
mesma ordenação do produto (é monotônica), mas não "encolhe" o valor — com o
produto puro, cinco fatores de 0.8 dariam 0.33, o que dificulta definir
limiares. Ver docs/adr/0002-modelo-de-risco.md.

A confiança é SEMPRE reportada separadamente do score.
"""

from __future__ import annotations

import math

from oracle.domain.models import (
    Asset,
    AssetCriticality,
    Confidence,
    ConfidenceLevel,
    CVERecord,
    Decision,
    EvidenceStatus,
    ExploitabilityAssessment,
    ExploitabilityLevel,
    Factor,
    Finding,
    RiskAssessment,
    RiskLevel,
)
from oracle.reasoning.exploitability import EXPOSURE_VALUE

CRITICALITY_VALUE = {
    AssetCriticality.LOW: 0.25,
    AssetCriticality.MEDIUM: 0.5,
    AssetCriticality.HIGH: 0.75,
    AssetCriticality.CRITICAL: 1.0,
}

SCANNER_SEVERITY = {"critical": 0.95, "high": 0.8, "medium": 0.55, "low": 0.3, "info": 0.1}

THRESHOLDS = [
    (0.80, RiskLevel.CRITICAL),
    (0.65, RiskLevel.HIGH),
    (0.50, RiskLevel.MEDIUM),
    (0.30, RiskLevel.LOW),
]

_FLOOR = 0.01  # evita log(0) / zerar tudo por um único fator


def severity_label(cvss: float | None) -> str | None:
    if cvss is None:
        return None
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    if cvss > 0:
        return "LOW"
    return "NONE"


def confidence_level(score: float) -> ConfidenceLevel:
    if score >= 0.7:
        return ConfidenceLevel.HIGH
    if score >= 0.45:
        return ConfidenceLevel.MEDIUM
    return ConfidenceLevel.LOW


def geometric_mean(values: list[float]) -> float:
    vals = [max(v, _FLOOR) for v in values]
    return math.exp(sum(math.log(v) for v in vals) / len(vals))


def assess_risk(
    finding: Finding,
    asset: Asset,
    intel: CVERecord | None,
    exploitability: ExploitabilityAssessment,
    evidence_status: EvidenceStatus,
    confidence_score: float,
    min_confidence: float = 0.35,
    always_review: tuple[str, ...] = ("CRITICAL", "HIGH"),
) -> RiskAssessment:
    factors: list[Factor] = []
    limitations = list(exploitability.limitations)

    # S — severidade normalizada
    if intel and intel.cvss_base is not None:
        s = intel.cvss_base / 10
        factors.append(Factor(name="severity", value=s, rationale=f"CVSS base {intel.cvss_base}"))
    elif finding.scanner_severity and finding.scanner_severity.lower() in SCANNER_SEVERITY:
        s = SCANNER_SEVERITY[finding.scanner_severity.lower()]
        factors.append(
            Factor(
                name="severity",
                value=s,
                rationale=f"Severidade informada pelo scanner: {finding.scanner_severity}",
                kind="inference",
            )
        )
    else:
        s = 0.5
        factors.append(
            Factor(name="severity", value=s, rationale="Severidade desconhecida", kind="assumption")
        )
        limitations.append("Severidade não disponível — valor neutro assumido")

    # E, A, X, C
    e = exploitability.score
    a = CRITICALITY_VALUE[asset.criticality]
    x = EXPOSURE_VALUE[asset.exposure]
    c = confidence_score
    factors += [
        Factor(
            name="exploitability",
            value=e,
            rationale=f"Nível {exploitability.level.value} (derivado pelo motor)",
            kind="inference",
        ),
        Factor(name="asset_criticality", value=a, rationale=f"Criticidade {asset.criticality}"),
        Factor(name="exposure", value=x, rationale=f"Exposição {asset.exposure}"),
        Factor(name="evidence_confidence", value=c, rationale="Confiança agregada das evidências"),
    ]

    score = round(geometric_mean([s, e, a, x, c]), 3)

    if c < min_confidence or exploitability.level in (
        ExploitabilityLevel.INCONCLUSIVE,
        ExploitabilityLevel.UNASSESSED,
    ):
        level = RiskLevel.INCONCLUSIVE
    else:
        level = next((lvl for t, lvl in THRESHOLDS if score >= t), RiskLevel.INFORMATIONAL)

    decision = (
        Decision.HUMAN_REVIEW_REQUIRED
        if level.value in always_review or level is RiskLevel.INCONCLUSIVE
        else Decision.AUTO_ACCEPTED
    )

    return RiskAssessment(
        finding_id=finding.id,
        asset_id=asset.id,
        asset_address=asset.address,
        title=finding.title,
        cve=finding.cve_id,
        level=level,
        score=score,
        severity_label=severity_label(intel.cvss_base if intel else None),
        exploitability=exploitability.level,
        evidence_status=evidence_status,
        confidence=Confidence(level=confidence_level(c), score=c),
        contributing_factors=factors,
        limitations=sorted(set(limitations)),
        decision=decision,
    )
