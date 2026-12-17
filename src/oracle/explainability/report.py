"""Explainability Layer (seção 9): distingue fatos, inferências e limitações."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from oracle import __version__
from oracle.pipeline import AnalysisResult


def to_json(result: AnalysisResult) -> str:
    payload = {
        "generator": f"ORACLE {__version__}",
        "generated_at": datetime.now(UTC).isoformat(),
        "assets": [a.model_dump(mode="json") for a in result.assets],
        "assessments": [r.model_dump(mode="json") for r in result.assessments],
        "warnings": result.warnings,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def to_markdown(result: AnalysisResult) -> str:
    lines = [
        "# ORACLE — Relatório de Avaliação",
        "",
        f"Gerado em {datetime.now(UTC):%Y-%m-%d %H:%M UTC} · ORACLE {__version__}",
        "",
        "> Severidade ≠ Explorabilidade ≠ Risco. A confiança é mostrada separadamente.",
        "",
        "| Risco | Score | Ativo | CVE / Descoberta | Severidade | Explorabilidade | Evidência | Confiança | Decisão |",  # noqa: E501
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in result.assessments:
        lines.append(
            f"| **{r.level}** | {r.score:.2f} | {r.asset_address} | {r.cve or r.title} | "
            f"{r.severity_label or '—'} | {r.exploitability} | {r.evidence_status} | "
            f"{r.confidence.level} ({r.confidence.score:.2f}) | {r.decision} |"
        )

    lines += ["", "## Detalhamento", ""]
    for r in result.assessments:
        lines.append(f"### {r.cve or r.finding_id} @ {r.asset_address} — {r.level}")
        lines.append("")
        lines.append(f"_{r.title}_ · fontes de evidência: {r.evidence_status}")
        lines.append("")
        for kind, title in (
            ("fact", "Fatos"),
            ("inference", "Inferências"),
            ("assumption", "Suposições"),
        ):
            items = [f for f in r.contributing_factors if f.kind == kind]
            if items:
                lines.append(f"**{title}**")
                lines += [f"- `{f.name}` = {f.value:.2f} — {f.rationale}" for f in items]
                lines.append("")
        if r.limitations:
            lines.append("**Limitações**")
            lines += [f"- {lim}" for lim in r.limitations]
            lines.append("")

    if result.warnings:
        lines += ["## Avisos", ""] + [f"- {w}" for w in result.warnings]
    return "\n".join(lines) + "\n"
