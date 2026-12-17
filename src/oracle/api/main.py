"""API FastAPI (seção 11). Armazenamento em memória no MVP — trocar por PostgreSQL."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import FastAPI, HTTPException, UploadFile
from pydantic import BaseModel, Field

from oracle import __version__
from oracle.domain.models import RiskAssessment
from oracle.explainability.report import to_markdown
from oracle.intelligence.sources import EPSSClient, IntelAggregator, KEVClient, NVDClient
from oracle.pipeline import AnalysisResult, Pipeline

app = FastAPI(title="ORACLE", version=__version__, description="Exploitability & Risk Reasoning")

# TODO(Phase 1): persistência em PostgreSQL + autenticação (seção 13).
_ASSESSMENTS: dict[str, Pipeline] = {}
_CONTEXT: dict[str, dict[str, dict[str, Any]]] = {}
_RESULTS: dict[str, AnalysisResult] = {}


def intel_factory() -> IntelAggregator:
    return IntelAggregator([NVDClient(), KEVClient(), EPSSClient()])


class AssessmentCreate(BaseModel):
    name: str = Field(max_length=200)
    asset_context: dict[str, dict[str, Any]] = Field(default_factory=dict)


class AssessmentOut(BaseModel):
    id: str
    name: str
    status: str


_NAMES: dict[str, str] = {}


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@app.post("/api/v1/assessments", response_model=AssessmentOut, status_code=201)
def create_assessment(body: AssessmentCreate) -> AssessmentOut:
    aid = f"ASM-{uuid.uuid4().hex[:10]}"
    pipe = Pipeline(intel_factory())
    _ASSESSMENTS[aid] = pipe
    _CONTEXT[aid] = body.asset_context
    _NAMES[aid] = body.name
    return AssessmentOut(id=aid, name=body.name, status="CREATED")


@app.get("/api/v1/assessments/{aid}", response_model=AssessmentOut)
def get_assessment(aid: str) -> AssessmentOut:
    if aid not in _ASSESSMENTS:
        raise HTTPException(404, "Assessment não encontrado")
    return AssessmentOut(
        id=aid, name=_NAMES[aid], status="ANALYZED" if aid in _RESULTS else "CREATED"
    )


@app.post("/api/v1/assessments/{aid}/findings/import")
async def import_findings(aid: str, scanner: str, file: UploadFile) -> dict[str, Any]:
    pipe = _ASSESSMENTS.get(aid)
    if pipe is None:
        raise HTTPException(404, "Assessment não encontrado")
    try:
        pipe.ingest(scanner, await file.read())
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {
        "assets": len(pipe.normalizer.assets),
        "findings": len(pipe.normalizer.findings),
        "evidence": len(pipe.normalizer.evidence),
    }


@app.post("/api/v1/assessments/{aid}/analyze", response_model=list[RiskAssessment])
def analyze(aid: str) -> list[RiskAssessment]:
    pipe = _ASSESSMENTS.get(aid)
    if pipe is None:
        raise HTTPException(404, "Assessment não encontrado")
    pipe.apply_asset_context(_CONTEXT.get(aid, {}))
    _RESULTS[aid] = pipe.analyze()
    return _RESULTS[aid].assessments


@app.get("/api/v1/assessments/{aid}/report")
def report(aid: str) -> dict[str, str]:
    if aid not in _RESULTS:
        raise HTTPException(404, "Assessment ainda não analisado")
    return {"format": "markdown", "content": to_markdown(_RESULTS[aid])}
