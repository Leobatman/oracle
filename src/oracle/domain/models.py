"""Modelo de domínio do ORACLE.

Princípio: Vulnerability Presence, Exploitability e Risk são conceitos
distintos e NUNCA devem ser tratados como sinônimos (seção 3 do conceito).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, computed_field


def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def _now() -> datetime:
    return datetime.now(UTC)


# --------------------------------------------------------------------------- #
# Enums (seções 5.1, 6.2 e 7.3)
# --------------------------------------------------------------------------- #


class EvidenceStatus(StrEnum):
    OBSERVED = "OBSERVED"
    SUSPECTED = "SUSPECTED"
    CORROBORATED = "CORROBORATED"
    VERIFIED = "VERIFIED"
    INCONCLUSIVE = "INCONCLUSIVE"


class EvidenceOrigin(StrEnum):
    """De onde a informação veio. Uma inferência de IA nunca vira OBSERVED (5.3)."""

    SCANNER = "SCANNER"
    INTELLIGENCE_FEED = "INTELLIGENCE_FEED"
    MANUAL = "MANUAL"
    AI_INFERENCE = "AI_INFERENCE"


class ExploitabilityLevel(StrEnum):
    UNASSESSED = "UNASSESSED"
    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"
    VERIFIED = "VERIFIED"
    INCONCLUSIVE = "INCONCLUSIVE"


class RiskLevel(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"
    INCONCLUSIVE = "INCONCLUSIVE"


class ConfidenceLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class AssetCriticality(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Exposure(StrEnum):
    INTERNAL = "INTERNAL"
    DMZ = "DMZ"
    INTERNET = "INTERNET"
    UNKNOWN = "UNKNOWN"


class Decision(StrEnum):
    AUTO_ACCEPTED = "AUTO_ACCEPTED"
    HUMAN_REVIEW_REQUIRED = "HUMAN_REVIEW_REQUIRED"


# --------------------------------------------------------------------------- #
# Ativos (4.3)
# --------------------------------------------------------------------------- #


class Service(BaseModel):
    port: int
    protocol: str = "tcp"
    name: str | None = None
    product: str | None = None
    version: str | None = None
    cpe: list[str] = Field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.protocol}/{self.port}"


class Asset(BaseModel):
    id: str = Field(default_factory=lambda: _new_id("AST"))
    address: str
    hostname: str | None = None
    os: str | None = None
    services: list[Service] = Field(default_factory=list)
    criticality: AssetCriticality = AssetCriticality.MEDIUM
    exposure: Exposure = Exposure.UNKNOWN
    environment: str | None = None  # prod, staging, lab...


# --------------------------------------------------------------------------- #
# Evidências (5.2 / 5.3)
# --------------------------------------------------------------------------- #


class Evidence(BaseModel):
    id: str = Field(default_factory=lambda: _new_id("EVD"))
    asset_id: str
    cve_id: str | None = None
    source: str  # ex.: "nmap", "nuclei", "cisa-kev"
    origin: EvidenceOrigin
    collected_at: datetime = Field(default_factory=_now)
    collection_method: str
    status: EvidenceStatus = EvidenceStatus.OBSERVED
    confidence: float = Field(ge=0.0, le=1.0, default=0.5)
    data: dict[str, Any] = Field(default_factory=dict)
    references: list[str] = Field(default_factory=list)

    def model_post_init(self, __context: Any) -> None:
        # Regra 5.3: inferência de IA nunca é promovida a evidência observada.
        if self.origin is EvidenceOrigin.AI_INFERENCE and self.status in (
            EvidenceStatus.OBSERVED,
            EvidenceStatus.CORROBORATED,
            EvidenceStatus.VERIFIED,
        ):
            raise ValueError("Inferência de IA não pode ter status OBSERVED/CORROBORATED/VERIFIED")

    @computed_field  # type: ignore[prop-decorator]
    @property
    def integrity_hash(self) -> str:
        """SHA-256 do conteúdo canônico — detecta adulteração do registro."""
        payload = {
            "asset_id": self.asset_id,
            "cve_id": self.cve_id,
            "source": self.source,
            "origin": self.origin,
            "collected_at": self.collected_at.isoformat(),
            "collection_method": self.collection_method,
            "data": self.data,
        }
        canonical = json.dumps(payload, sort_keys=True, default=str).encode()
        return hashlib.sha256(canonical).hexdigest()


# --------------------------------------------------------------------------- #
# Inteligência de vulnerabilidades (4.4)
# --------------------------------------------------------------------------- #


class CVERecord(BaseModel):
    cve_id: str
    description: str | None = None
    cvss_base: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str | None = None
    epss: float | None = Field(default=None, ge=0.0, le=1.0)
    in_kev: bool = False
    kev_date_added: str | None = None
    affected_cpes: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    sources: dict[str, datetime] = Field(
        default_factory=dict, description="fonte -> data da última atualização"
    )


class Finding(BaseModel):
    """Uma descoberta normalizada: (ativo, serviço, CVE/template)."""

    id: str = Field(default_factory=lambda: _new_id("ORC"))
    asset_id: str
    service_key: str | None = None
    cve_id: str | None = None
    title: str
    scanner_severity: str | None = None
    sources: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)

    @property
    def dedup_key(self) -> tuple[str, str | None, str]:
        return (self.asset_id, self.service_key, self.cve_id or self.title.lower())


# --------------------------------------------------------------------------- #
# Avaliações (6, 7, 9)
# --------------------------------------------------------------------------- #


class Factor(BaseModel):
    name: str
    value: float = Field(ge=0.0, le=1.0)
    rationale: str
    kind: str = "fact"  # fact | inference | assumption


class ExploitabilityAssessment(BaseModel):
    finding_id: str
    level: ExploitabilityLevel
    score: float = Field(ge=0.0, le=1.0)
    factors: list[Factor]
    limitations: list[str] = Field(default_factory=list)


class Confidence(BaseModel):
    level: ConfidenceLevel
    score: float = Field(ge=0.0, le=1.0)
    calibration_status: str = "PENDING"


class RiskAssessment(BaseModel):
    finding_id: str
    asset_id: str
    asset_address: str
    title: str
    cve: str | None
    level: RiskLevel
    score: float = Field(ge=0.0, le=1.0)
    severity_label: str | None = Field(
        default=None, description="Severidade bruta (CVSS) — mantida separada do risco"
    )
    exploitability: ExploitabilityLevel
    evidence_status: EvidenceStatus
    confidence: Confidence
    contributing_factors: list[Factor]
    limitations: list[str] = Field(default_factory=list)
    decision: Decision
    assessed_at: datetime = Field(default_factory=_now)
