"""Contrato comum dos adaptadores de ingestão (4.1).

Cada scanner tem um adaptador independente que devolve um IngestionResult.
Todo conteúdo vindo de scanner (banners, respostas HTTP etc.) é NÃO CONFIÁVEL.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from oracle.domain.models import Asset, Evidence, Finding

MAX_INPUT_BYTES = 50 * 1024 * 1024  # 50 MB
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize(value: str | None, max_len: int = 2048) -> str | None:
    """Remove caracteres de controle e limita tamanho de texto vindo de scanner."""
    if value is None:
        return None
    return _CONTROL_CHARS.sub("", value)[:max_len]


def extract_cves(*texts: str | None) -> list[str]:
    found: set[str] = set()
    for text in texts:
        if text:
            found.update(m.upper() for m in CVE_RE.findall(text))
    return sorted(found)


@dataclass
class IngestionResult:
    assets: list[Asset] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class IngestionAdapter(ABC):
    name: str

    @abstractmethod
    def parse(self, raw: bytes) -> IngestionResult: ...

    def _check_size(self, raw: bytes) -> None:
        if len(raw) > MAX_INPUT_BYTES:
            raise ValueError(f"Entrada excede o limite de {MAX_INPUT_BYTES} bytes")
