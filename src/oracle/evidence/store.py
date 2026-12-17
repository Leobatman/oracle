"""Evidence Store com proveniência e verificação de integridade (5.2, 5.3).

Implementação em memória para o MVP. Trocar por PostgreSQL na Phase 3.
"""

from __future__ import annotations

from oracle.domain.models import Evidence, EvidenceOrigin, EvidenceStatus


class IntegrityError(Exception):
    pass


class EvidenceStore:
    def __init__(self) -> None:
        self._items: dict[str, Evidence] = {}
        self._hashes: dict[str, str] = {}

    def add(self, ev: Evidence) -> Evidence:
        self._items[ev.id] = ev
        self._hashes[ev.id] = ev.integrity_hash
        return ev

    def get(self, evidence_id: str) -> Evidence:
        ev = self._items[evidence_id]
        if ev.integrity_hash != self._hashes[evidence_id]:
            raise IntegrityError(f"Evidência {evidence_id} foi alterada após o registro")
        return ev

    def for_asset(self, asset_id: str, cve_id: str | None = None) -> list[Evidence]:
        return [
            e
            for e in self._items.values()
            if e.asset_id == asset_id and (cve_id is None or e.cve_id == cve_id)
        ]

    def __len__(self) -> int:
        return len(self._items)


def aggregate_status(evidence: list[Evidence]) -> EvidenceStatus:
    """Combina evidências em um status único.

    - Nenhuma evidência factual                -> INCONCLUSIVE
    - Alguma VERIFIED                          -> VERIFIED
    - >= 2 fontes independentes não-IA         -> CORROBORATED
    - Alguma OBSERVED                          -> OBSERVED
    - Caso contrário                           -> SUSPECTED
    """
    factual = [e for e in evidence if e.origin is not EvidenceOrigin.AI_INFERENCE]
    if not factual:
        return EvidenceStatus.INCONCLUSIVE
    if any(e.status is EvidenceStatus.VERIFIED for e in factual):
        return EvidenceStatus.VERIFIED
    independent_sources = {e.source for e in factual if e.status is not EvidenceStatus.INCONCLUSIVE}
    if len(independent_sources) >= 2:
        return EvidenceStatus.CORROBORATED
    if any(e.status is EvidenceStatus.OBSERVED for e in factual):
        return EvidenceStatus.OBSERVED
    return EvidenceStatus.SUSPECTED
