import pytest

from oracle.domain.models import Evidence, EvidenceOrigin, EvidenceStatus
from oracle.evidence import EvidenceStore, IntegrityError, aggregate_status


def _ev(source="nmap", status=EvidenceStatus.OBSERVED, origin=EvidenceOrigin.SCANNER, conf=0.5):
    return Evidence(
        asset_id="AST-1",
        cve_id="CVE-2099-0001",
        source=source,
        origin=origin,
        collection_method="test",
        status=status,
        confidence=conf,
    )


def test_ai_inference_cannot_be_observed():
    with pytest.raises(ValueError):
        _ev(origin=EvidenceOrigin.AI_INFERENCE, status=EvidenceStatus.OBSERVED)


def test_ai_inference_does_not_count_as_evidence():
    ai = _ev(source="agent", origin=EvidenceOrigin.AI_INFERENCE, status=EvidenceStatus.SUSPECTED)
    assert aggregate_status([ai]) is EvidenceStatus.INCONCLUSIVE
    # IA + um scanner não vira CORROBORATED
    assert aggregate_status([ai, _ev()]) is EvidenceStatus.OBSERVED


def test_two_independent_sources_corroborate():
    assert aggregate_status([_ev("nmap"), _ev("nuclei")]) is EvidenceStatus.CORROBORATED


def test_same_source_twice_does_not_corroborate():
    assert aggregate_status([_ev("nmap"), _ev("nmap")]) is EvidenceStatus.OBSERVED


def test_integrity_hash_detects_tampering():
    store = EvidenceStore()
    ev = store.add(_ev())
    ev.data["injected"] = True
    with pytest.raises(IntegrityError):
        store.get(ev.id)


def test_integrity_hash_is_stable():
    ev = _ev()
    assert ev.integrity_hash == ev.integrity_hash
    assert len(ev.integrity_hash) == 64
