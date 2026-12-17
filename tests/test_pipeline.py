"""Testes do cenário demonstrativo (seção 14) e dos critérios de aceitação."""

from oracle.domain.models import Decision, EvidenceStatus, RiskLevel
from oracle.explainability import to_json, to_markdown


def _by_cve(result, cve):
    return next(r for r in result.assessments if r.cve == cve)


def test_dedup_merges_nmap_and_nuclei(lab_pipeline):
    result = lab_pipeline.analyze()
    cves = [r.cve for r in result.assessments if r.cve]
    assert cves.count("CVE-2099-1001") == 1  # mesma vuln vista por dois scanners
    assert len(result.assessments) == 4


def test_kev_corroborated_exposed_critical_asset_is_critical(lab_pipeline):
    r = _by_cve(lab_pipeline.analyze(), "CVE-2099-1001")
    assert r.evidence_status is EvidenceStatus.CORROBORATED
    assert r.level is RiskLevel.CRITICAL
    assert r.decision is Decision.HUMAN_REVIEW_REQUIRED


def test_version_only_on_backporting_distro_is_inconclusive(lab_pipeline):
    r = _by_cve(lab_pipeline.analyze(), "CVE-2099-2002")
    assert r.level is RiskLevel.INCONCLUSIVE
    assert any("backport" in lim.lower() for lim in r.limitations)


def test_severity_and_risk_are_separate(lab_pipeline):
    r = _by_cve(lab_pipeline.analyze(), "CVE-2099-2002")
    assert r.severity_label == "HIGH"  # CVSS 8.1
    assert r.level is not RiskLevel.HIGH  # mas o risco contextual não é HIGH


def test_every_assessment_is_traceable(lab_pipeline):
    result = lab_pipeline.analyze()
    for r in result.assessments:
        assert r.contributing_factors, "nenhuma conclusão sem fatores"
        assert r.confidence.calibration_status == "PENDING"


def test_classification_is_reproducible(lab_pipeline, samples):
    import json

    from oracle.intelligence.sources import IntelAggregator, StaticIntel
    from oracle.pipeline import Pipeline

    def run():
        intel_raw = (samples / "lab-intel.json").read_text(encoding="utf-8")
        intel = IntelAggregator([StaticIntel(json.loads(intel_raw))])
        p = Pipeline(intel)
        p.ingest("nmap", (samples / "lab-nmap.xml").read_bytes())
        p.ingest("nuclei", (samples / "lab-nuclei.jsonl").read_bytes())
        p.apply_asset_context(
            json.loads((samples / "lab-context.json").read_text(encoding="utf-8"))
        )
        return [(r.cve, r.level, r.score) for r in p.analyze().assessments]

    assert run() == run()


def test_reports_render(lab_pipeline):
    result = lab_pipeline.analyze()
    md = to_markdown(result)
    assert "CVE-2099-1001" in md and "Limitações" in md
    assert '"assessments"' in to_json(result)


def test_intel_failure_does_not_break_analysis(samples):
    from oracle.intelligence.sources import IntelAggregator
    from oracle.pipeline import Pipeline

    class Broken:
        name = "broken"

        def enrich(self, record):
            raise RuntimeError("feed fora do ar")

    p = Pipeline(IntelAggregator([Broken()]))
    p.ingest("nmap", (samples / "lab-nmap.xml").read_bytes())
    result = p.analyze()
    assert result.assessments
    assert any("feed fora do ar" in w for w in result.warnings)
