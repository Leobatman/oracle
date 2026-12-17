"""Clientes de intel testados com transporte HTTP simulado (sem rede)."""

import httpx

from oracle.config import Settings
from oracle.domain.models import CVERecord
from oracle.intelligence import EPSSClient, IntelAggregator, KEVClient, NVDClient

CVE = "CVE-2099-1001"


def _client(payload: dict) -> httpx.Client:
    return httpx.Client(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json=payload))
    )


def test_kev_marks_known_exploited():
    kev = KEVClient(
        Settings(), _client({"vulnerabilities": [{"cveID": CVE, "dateAdded": "2099-01-15"}]})
    )
    rec = kev.enrich(CVERecord(cve_id=CVE))
    assert rec.in_kev and rec.kev_date_added == "2099-01-15"
    assert "cisa-kev" in rec.sources
    assert not kev.enrich(CVERecord(cve_id="CVE-2099-9999")).in_kev


def test_epss_score():
    rec = EPSSClient(Settings(), _client({"data": [{"cve": CVE, "epss": "0.42"}]})).enrich(
        CVERecord(cve_id=CVE)
    )
    assert rec.epss == 0.42


def test_nvd_prefers_newest_cvss_and_collects_cpes():
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "descriptions": [{"lang": "en", "value": "Lab vuln"}],
                    "metrics": {
                        "cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "vectorString": "AV:N"}}],
                        "cvssMetricV30": [{"cvssData": {"baseScore": 7.0}}],
                    },
                    "references": [{"url": "https://example.invalid/1"}],
                    "configurations": [
                        {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:x"}]}]}
                    ],
                }
            }
        ]
    }
    rec = NVDClient(Settings(), _client(payload)).enrich(CVERecord(cve_id=CVE))
    assert rec.cvss_base == 9.8 and rec.description == "Lab vuln"
    assert rec.affected_cpes == ["cpe:2.3:a:x"]


def test_aggregator_caches_lookups():
    calls = []

    class Counting:
        name = "counting"

        def enrich(self, record):
            calls.append(record.cve_id)
            return record

    agg = IntelAggregator([Counting()])
    agg.lookup(CVE)
    agg.lookup(CVE)
    assert calls == [CVE]
