import pytest

from oracle.domain.models import EvidenceStatus
from oracle.ingestion import NmapAdapter, NucleiAdapter
from oracle.ingestion.base import extract_cves, sanitize


def test_nmap_parses_up_hosts_and_open_ports(samples):
    result = NmapAdapter().parse((samples / "lab-nmap.xml").read_bytes())
    addresses = {a.address for a in result.assets}
    assert addresses == {"10.10.0.10", "10.10.0.20", "10.10.0.30"}  # host down ignorado
    web = next(a for a in result.assets if a.address == "10.10.0.10")
    assert web.services[0].product == "Apache httpd"
    assert web.services[0].version == "2.4.49"


def test_nmap_cves_from_nse_are_only_suspected(samples):
    result = NmapAdapter().parse((samples / "lab-nmap.xml").read_bytes())
    cve_evidence = [e for e in result.evidence if e.cve_id]
    assert cve_evidence
    assert all(e.status is EvidenceStatus.SUSPECTED for e in cve_evidence)


def test_nmap_blocks_xxe():
    evil = b"""<?xml version="1.0"?>
<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>
<nmaprun>&x;</nmaprun>"""
    with pytest.raises(Exception):  # noqa: B017 — defusedxml levanta EntitiesForbidden
        NmapAdapter().parse(evil)


def test_nuclei_parses_and_skips_invalid_lines(samples):
    raw = (samples / "lab-nuclei.jsonl").read_bytes() + b"\n{not json}\n"
    result = NucleiAdapter().parse(raw)
    assert len(result.findings) == 3
    assert any("JSON inválido" in w for w in result.warnings)


def test_sanitize_strips_control_chars():
    assert sanitize("abc\x00\x1bdef") == "abcdef"
    assert len(sanitize("a" * 10_000) or "") == 2048


def test_extract_cves_dedup_and_upper():
    assert extract_cves("cve-2021-1234 and CVE-2021-1234", None) == ["CVE-2021-1234"]
