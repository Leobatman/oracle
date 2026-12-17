"""Vulnerability Intelligence Engine (4.4): clientes para NVD, CISA KEV e EPSS.

Toda informação guarda a fonte e o horário da consulta (proveniência).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Protocol

import httpx

from oracle.config import Settings, get_settings
from oracle.domain.models import CVERecord


class IntelProvider(Protocol):
    def enrich(self, record: CVERecord) -> CVERecord: ...


class KEVClient:
    """CISA Known Exploited Vulnerabilities. Baixa o catálogo uma vez e mantém em cache."""

    name = "cisa-kev"

    def __init__(self, settings: Settings | None = None, client: httpx.Client | None = None):
        self.settings = settings or get_settings()
        self.client = client or httpx.Client(timeout=self.settings.http_timeout)
        self._catalog: dict[str, dict[str, Any]] | None = None

    def load(self) -> dict[str, dict[str, Any]]:
        if self._catalog is None:
            resp = self.client.get(self.settings.kev_url)
            resp.raise_for_status()
            vulns = resp.json().get("vulnerabilities", [])
            self._catalog = {v["cveID"].upper(): v for v in vulns if "cveID" in v}
        return self._catalog

    def enrich(self, record: CVERecord) -> CVERecord:
        entry = self.load().get(record.cve_id.upper())
        record.in_kev = entry is not None
        record.kev_date_added = entry.get("dateAdded") if entry else None
        record.sources[self.name] = datetime.now(UTC)
        return record


class EPSSClient:
    name = "first-epss"

    def __init__(self, settings: Settings | None = None, client: httpx.Client | None = None):
        self.settings = settings or get_settings()
        self.client = client or httpx.Client(timeout=self.settings.http_timeout)

    def enrich(self, record: CVERecord) -> CVERecord:
        resp = self.client.get(self.settings.epss_url, params={"cve": record.cve_id})
        resp.raise_for_status()
        data = resp.json().get("data", [])
        if data:
            record.epss = float(data[0]["epss"])
        record.sources[self.name] = datetime.now(UTC)
        return record


class NVDClient:
    name = "nvd"

    def __init__(self, settings: Settings | None = None, client: httpx.Client | None = None):
        self.settings = settings or get_settings()
        headers = {"apiKey": self.settings.nvd_api_key} if self.settings.nvd_api_key else {}
        self.client = client or httpx.Client(timeout=self.settings.http_timeout, headers=headers)

    def enrich(self, record: CVERecord) -> CVERecord:
        resp = self.client.get(self.settings.nvd_base_url, params={"cveId": record.cve_id})
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
        if vulns:
            cve = vulns[0]["cve"]
            record.description = next(
                (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), None
            )
            metrics = cve.get("metrics", {})
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
                if metrics.get(key):
                    cvss = metrics[key][0]["cvssData"]
                    record.cvss_base = float(cvss["baseScore"])
                    record.cvss_vector = cvss.get("vectorString")
                    break
            record.references = [r["url"] for r in cve.get("references", [])][:30]
            record.affected_cpes = [
                m["criteria"]
                for conf in cve.get("configurations", [])
                for node in conf.get("nodes", [])
                for m in node.get("cpeMatch", [])
                if m.get("vulnerable")
            ][:200]
        record.sources[self.name] = datetime.now(UTC)
        return record


class StaticIntel:
    """Provedor offline para testes e para o cenário de laboratório (samples/intel.json)."""

    name = "static"

    def __init__(self, data: dict[str, dict[str, Any]]):
        self.data = {k.upper(): v for k, v in data.items()}

    def enrich(self, record: CVERecord) -> CVERecord:
        entry = self.data.get(record.cve_id.upper())
        if entry:
            record = record.model_copy(update={k: v for k, v in entry.items() if k != "cve_id"})
            record.sources[self.name] = datetime.now(UTC)
        return record


class IntelAggregator:
    """Aplica vários provedores; falha de um provedor não derruba a análise."""

    def __init__(self, providers: list[IntelProvider]):
        self.providers = providers
        self.errors: list[str] = []
        self._cache: dict[str, CVERecord] = {}

    def lookup(self, cve_id: str) -> CVERecord:
        if cve_id in self._cache:
            return self._cache[cve_id]
        record = CVERecord(cve_id=cve_id)
        for provider in self.providers:
            try:
                record = provider.enrich(record)
            except Exception as exc:  # noqa: BLE001 — registramos e seguimos
                self.errors.append(f"{getattr(provider, 'name', provider)}: {exc}")
        self._cache[cve_id] = record
        return record
