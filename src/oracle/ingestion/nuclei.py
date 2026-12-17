"""Adaptador para saída JSONL do Nuclei (-jsonl)."""

from __future__ import annotations

import json
from urllib.parse import urlparse

from oracle.domain.models import Asset, Evidence, EvidenceOrigin, EvidenceStatus, Finding
from oracle.ingestion.base import IngestionAdapter, IngestionResult, extract_cves, sanitize

_SCHEME_PORTS = {"http": 80, "https": 443}


class NucleiAdapter(IngestionAdapter):
    name = "nuclei"

    def parse(self, raw: bytes) -> IngestionResult:
        self._check_size(raw)
        result = IngestionResult()
        assets: dict[str, Asset] = {}

        for lineno, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), 1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                result.warnings.append(f"Linha {lineno}: JSON inválido ignorado")
                continue

            host_raw = item.get("ip") or item.get("host") or ""
            parsed = urlparse(host_raw if "://" in host_raw else f"//{host_raw}")
            address = sanitize(parsed.hostname or host_raw) or "unknown"
            port = item.get("port") or parsed.port or _SCHEME_PORTS.get(parsed.scheme or "", None)

            asset = assets.setdefault(address, Asset(address=address))
            info = item.get("info", {}) or {}
            classification = info.get("classification", {}) or {}
            cves = classification.get("cve-id") or []
            if isinstance(cves, str):
                cves = [cves]
            cves = sorted({c.upper() for c in cves} | set(extract_cves(item.get("template-id"))))

            template_id = sanitize(item.get("template-id")) or "unknown-template"
            # Nuclei com matcher bate em resposta real => evidência mais forte que versão.
            matched = bool(item.get("matcher-status", True))
            base_conf = 0.7 if matched else 0.4
            service_key = f"tcp/{port}" if port else None

            for cve in cves or [None]:
                ev = Evidence(
                    asset_id=asset.id,
                    cve_id=cve,
                    source=self.name,
                    origin=EvidenceOrigin.SCANNER,
                    collection_method=f"template:{template_id}",
                    status=EvidenceStatus.OBSERVED if matched else EvidenceStatus.SUSPECTED,
                    confidence=base_conf,
                    data={
                        "template_id": template_id,
                        "matched_at": sanitize(item.get("matched-at")),
                        "matcher_name": sanitize(item.get("matcher-name")),
                        "type": item.get("type"),
                    },
                    references=[sanitize(r) or "" for r in (info.get("reference") or [])][:20],
                )
                result.evidence.append(ev)
                result.findings.append(
                    Finding(
                        asset_id=asset.id,
                        service_key=service_key,
                        cve_id=cve,
                        title=sanitize(info.get("name"), 300) or template_id,
                        scanner_severity=sanitize(info.get("severity"), 20),
                        sources=[self.name],
                        evidence_ids=[ev.id],
                    )
                )

        result.assets.extend(assets.values())
        return result
