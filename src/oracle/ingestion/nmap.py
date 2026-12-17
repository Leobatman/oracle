"""Adaptador para saída XML do Nmap (-oX).

Usa defusedxml para bloquear XXE / billion laughs, já que o XML é não confiável.
"""

from __future__ import annotations

from defusedxml import ElementTree as SafeET

from oracle.domain.models import Asset, Evidence, EvidenceOrigin, EvidenceStatus, Finding, Service
from oracle.ingestion.base import IngestionAdapter, IngestionResult, extract_cves, sanitize


class NmapAdapter(IngestionAdapter):
    name = "nmap"

    def parse(self, raw: bytes) -> IngestionResult:
        self._check_size(raw)
        root = SafeET.fromstring(raw)
        result = IngestionResult()

        for host in root.findall("host"):
            status = host.find("status")
            if status is not None and status.get("state") != "up":
                continue

            # Cuidado: Element sem filhos é "falsy", então não usar `or` aqui.
            addr_el = host.find("address[@addrtype='ipv4']")
            if addr_el is None:
                addr_el = host.find("address")
            if addr_el is None:
                result.warnings.append("Host sem endereço ignorado")
                continue

            hostname_el = host.find("hostnames/hostname")
            os_el = host.find("os/osmatch")
            asset = Asset(
                address=sanitize(addr_el.get("addr")) or "",
                hostname=sanitize(hostname_el.get("name")) if hostname_el is not None else None,
                os=sanitize(os_el.get("name")) if os_el is not None else None,
            )

            for port in host.findall("ports/port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                svc_el = port.find("service")
                service = Service(
                    port=int(port.get("portid", "0")),
                    protocol=port.get("protocol", "tcp"),
                    name=sanitize(svc_el.get("name")) if svc_el is not None else None,
                    product=sanitize(svc_el.get("product")) if svc_el is not None else None,
                    version=sanitize(svc_el.get("version")) if svc_el is not None else None,
                    cpe=[sanitize(c.text) or "" for c in port.findall("service/cpe") if c.text],
                )
                asset.services.append(service)

                # Evidência: serviço/versão observados diretamente.
                method = svc_el.get("method", "unknown") if svc_el is not None else "unknown"
                conf = int(svc_el.get("conf", "5")) / 10 if svc_el is not None else 0.3
                result.evidence.append(
                    Evidence(
                        asset_id=asset.id,
                        source=self.name,
                        origin=EvidenceOrigin.SCANNER,
                        collection_method=f"service-detection:{method}",
                        status=EvidenceStatus.OBSERVED,
                        confidence=min(max(conf, 0.0), 1.0),
                        data=service.model_dump(),
                    )
                )

                # CVEs citadas por scripts NSE (ex.: vulners) => apenas SUSPECTED.
                for script in port.findall("script"):
                    output = sanitize(script.get("output"), max_len=20_000)
                    for cve in extract_cves(output):
                        ev = Evidence(
                            asset_id=asset.id,
                            cve_id=cve,
                            source=self.name,
                            origin=EvidenceOrigin.SCANNER,
                            collection_method=f"nse:{sanitize(script.get('id'))}",
                            status=EvidenceStatus.SUSPECTED,
                            confidence=0.3,  # baseada em versão -> baixa confiança
                            data={"script": script.get("id"), "service": service.key},
                        )
                        result.evidence.append(ev)
                        result.findings.append(
                            Finding(
                                asset_id=asset.id,
                                service_key=service.key,
                                cve_id=cve,
                                title=f"{cve} em {service.product or service.name or service.key}",
                                sources=[self.name],
                                evidence_ids=[ev.id],
                            )
                        )

            result.assets.append(asset)

        return result
