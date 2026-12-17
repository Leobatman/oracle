from oracle.ingestion.base import IngestionAdapter, IngestionResult
from oracle.ingestion.nmap import NmapAdapter
from oracle.ingestion.nuclei import NucleiAdapter

ADAPTERS: dict[str, type[IngestionAdapter]] = {
    "nmap": NmapAdapter,
    "nuclei": NucleiAdapter,
}

__all__ = ["ADAPTERS", "IngestionAdapter", "IngestionResult", "NmapAdapter", "NucleiAdapter"]
