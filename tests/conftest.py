import json
from pathlib import Path

import pytest

from oracle.intelligence.sources import IntelAggregator, StaticIntel
from oracle.pipeline import Pipeline

SAMPLES = Path(__file__).parent.parent / "samples"


@pytest.fixture
def samples() -> Path:
    return SAMPLES


@pytest.fixture
def lab_pipeline() -> Pipeline:
    intel = IntelAggregator(
        [StaticIntel(json.loads((SAMPLES / "lab-intel.json").read_text(encoding="utf-8")))]
    )
    pipe = Pipeline(intel)
    pipe.ingest("nmap", (SAMPLES / "lab-nmap.xml").read_bytes())
    pipe.ingest("nuclei", (SAMPLES / "lab-nuclei.jsonl").read_bytes())
    pipe.apply_asset_context(json.loads((SAMPLES / "lab-context.json").read_text(encoding="utf-8")))
    return pipe
