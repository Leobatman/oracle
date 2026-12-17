import json

from fastapi.testclient import TestClient

from oracle.api import main
from oracle.intelligence.sources import IntelAggregator, StaticIntel


def test_api_full_flow(samples, monkeypatch):
    intel_data = json.loads((samples / "lab-intel.json").read_text(encoding="utf-8"))
    monkeypatch.setattr(main, "intel_factory", lambda: IntelAggregator([StaticIntel(intel_data)]))
    client = TestClient(main.app)

    assert client.get("/health").json()["status"] == "ok"

    context = json.loads((samples / "lab-context.json").read_text(encoding="utf-8"))
    aid = client.post("/api/v1/assessments", json={"name": "lab", "asset_context": context}).json()[
        "id"
    ]

    for scanner, fname in (("nmap", "lab-nmap.xml"), ("nuclei", "lab-nuclei.jsonl")):
        resp = client.post(
            f"/api/v1/assessments/{aid}/findings/import",
            params={"scanner": scanner},
            files={"file": (fname, (samples / fname).read_bytes())},
        )
        assert resp.status_code == 200, resp.text

    results = client.post(f"/api/v1/assessments/{aid}/analyze").json()
    assert results[0]["level"] == "CRITICAL"
    assert "ORACLE" in client.get(f"/api/v1/assessments/{aid}/report").json()["content"]


def test_api_rejects_unknown_scanner():
    client = TestClient(main.app)
    aid = client.post("/api/v1/assessments", json={"name": "x"}).json()["id"]
    resp = client.post(
        f"/api/v1/assessments/{aid}/findings/import",
        params={"scanner": "nessus"},
        files={"file": ("a.txt", b"x")},
    )
    assert resp.status_code == 422
