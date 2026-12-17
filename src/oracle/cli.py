"""CLI: oracle analyze --nmap scan.xml --nuclei out.jsonl --context ctx.json"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from oracle.explainability.report import to_json, to_markdown
from oracle.intelligence.sources import (
    EPSSClient,
    IntelAggregator,
    IntelProvider,
    KEVClient,
    NVDClient,
    StaticIntel,
)
from oracle.pipeline import Pipeline


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="oracle", description="ORACLE — Risk Reasoning Engine")
    sub = parser.add_subparsers(dest="command", required=True)

    an = sub.add_parser("analyze", help="Analisa resultados de scanners")
    an.add_argument("--nmap", type=Path, action="append", default=[])
    an.add_argument("--nuclei", type=Path, action="append", default=[])
    an.add_argument("--context", type=Path, help="JSON com criticidade/exposição por ativo")
    an.add_argument("--offline-intel", type=Path, help="JSON de intel local (sem rede)")
    an.add_argument("--format", choices=["md", "json"], default="md")
    an.add_argument("-o", "--output", type=Path)

    args = parser.parse_args(argv)

    providers: list[IntelProvider]
    if args.offline_intel:
        providers = [StaticIntel(json.loads(args.offline_intel.read_text()))]
    else:
        providers = [NVDClient(), KEVClient(), EPSSClient()]

    pipe = Pipeline(IntelAggregator(providers))
    for path in args.nmap:
        pipe.ingest("nmap", path.read_bytes())
    for path in args.nuclei:
        pipe.ingest("nuclei", path.read_bytes())
    if args.context:
        pipe.apply_asset_context(json.loads(args.context.read_text()))

    result = pipe.analyze()
    out = to_json(result) if args.format == "json" else to_markdown(result)
    if args.output:
        args.output.write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
