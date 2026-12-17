"""CLI: oracle analyze --nmap scan.xml --nuclei out.jsonl --context ctx.json"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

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


def _read_json(path: Path) -> Any:
    """Lê JSON sempre como UTF-8, independente da codificação padrão do sistema.

    Sem `encoding`, o Python usa a codificação do SO (cp1252 no Windows) e quebra
    com acentos. `utf-8-sig` também aceita arquivos com BOM, que o PowerShell 5.1
    grava ao usar `Set-Content -Encoding UTF8` / `Out-File`.
    """
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _write_stdout(text: str) -> None:
    """Escreve no stdout em UTF-8, mesmo com a saída redirecionada no Windows.

    Com `oracle analyze ... > rel.md`, o stdout herda cp1252 e caracteres como
    `≠` e `—` levantariam UnicodeEncodeError. Gravamos os bytes UTF-8 no buffer
    subjacente; se não houver buffer (ex.: StringIO), usamos o write normal.
    """
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is None:
        sys.stdout.write(text)
        return
    sys.stdout.flush()
    buffer.write(text.encode("utf-8"))
    buffer.flush()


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
        providers = [StaticIntel(_read_json(args.offline_intel))]
    else:
        providers = [NVDClient(), KEVClient(), EPSSClient()]

    pipe = Pipeline(IntelAggregator(providers))
    for path in args.nmap:
        pipe.ingest("nmap", path.read_bytes())
    for path in args.nuclei:
        pipe.ingest("nuclei", path.read_bytes())
    if args.context:
        pipe.apply_asset_context(_read_json(args.context))

    result = pipe.analyze()
    out = to_json(result) if args.format == "json" else to_markdown(result)
    if args.output:
        args.output.write_text(out, encoding="utf-8")
    else:
        _write_stdout(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
