"""Testes da CLI (`oracle analyze`).

Todos usam `--offline-intel`: nenhum teste acessa NVD / KEV / EPSS.
Os testes de encoding só reproduzem o bug original no Windows (cp1252); no Linux
passam trivialmente. Por isso o CI roda também em `windows-latest`.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from oracle.cli import main

SRC = Path(__file__).parent.parent / "src"


def _lab_args(samples: Path) -> list[str]:
    return [
        "analyze",
        "--nmap",
        str(samples / "lab-nmap.xml"),
        "--nuclei",
        str(samples / "lab-nuclei.jsonl"),
        "--context",
        str(samples / "lab-context.json"),
        "--offline-intel",
        str(samples / "lab-intel.json"),
    ]


def test_markdown_report_to_file(samples, tmp_path):
    out = tmp_path / "relatorio.md"
    assert main([*_lab_args(samples), "-o", str(out)]) == 0

    report = out.read_text(encoding="utf-8")
    assert "CVE-2099-1001" in report
    assert "≠" in report  # caractere fora do cp1252: prova que foi gravado em UTF-8


def test_json_report_to_file(samples, tmp_path):
    out = tmp_path / "relatorio.json"
    assert main([*_lab_args(samples), "--format", "json", "-o", str(out)]) == 0

    payload = json.loads(out.read_text(encoding="utf-8"))
    assert len(payload["assessments"]) == 4
    assert payload["assessments"][0]["level"] == "CRITICAL"


def test_stdout_is_utf8_bytes(samples, capsysbinary):
    # Teste funcional do caminho stdout. ATENÇÃO: a captura do pytest já é UTF-8, então
    # este teste NÃO detecta a regressão de encoding no Windows; quem detecta é
    # test_cli_subprocess_with_redirected_stdout (verificado por teste de mutação).
    assert main(_lab_args(samples)) == 0

    stdout = capsysbinary.readouterr().out.decode("utf-8")  # falha se não for UTF-8
    assert "≠" in stdout
    assert "CVE-2099-1001" in stdout


def test_accepts_json_files_with_bom(samples, tmp_path):
    """O PowerShell 5.1 grava UTF-8 com BOM (`Set-Content -Encoding UTF8`)."""
    bom = "\ufeff"
    for name in ("lab-intel.json", "lab-context.json"):
        content = (samples / name).read_text(encoding="utf-8")
        (tmp_path / name).write_text(bom + content, encoding="utf-8")

    out = tmp_path / "relatorio.json"
    args = [
        "analyze",
        "--nmap",
        str(samples / "lab-nmap.xml"),
        "--nuclei",
        str(samples / "lab-nuclei.jsonl"),
        "--context",
        str(tmp_path / "lab-context.json"),
        "--offline-intel",
        str(tmp_path / "lab-intel.json"),
        "--format",
        "json",
        "-o",
        str(out),
    ]
    assert main(args) == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["assessments"][0]["level"] == "CRITICAL"  # contexto e intel foram aplicados


def test_cli_subprocess_with_redirected_stdout(samples):
    """Executa a CLI como processo real, com stdout em pipe (equivale a `> arquivo`).

    Remove variáveis que forçariam UTF-8, para usar a codificação padrão do SO.
    """
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(SRC), env.get("PYTHONPATH")]))

    proc = subprocess.run(  # noqa: S603 — comando fixo, sem shell, entrada controlada
        [sys.executable, "-m", "oracle.cli", *_lab_args(samples)],
        capture_output=True,
        env=env,
        timeout=60,
        check=False,
    )

    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    stdout = proc.stdout.decode("utf-8")
    assert "≠" in stdout
    assert "CVE-2099-1001" in stdout


def test_command_is_required():
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2
