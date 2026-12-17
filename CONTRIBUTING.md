# Contribuindo

## Setup

Linux / macOS (bash):

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
make test lint
```

Windows (PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
pytest --cov=oracle --cov-report=term-missing
if ($LASTEXITCODE -eq 0) { ruff check src tests }
if ($LASTEXITCODE -eq 0) { ruff format --check src tests }
if ($LASTEXITCODE -eq 0) { mypy src }
if ($LASTEXITCODE -eq 0) { "Testes e lint OK" } else { "FALHOU (código $LASTEXITCODE)" }
```

Cada etapa só roda se a anterior terminou com sucesso (`$LASTEXITCODE` = 0). Não use `;` para
encadear: o PowerShell segue executando após uma falha. O `&&` não existe no Windows PowerShell 5.1.

O CI roda em Linux (Python 3.11–3.13) e em Windows (Python 3.13). Veja o README para
detalhes de PowerShell (Execution Policy, `-o` em vez de `>`).

## Fluxo

- `main` é protegida: só entra via Pull Request com CI verde e 1 review do outro dev.
- Branches: `feat/<assunto>`, `fix/<assunto>`, `docs/<assunto>`, `refactor/<assunto>`.
- Commits no padrão [Conventional Commits](https://www.conventionalcommits.org/):
  `feat(ingestion): adiciona adaptador OpenVAS`.
- Uma issue por tarefa do [ROADMAP](docs/ROADMAP.md); referencie no PR (`Closes #12`).

## Regras do projeto

1. **Toda conclusão precisa ser rastreável** até as evidências. Não adicione caminho que gere
   risco sem `contributing_factors`.
2. **Dados de scanner são não confiáveis.** Passe todo texto por `sanitize()` e nunca use
   `xml.etree` direto (use `defusedxml`).
3. **IA nunca cria evidência OBSERVED.** Ver ADR 0001.
4. **Mudou peso ou limiar? Atualize o ADR 0002** e os testes que dependem dele.
5. **Nada de dados reais de clientes ou alvos** no repositório. Use `samples/` com CVEs `CVE-2099-*`.
6. Decisões de arquitetura relevantes viram um ADR em `docs/adr/`.
7. **Leitura e escrita de texto sempre com `encoding` explícito** (`read_text(encoding="utf-8")`).
   Sem isso, o Python usa a codificação do SO (cp1252 no Windows) e quebra com acentos.
