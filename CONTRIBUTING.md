# Contribuindo

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
make test lint
```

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
