# ORACLE

**Exploitability & Risk Reasoning Engine**: um motor de decisão sobre vulnerabilidades.

> *Severity tells you how dangerous a vulnerability can be. Context and evidence tell you why it matters.*

O ORACLE **não é um scanner**. Ele recebe resultados de scanners (Nmap, Nuclei, ...),
correlaciona com inteligência oficial (NVD, CISA KEV, EPSS) e com o contexto dos ativos, e responde:

**Essa vulnerabilidade representa um risco real neste ambiente, e por quê?**

**Princípio central: Evidence Before Exploitability.**

| Conceito | Pergunta que responde |
|---|---|
| **Vulnerability Presence** | A condição vulnerável existe? |
| **Exploitability** | É plausível explorar nessas condições? |
| **Risk** | Qual o impacto dado o ativo e o ambiente? |

Esses três conceitos **nunca** são tratados como sinônimos. A confiança é sempre reportada separadamente do score.

O documento de conceito completo está em [`docs/CONCEPT.md`](docs/CONCEPT.md).

---

## Status

🚧 **v0.1.0: Phase 1 / MVP em construção.** O núcleo funciona de ponta a ponta no cenário de laboratório.

| Componente | Estado |
|---|---|
| Ingestão Nmap (XML) / Nuclei (JSONL) | ✅ |
| Normalização + deduplicação multi-scanner | ✅ |
| Evidence store com hash de integridade e proveniência | ✅ |
| Clientes NVD / CISA KEV / EPSS | ✅ (sem cache persistente) |
| Exploitability Reasoning (determinístico) | ✅ |
| Risk Decision Engine | ✅ (modelo inicial, não calibrado) |
| Relatório explicável (Markdown / JSON) | ✅ |
| API FastAPI | ✅ (em memória, **sem autenticação**) |
| PostgreSQL / Redis / NATS | ⏳ só no `docker-compose` |
| Agentes de IA (seção 8) | ⏳ Phase 5 |
| Frontend | ⏳ |

---

## Quickstart

```bash
git clone <url-do-repo> oracle && cd oracle
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Roda o cenário de laboratório (offline, CVEs fictícios CVE-2099-*)
make demo
```

Saída (resumida):

```
| Risco        | Ativo      | CVE           | Severidade | Explorabilidade | Evidência    | Decisão               |
| CRITICAL     | 10.10.0.10 | CVE-2099-1001 | CRITICAL   | HIGH            | CORROBORATED | HUMAN_REVIEW_REQUIRED |
| INCONCLUSIVE | 10.10.0.20 | CVE-2099-2002 | HIGH       | INCONCLUSIVE    | SUSPECTED    | HUMAN_REVIEW_REQUIRED |
| MEDIUM       | 10.10.0.30 | CVE-2099-3003 | MEDIUM     | MODERATE        | OBSERVED     | AUTO_ACCEPTED         |
| LOW          | 10.10.0.30 | Admin Panel   | —          | MODERATE        | OBSERVED     | AUTO_ACCEPTED         |
```

Repare no `CVE-2099-2002`: CVSS 8.1 (HIGH), mas a detecção foi **só por versão** em um Ubuntu,
que faz backport de patches. O ORACLE não afirma o risco; marca **INCONCLUSIVE** e explica o motivo.

### Com dados reais

```bash
oracle analyze --nmap scan.xml --nuclei nuclei.jsonl --context ctx.json -o relatorio.md
# NVD sem API key tem rate limit baixo: export ORACLE_NVD_API_KEY=...
```

`ctx.json` informa o que o scanner não sabe:

```json
{ "10.0.0.5": { "criticality": "HIGH", "exposure": "INTERNET", "environment": "prod" } }
```

### API

```bash
make api   # http://localhost:8000/docs
```

```
POST /api/v1/assessments                       cria assessment (+ contexto dos ativos)
POST /api/v1/assessments/{id}/findings/import  ?scanner=nmap|nuclei  (upload)
POST /api/v1/assessments/{id}/analyze
GET  /api/v1/assessments/{id}/report
```

---

## Estrutura

```
src/oracle/
├── domain/          # Modelos Pydantic: Asset, Evidence, Finding, *Assessment, enums
├── ingestion/       # Adaptadores por scanner (entrada tratada como NÃO confiável)
├── normalization/   # Merge de ativos e deduplicação de findings
├── evidence/        # Store, hash de integridade, agregação de status
├── intelligence/    # NVD, CISA KEV, EPSS, StaticIntel (offline)
├── reasoning/       # exploitability.py (seção 6) e risk.py (seção 7)
├── explainability/  # Relatórios: fatos x inferências x suposições x limitações
├── pipeline.py      # Orquestra o ciclo completo
├── cli.py
└── api/main.py
samples/             # Cenário de laboratório fictício
docs/                # Conceito, arquitetura e ADRs
tests/
```

## Regras que o código garante

- **Inferência de IA nunca vira evidência observada** (`Evidence` rejeita `AI_INFERENCE` + `OBSERVED/CORROBORATED/VERIFIED`).
- **Corroboração exige fontes independentes**: o mesmo scanner duas vezes não corrobora.
- **CVE vinda de detecção por versão é `SUSPECTED`**, nunca `OBSERVED`.
- **Toda evidência tem hash SHA-256**; alteração após o registro levanta `IntegrityError`.
- **Confiança baixa ⇒ `INCONCLUSIVE`**, não um número que parece preciso.
- **CRITICAL/HIGH/INCONCLUSIVE ⇒ revisão humana obrigatória.**
- **XML via `defusedxml`** (bloqueia XXE), e texto de scanner passa por sanitização com limite de tamanho.

## Desenvolvimento

```bash
make test     # pytest
make lint     # ruff + mypy --strict
make fmt      # ruff format
make up       # postgres, redis, nats, api via docker compose
```

Veja [`CONTRIBUTING.md`](CONTRIBUTING.md) para o fluxo de branches e PRs e [`docs/ROADMAP.md`](docs/ROADMAP.md) para o que vem a seguir.

## Uso responsável

O ORACLE avalia **plausibilidade** a partir de evidências; ele **não executa exploits**.
Rode scanners apenas em ambientes com autorização explícita.
