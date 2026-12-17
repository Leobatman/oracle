<div align="center">
 
# ORACLE
 
**Exploitability & Risk Reasoning Engine**
 
*From Vulnerability Discovery to Evidence-Based Risk Intelligence*
 
![status](https://img.shields.io/badge/status-em%20desenvolvimento-orange)
![version](https://img.shields.io/badge/version-0.1.0-blue)
![stage](https://img.shields.io/badge/stage-MVP%20%2F%20Phase%201-yellow)
![repo](https://img.shields.io/badge/repo-privado-red)
![python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![fastapi](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)
 
</div>
 
> [!WARNING]
> **Repositório privado, projeto em desenvolvimento.**
> O conteúdo é de pesquisa interna e não deve ser compartilhado fora do time sem acordo entre os mantenedores.
> As APIs, os modelos de dados e os critérios de pontuação **ainda vão mudar** sem aviso.
 
---
 
## Sumário
 
- [Sobre](#sobre)
- [Status do desenvolvimento](#status-do-desenvolvimento)
- [Como rodar](#como-rodar)
- [Arquitetura](#arquitetura)
- [Estrutura do repositório](#estrutura-do-repositório)
- [Roadmap](#roadmap)
- [Fluxo de trabalho do time](#fluxo-de-trabalho-do-time)
- [Limitações conhecidas](#limitações-conhecidas)
- [Equipe](#equipe)
- [Uso responsável](#uso-responsável)
 
---
 
## Sobre
 
O ORACLE é um **motor de decisão sobre vulnerabilidades**. Ele **não é um scanner**.
 
O projeto recebe resultados de ferramentas como Nmap e Nuclei, cruza com inteligência oficial
(NVD, CISA KEV, EPSS) e com o contexto de cada ativo. A partir disso, responde a uma pergunta:
 
> **Essa vulnerabilidade representa um risco real *neste* ambiente, e por quê?**
 
**Princípio central: _Evidence Before Exploitability_.**
 
O ORACLE trata como coisas diferentes três conceitos que costumam ser misturados:
 
| Conceito | Pergunta |
|---|---|
| **Vulnerability Presence** | A condição vulnerável existe? |
| **Exploitability** | É plausível explorar nessas condições? |
| **Risk** | Qual o impacto, dado o ativo e o ambiente? |
 
Cada classificação vem acompanhada de **fatores, nível de confiança e limitações**,
separando o que é **fato**, o que é **inferência** e o que é **suposição**.
 
📄 Documento de conceito completo: [`docs/CONCEPT.md`](docs/CONCEPT.md)
 
---
 
## Status do desenvolvimento
 
**Fase atual: Phase 1 (Core Foundation) com núcleo do MVP funcional.**
 
| Componente | Estado | Observação |
|---|:---:|---|
| Ingestão Nmap (XML) | ✅ | `defusedxml`, proteção contra XXE |
| Ingestão Nuclei (JSONL) | ✅ | linhas inválidas são ignoradas com aviso |
| Normalização e deduplicação | ✅ | une achados de scanners diferentes |
| Evidence store | ✅ | hash SHA-256 e proveniência |
| Clientes NVD / CISA KEV / EPSS | ✅ | ainda sem cache persistente |
| Exploitability Reasoning | ✅ | determinístico |
| Risk Decision Engine | 🟡 | modelo inicial, **não calibrado** |
| Relatório explicável (MD / JSON) | ✅ | |
| API FastAPI | 🟡 | em memória, **sem autenticação** |
| Correlação com boletins de distro (backports) | ⏳ | próxima prioridade |
| Persistência (PostgreSQL) | ⏳ | |
| Dataset rotulado / benchmark | ⏳ | |
| Agentes de IA | ⏳ | Phase 5 |
| Frontend | ⏳ | |
 
✅ pronto · 🟡 parcial · ⏳ planejado
 
---
 
## Como rodar
 
**Requisitos:** Python 3.11+ e Git. Docker é opcional.
 
```bash
git clone git@github.com:<org-ou-usuario>/oracle-risk-engine.git
cd oracle-risk-engine
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
cp .env.example .env
```
 
### Demo do laboratório (offline)
 
```bash
make demo
```
 
O demo usa um cenário **fictício** (`CVE-2099-*`) com três serviços:
 
| Ativo | Achado | Severidade | Resultado do ORACLE | Por quê |
|---|---|---|---|---|
| 10.10.0.10 | CVE-2099-1001 | CRITICAL | **CRITICAL** | confirmado por 2 scanners, está no KEV e exposto à internet |
| 10.10.0.20 | CVE-2099-2002 | HIGH | **INCONCLUSIVE** | só detecção por versão em Ubuntu, com possível backport |
| 10.10.0.30 | CVE-2099-3003 | MEDIUM | **MEDIUM** | observado, mas em ativo interno |
 
### Com scans reais
 
```bash
oracle analyze \
  --nmap scan.xml \
  --nuclei nuclei.jsonl \
  --context ctx.json \
  -o relatorio.md
```
 
O arquivo `ctx.json` traz o que o scanner não sabe sobre os ativos:
 
```json
{ "10.0.0.5": { "criticality": "HIGH", "exposure": "INTERNET", "environment": "prod" } }
```
 
> [!TIP]
> Sem API key, a NVD tem um rate limit baixo. Solicite uma chave gratuita e configure
> `ORACLE_NVD_API_KEY` no `.env`.
 
### API
 
```bash
make api        # http://127.0.0.1:8000/docs
```
 
| Método | Rota | Descrição |
|---|---|---|
| `POST` | `/api/v1/assessments` | cria um assessment com o contexto dos ativos |
| `POST` | `/api/v1/assessments/{id}/findings/import?scanner=nmap\|nuclei` | upload de resultado |
| `POST` | `/api/v1/assessments/{id}/analyze` | executa a análise |
| `GET` | `/api/v1/assessments/{id}/report` | relatório em Markdown |
 
### Comandos úteis
 
```bash
make test     # testes + cobertura
make lint     # ruff + mypy --strict
make fmt      # formatação automática
make up       # sobe a stack via docker compose
```
 
---
 
## Arquitetura
 
```mermaid
flowchart LR
    A[Nmap / Nuclei] --> B[Ingestão]
    B --> C[Normalização<br/>e dedup]
    C --> D[Evidence Store]
    C --> E[Vulnerability Intel<br/>NVD · KEV · EPSS]
    D --> F[Exploitability<br/>Reasoning]
    E --> F
    F --> G[Risk Decision<br/>Engine]
    G --> H[Explicabilidade]
    H --> I[Revisão humana]
    I --> J[Relatório / API]
```
 
**Decisões principais:**
 
- **Núcleo determinístico.** A IA será apenas assistente e nunca a autoridade final ([ADR 0001](docs/adr/0001-deterministic-core.md)).
- **Modelo de risco por média geométrica** de severidade, explorabilidade, criticidade, exposição e confiança ([ADR 0002](docs/adr/0002-modelo-de-risco.md)).
- **Confiança baixa resulta em `INCONCLUSIVE`**, nunca em um número que parece preciso.
- **Risco CRITICAL, HIGH ou INCONCLUSIVE exige revisão humana.**
 
Mais detalhes em [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).
 
---
 
## Estrutura do repositório
 
```
oracle/
├── src/oracle/
│   ├── domain/          # modelos e enums
│   ├── ingestion/       # adaptadores por scanner
│   ├── normalization/   # merge de ativos e dedup
│   ├── evidence/        # store, integridade e status agregado
│   ├── intelligence/    # NVD, KEV, EPSS
│   ├── reasoning/       # explorabilidade e risco
│   ├── explainability/  # relatórios
│   ├── pipeline.py
│   ├── cli.py
│   └── api/
├── samples/             # laboratório fictício
├── tests/
├── docs/                # conceito, arquitetura, roadmap e ADRs
└── .github/             # CI e templates de PR e issue
```
 
---
 
## Roadmap
 
| Fase | Foco | Estado |
|---|---|:---:|
| **1** Core Foundation | estrutura, API, modelo de ativos, ingestão, normalização | 🟡 |
| **2** Vulnerability Intelligence | NVD, KEV, EPSS, boletins de fabricante | 🟡 |
| **3** Evidence Intelligence | proveniência, integridade, contradições, confiança | 🟡 |
| **4** Exploitability Reasoning | aplicabilidade, exposição, configuração | 🟡 |
| **5** AI Intelligence | agentes, explicabilidade, revisão humana | ⏳ |
| **6** Enterprise & Research | multi-tenancy, RBAC, benchmark, calibração | ⏳ |
 
**Próximas prioridades:**
 
1. Laboratório próprio com **verdade conhecida**, que vira o dataset rotulado.
2. Correlação com **boletins Ubuntu e Debian** para resolver falsos positivos de backport.
3. Persistência em PostgreSQL e autenticação na API.
 
O checklist completo está em [`docs/ROADMAP.md`](docs/ROADMAP.md).
 
---
 
## Fluxo de trabalho do time
 
- A `main` é **protegida**: mudanças entram só via Pull Request, com CI verde e review do outro mantenedor.
- Branches seguem o padrão `feat/…`, `fix/…`, `docs/…` e `refactor/…`.
- Commits usam [Conventional Commits](https://www.conventionalcommits.org/), por exemplo `feat(ingestion): adiciona OpenVAS`.
- Cada tarefa tem uma issue, e o PR a referencia com `Closes #N`.
- Decisões de arquitetura viram um ADR em `docs/adr/`.
 
Regras completas em [`CONTRIBUTING.md`](CONTRIBUTING.md).
 
> [!CAUTION]
> **Nunca faça commit de** resultados de scans reais, dados de clientes, IPs de terceiros, `.env` ou chaves de API.
> Use apenas os dados fictícios de `samples/`.
 
---
 
## Limitações conhecidas
 
- A API **não tem autenticação** e guarda os dados em memória. **Não exponha o serviço fora do localhost.**
- Pesos, limiares e confianças por fonte são **hipóteses de engenharia**. Todo resultado sai com `calibration_status: PENDING`.
- A detecção de backport apenas **sinaliza a possibilidade**. Ainda não consulta os boletins da distro.
- O contexto de configuração em runtime ainda não é coletado. O motor usa um valor neutro e registra isso como limitação.
 
---
 
## Equipe
 
| Nome | Papel | GitHub |
|---|---|---|
| Leonardo Pereira Pinheiro | Co-autor · <!-- ex.: ingestão / intel --> | [@Leobatman](https://github.com/Leobatman) |
| Arthur Santana dos Santos | Co-autor · <!-- ex.: reasoning / benchmark --> | <!-- @usuario-do-github --> |
 
---
 
## Uso responsável
 
O ORACLE avalia a **plausibilidade** de exploração a partir de evidências e **não executa exploits**.
Rode scanners apenas em ambientes próprios ou com **autorização explícita e por escrito**.
 
<div align="center">
 
<sub>ORACLE · <i>"Severity tells you how dangerous a vulnerability can be. Context and evidence tell you why it matters."</i></sub>
 
<sub>© 2026 · Todos os direitos reservados aos autores · Uso interno</sub>
 
</div>
 
