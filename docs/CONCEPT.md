# ORACLE

**Exploitability & Risk Reasoning Engine** — documento de conceito original (v1.0.0)

Project Classification: Enterprise / Research Grade
Domain: Vulnerability Intelligence / Offensive Security / Risk Engineering
Architecture: Hybrid AI + Deterministic Reasoning
Development Stage: Concept & Technical Architecture
Version: 1.0.0
Year: 2026
Confidentiality: Internal Research

---

## 1. EXECUTIVE SUMMARY

O ORACLE é um mecanismo inteligente de avaliação contextual de vulnerabilidades, desenvolvido para analisar, correlacionar, validar e priorizar descobertas de segurança.

Seu propósito é superar as limitações de ferramentas tradicionais de vulnerability scanning, que frequentemente classificam vulnerabilidades utilizando principalmente informações de versões, assinaturas e indicadores genéricos.

O ORACLE pretende responder a uma pergunta fundamental:

Uma vulnerabilidade identificada representa realmente uma condição de risco no ambiente analisado?

Para responder, a plataforma combinará inteligência de vulnerabilidades, contexto dos ativos, evidências técnicas, análise de exposição, avaliação de confiança e mecanismos de raciocínio explicável.

O sistema será capaz de:

- Ingerir descobertas de diferentes scanners.
- Identificar inconsistências técnicas.
- Correlacionar CVEs e versões.
- Avaliar evidências de vulnerabilidade.
- Analisar contexto de exposição.
- Estimar plausibilidade de exploração.
- Calcular risco contextual.
- Identificar falsos positivos potenciais.
- Explicar cada classificação.
- Produzir relatórios auditáveis.

O ORACLE não será um scanner tradicional.

Será um motor de decisão sobre vulnerabilidades.

Core Principle: Evidence Before Exploitability.

## 2. PROBLEMA E JUSTIFICATIVA

As organizações utilizam diversas ferramentas para identificar vulnerabilidades, mas a quantidade de descobertas não representa necessariamente a qualidade da avaliação de segurança.

### 2.1 Version-Based False Positives

Uma ferramenta pode identificar uma versão aparentemente vulnerável sem considerar:

- Backports de segurança.
- Patches aplicados pelo fabricante.
- Distribuições modificadas.
- Configurações específicas.
- Componentes desabilitados.
- Diferenças entre versões comerciais e comunitárias.

### 2.2 Severidade sem contexto

Uma vulnerabilidade com CVSS elevado pode ter relevância operacional reduzida em determinado ambiente.

Da mesma forma, uma vulnerabilidade com severidade moderada pode representar um risco significativo quando associada a um ativo crítico e exposto.

### 2.3 Fragmentação de evidências

Resultados provenientes de Nmap, Nuclei, Nessus, OpenVAS e ferramentas próprias podem apresentar informações divergentes.

O ORACLE pretende centralizar e correlacionar essas informações.

### 2.4 Ausência de explicabilidade

Muitos sistemas apresentam uma classificação sem explicar adequadamente:

- Quais dados foram utilizados.
- Quais evidências foram consideradas.
- Quais hipóteses foram descartadas.
- Qual nível de confiança foi atribuído.
- Por que determinada prioridade foi estabelecida.

## 3. VISÃO DO PRODUTO

O ORACLE será desenvolvido como uma plataforma de Vulnerability Intelligence & Exploitability Reasoning.

Sua arquitetura será baseada em seis pilares:

1. Vulnerability Intelligence.
2. Asset Contextualization.
3. Evidence Validation.
4. Exploitability Assessment.
5. Risk Decision Engine.
6. Explainable Intelligence.

A plataforma deverá separar claramente três conceitos:

Vulnerability Presence: existência da condição vulnerável.

Exploitability: plausibilidade de exploração nas condições analisadas.

Risk: impacto potencial considerando o contexto do ativo e do ambiente.

Esses conceitos não devem ser tratados como sinônimos.

## 4. ARQUITETURA GERAL

```mermaid
flowchart TD
    A[Scanner Inputs] --> B[Data Ingestion]
    B --> C[Normalization Engine]

    C --> D[Asset Intelligence]
    C --> E[Vulnerability Intelligence]

    D --> F[Contextual Correlation]
    E --> F

    F --> G[Evidence Validation]

    G --> H[Exploitability Reasoning]

    H --> I[Risk Decision Engine]

    I --> J[Explainability Layer]

    J --> K[Human Review]

    K --> L[Final Assessment]

    L --> M[Reports & API]
```

### 4.1 Data Ingestion Layer

Recebe informações de fontes externas e ferramentas de segurança.

Integrações planejadas:

- Nmap.
- Nuclei.
- Nessus.
- OpenVAS.
- Qualys.
- Burp Suite exports.
- APIs de inventário.
- Dados de CMDB.

A ingestão será feita por adaptadores independentes.

### 4.2 Normalization Engine

Converte os dados recebidos para um modelo interno padronizado.

Responsabilidades:

- Normalização de ativos.
- Normalização de serviços.
- Identificação de tecnologias.
- Padronização de identificadores CVE.
- Deduplicação.
- Tratamento de inconsistências.

### 4.3 Asset Intelligence Engine

Constrói o contexto técnico dos ativos.

Informações analisadas:

- Endereço e identificação do ativo.
- Sistema operacional.
- Serviços.
- Versões.
- Criticidade.
- Exposição de rede.
- Dependências.
- Função operacional.
- Ambiente de execução.

### 4.4 Vulnerability Intelligence Engine

Centraliza informações sobre vulnerabilidades conhecidas.

Fontes:

- NVD.
- CISA KEV.
- CVE.org.
- MITRE.
- EPSS.
- GitHub Security Advisories.
- Boletins oficiais de fabricantes.

Cada fonte deverá possuir metadados de origem e data de atualização.

### 4.5 Contextual Correlation Engine

Relaciona informações sobre vulnerabilidades e ativos.

Exemplo:

Um serviço apresenta uma versão associada a determinado CVE.

O ORACLE investiga se:

- A identificação da versão é confiável.
- O fabricante confirma a condição.
- Existem patches ou backports.
- O componente afetado está presente.
- A configuração necessária está ativa.
- O ativo está exposto.
- Existem evidências adicionais.

O resultado será uma avaliação contextual, não uma afirmação automática de exploração possível.

## 5. EVIDENCE VALIDATION ENGINE

Este será um dos componentes centrais do ORACLE.

O mecanismo deverá avaliar a qualidade das evidências antes de produzir uma conclusão.

### 5.1 Classificação das evidências

OBSERVED

Informação diretamente coletada.

SUSPECTED

Indício compatível com uma vulnerabilidade, ainda não confirmado.

CORROBORATED

Diferentes evidências independentes apontam para a mesma condição.

VERIFIED

Condição validada por um procedimento técnico seguro e previamente definido.

INCONCLUSIVE

Dados insuficientes ou contraditórios.

### 5.2 Evidence Record

Cada evidência deverá conter:

- Evidence ID.
- Asset ID.
- CVE ID, quando aplicável.
- Source.
- Timestamp.
- Collection Method.
- Integrity Hash.
- Confidence.
- Validation Status.
- Supporting References.

### 5.3 Evidence Provenance

O ORACLE manterá a origem de cada informação.

Uma conclusão deverá ser rastreável até os dados que a sustentam.

O sistema não poderá transformar uma inferência produzida por IA em uma evidência observada.

## 6. EXPLOITABILITY REASONING ENGINE

Este será o principal diferencial técnico.

O motor avaliará a plausibilidade de exploração considerando múltiplas dimensões.

### 6.1 Dimensões de avaliação

A. Vulnerability Applicability

Avalia se o ativo realmente corresponde às condições afetadas pela vulnerabilidade.

B. Technical Preconditions

Avalia a presença de pré-condições documentadas, sem executar exploração destrutiva.

C. Exposure Context

Considera a exposição e acessibilidade do ativo dentro do escopo analisado.

D. Configuration Context

Analisa configurações relevantes para a condição vulnerável.

E. Exploit Intelligence

Considera informações públicas e verificadas sobre exploração conhecida.

F. Evidence Confidence

Avalia a confiabilidade das informações disponíveis.

### 6.2 Exploitability Assessment

O resultado será dividido em categorias:

| Classificação | Interpretação |
|---|---|
| UNASSESSED | Ainda não avaliado |
| LOW | Poucos indicadores de plausibilidade |
| MODERATE | Condições parcialmente corroboradas |
| HIGH | Múltiplos indicadores consistentes |
| VERIFIED | Condição validada segundo critérios definidos |
| INCONCLUSIVE | Evidências insuficientes |

Importante: VERIFIED não significa necessariamente que uma exploração foi realizada. Significa que a condição técnica definida pelo protocolo de validação foi comprovada.

## 7. RISK DECISION ENGINE

O motor de risco combinará informações técnicas e contexto operacional.

O ORACLE não deverá simplesmente reproduzir a pontuação CVSS.

### 7.1 Dimensões

- Vulnerability Severity.
- Exploitability Assessment.
- Asset Criticality.
- Exposure.
- Business Impact.
- Evidence Confidence.
- Threat Intelligence.

### 7.2 Modelo conceitual

Uma primeira abordagem poderá utilizar:

$$
R = S \times E \times A \times X \times C
$$

Onde:

- (S): severidade normalizada.
- (E): plausibilidade de exploração.
- (A): criticidade do ativo.
- (X): exposição.
- (C): confiança das evidências.

Todos os fatores deverão ser normalizados em uma escala definida.

Esse modelo será apenas uma hipótese inicial de engenharia, não uma fórmula universal de risco.

A confiança também deverá ser apresentada separadamente, para evitar que evidências fracas sejam escondidas por uma pontuação aparentemente precisa.

### 7.3 Resultados

- CRITICAL.
- HIGH.
- MEDIUM.
- LOW.
- INFORMATIONAL.
- INCONCLUSIVE.

Cada classificação deverá conter justificativa e fatores contribuintes.

## 8. AI REASONING ARCHITECTURE

A inteligência artificial será utilizada como componente de assistência analítica.

Ela não será a autoridade final sobre a classificação.

### 8.1 Agentes especializados

AGENT 01 — Vulnerability Researcher

Investiga informações técnicas sobre vulnerabilidades.

AGENT 02 — Asset Analyst

Analisa contexto e características dos ativos.

AGENT 03 — Evidence Analyst

Organiza e compara evidências.

AGENT 04 — Exploitability Analyst

Avalia plausibilidade de exploração com base em pré-condições documentadas.

AGENT 05 — Threat Intelligence Analyst

Correlaciona CVEs, KEV, EPSS e informações de ameaças.

AGENT 06 — Configuration Analyst

Avalia configurações relacionadas às condições vulneráveis.

AGENT 07 — Risk Analyst

Produz uma avaliação contextual de risco.

AGENT 08 — Contradiction Detector

Identifica inconsistências entre fontes.

AGENT 09 — Explainability Analyst

Explica os fatores que contribuíram para determinada conclusão.

AGENT 10 — Quality Assurance

Revisa a consistência dos resultados.

### 8.2 Agent Governance

Cada agente terá:

- Responsabilidade definida.
- Contrato de entrada.
- Contrato de saída.
- Limites de acesso.
- Registro de execução.
- Referências obrigatórias.
- Tratamento de incerteza.

Nenhum agente poderá alterar diretamente os resultados oficiais sem passar pela validação determinística.

## 9. EXPLAINABILITY LAYER

O ORACLE deverá explicar suas conclusões.

Exemplo de resultado:

```json
{
  "finding_id": "ORC-001",
  "cve": "CVE-EXAMPLE",
  "assessment": "HIGH",
  "evidence_status": "CORROBORATED",
  "confidence": {
    "level": "HIGH",
    "calibration_status": "PENDING"
  },
  "contributing_factors": [
    "Affected component identified",
    "Vendor advisory confirms applicability",
    "Asset exposed within assessment scope"
  ],
  "limitations": [
    "Runtime configuration not independently verified"
  ],
  "decision": "HUMAN_REVIEW_REQUIRED"
}
```

Os dados do exemplo são ilustrativos.

A explicação deverá distinguir fatos, inferências e limitações.

## 10. DATA ARCHITECTURE

Entidades principais:

- Organization.
- Assessment.
- Asset.
- Service.
- Vulnerability.
- CVERecord.
- Evidence.
- IntelligenceSource.
- ExploitabilityAssessment.
- RiskAssessment.
- AgentExecution.
- AuditRecord.
- Report.

Relacionamentos:

```text
Organization
  └── Assessment
       ├── Asset
       │    └── Service
       ├── Vulnerability
       │    ├── CVERecord
       │    └── ExploitabilityAssessment
       ├── Evidence
       ├── RiskAssessment
       ├── AgentExecution
       └── AuditRecord
```

## 11. API DESIGN

Endpoints planejados:

```text
POST /api/v1/assessments
GET  /api/v1/assessments/{id}

POST /api/v1/assets
GET  /api/v1/assets/{id}

POST /api/v1/findings/import
GET  /api/v1/findings

GET  /api/v1/vulnerabilities/{cve}

POST /api/v1/evidence
GET  /api/v1/evidence/{id}

POST /api/v1/assessments/{id}/analyze

GET  /api/v1/exploitability/{id}
GET  /api/v1/risk/{id}

POST /api/v1/reports
GET  /api/v1/reports/{id}
```

## 12. TECHNOLOGY STACK

| Componente | Tecnologia |
|---|---|
| Core Backend | Python |
| High Performance Services | Go |
| API | FastAPI |
| Frontend | React / Next.js |
| Database | PostgreSQL |
| Graph Intelligence | Neo4j |
| Cache | Redis |
| Messaging | NATS |
| AI / ML | PyTorch |
| Data Validation | Pydantic |
| Intelligence | NVD / CISA / EPSS |
| Observability | OpenTelemetry |
| Deployment | Docker |

## 13. SECURITY ARCHITECTURE

A própria plataforma deverá possuir mecanismos de proteção.

Controles obrigatórios:

- RBAC.
- MFA.
- Tenant Isolation.
- Encryption at Rest.
- Encryption in Transit.
- Secrets Management.
- Audit Logging.
- API Authentication.
- Rate Limiting.
- Input Validation.
- Prompt Injection Protection.
- Data Provenance.

Os agentes deverão receber somente os dados necessários para suas tarefas.

O conteúdo de banners, arquivos, respostas HTTP e relatórios externos será considerado não confiável.

14. MVP 1.0

A primeira versão deverá demonstrar o ciclo completo de análise contextual.

Funcionalidades iniciais

1. Importação de resultados Nmap.
2. Importação de resultados Nuclei.
3. Normalização dos dados.
4. Identificação de CVEs.
5. Integração com NVD.
6. Consulta ao CISA KEV.
7. Consulta ao EPSS.
8. Registro de evidências.
9. Análise de aplicabilidade.
10. Classificação de confiança.
11. Priorização contextual.
12. Relatório explicável.

Cenário demonstrativo

Um laboratório possui três serviços com descobertas diferentes.

O ORACLE recebe os resultados e:

1. Identifica os ativos.
2. Normaliza as versões.
3. Correlaciona CVEs.
4. Consulta informações oficiais.
5. Verifica possíveis backports.
6. Analisa a exposição.
7. Registra evidências.
8. Calcula a prioridade.
9. Apresenta limitações.
10. Gera um relatório.

Critérios de aceitação

- Nenhuma conclusão sem rastreabilidade.
- Dados de origem preservados.
- Deduplicação consistente.
- Classificações reproduzíveis.
- Incerteza explicitamente registrada.
- Separação entre severidade e risco.
- Comparação com referências conhecidas.
- Relatórios auditáveis.

## 15. ROADMAP

Phase 1 — Core Foundation

- Estrutura do projeto.
- API.
- Database.
- Asset Model.
- Data Ingestion.
- Normalization.

Phase 2 — Vulnerability Intelligence

- CVE Integration.
- NVD Integration.
- CISA KEV.
- EPSS.
- Vendor Advisory Correlation.

Phase 3 — Evidence Intelligence

- Evidence Store.
- Provenance.
- Integrity Validation.
- Contradiction Detection.
- Confidence Model.

Phase 4 — Exploitability Reasoning

- Applicability Engine.
- Exposure Analysis.
- Configuration Context.
- Exploitability Assessment.
- Risk Engine.

Phase 5 — AI Intelligence

- Multi-Agent Analysis.
- Explainability.
- Human Review.
- Quality Assurance.

Phase 6 — Enterprise & Research

- Multi-tenancy.
- RBAC.
- Advanced Audit.
- Benchmarking.
- Model Calibration.
- Security Testing.
- Technical Documentation.

## 16. RESEARCH CONTRIBUTIONS

O ORACLE poderá gerar contribuições relevantes para pesquisa em segurança.

Linhas de investigação:

1. Context-Aware Vulnerability Prioritization.
2. Evidence-Based Exploitability Assessment.
3. Confidence Calibration in Security Intelligence.
4. Contradiction Detection in Vulnerability Data.
5. Explainable AI for Vulnerability Management.
6. False Positive Reduction.
7. Multi-Source Security Intelligence Correlation.

Uma possível contribuição científica será avaliar se a combinação de evidências independentes e contexto de ativos melhora a qualidade da priorização em comparação com classificações tradicionais isoladas.

## 17. BENCHMARKING

O sistema deverá ser avaliado contra referências e conjuntos de dados conhecidos.

Métricas:

- Precision.
- Recall.
- F1-Score.
- False Positive Rate.
- False Negative Rate.
- Calibration Error.
- Ranking Quality.
- Decision Latency.
- Evidence Completeness.

Os experimentos deverão utilizar dados rotulados, cenários reproduzíveis e conjuntos de teste separados.

18. LONG-TERM VISION

O ORACLE poderá evoluir para uma plataforma de Vulnerability Decision Intelligence.

Expansões futuras:

- Análise de vulnerabilidades em cloud.
- Análise de dependências.
- SBOM Intelligence.
- Supply Chain Security.
- Container Security.
- Attack Path Correlation.
- Continuous Vulnerability Assessment.
- Predictive Risk Analytics.
- Integração com plataformas de Red Team.

## 19. CONCLUSÃO

O ORACLE propõe uma mudança de abordagem na análise de vulnerabilidades.

Em vez de simplesmente apresentar descobertas, pretende avaliar a confiabilidade dessas descobertas e sua relevância dentro do contexto operacional.

Seu diferencial será a combinação de inteligência de vulnerabilidades, evidências verificáveis, análise contextual, raciocínio explicável e priorização orientada por dados.

ORACLE — Exploitability & Risk Reasoning Engine

From Vulnerability Discovery to Evidence-Based Risk Intelligence.

Core Principle:

"Severity tells you how dangerous a vulnerability can be. Context and evidence tell you why it matters."