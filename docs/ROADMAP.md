# Roadmap

Baseado na seção 15 do [conceito](CONCEPT.md). ✅ = feito na v0.1.0.

## Phase 1: Core Foundation
- [x] Estrutura do projeto, CI, lint, testes
- [x] Modelo de domínio (Asset, Service, Evidence, Finding, Assessments)
- [x] Ingestão Nmap / Nuclei
- [x] Normalização e deduplicação
- [x] API (em memória)
- [ ] Persistência em PostgreSQL (SQLAlchemy + Alembic)
- [ ] Autenticação na API (API key → depois OIDC/MFA)

## Phase 2: Vulnerability Intelligence
- [x] Clientes NVD, CISA KEV, EPSS
- [ ] Cache das feeds no Redis com TTL e data de atualização
- [ ] Rate limiting / retry com backoff para a NVD
- [ ] Correlação com boletins de fabricante (Ubuntu USN, Debian DSA, RHSA) **← resolve backports**
- [ ] GitHub Security Advisories

## Phase 3: Evidence Intelligence
- [x] Evidence store + hash de integridade
- [x] Agregação de status (OBSERVED → CORROBORATED)
- [ ] Persistência e trilha de auditoria (AuditRecord)
- [ ] Contradiction Detection entre fontes
- [ ] Modelo de confiança por fonte/método (hoje: valores fixos)

## Phase 4: Exploitability Reasoning
- [x] Applicability, Exposure, Exploit Intel (motor inicial)
- [ ] Matching de CPE / faixas de versão (NVD configurations)
- [ ] Configuration Context (coletar config real)
- [ ] Protocolos de validação seguros → status VERIFIED

## Phase 5: AI Intelligence
- [ ] Contratos de entrada/saída dos agentes (seção 8.2)
- [ ] Agentes produzem apenas `AI_INFERENCE` (já bloqueado no domínio)
- [ ] Proteção contra prompt injection (conteúdo de scanner é não confiável)
- [ ] Fila de revisão humana

## Phase 6: Enterprise & Research
- [ ] Multi-tenancy, RBAC
- [ ] Dataset rotulado + benchmarking (precision, recall, calibration error)
- [ ] Calibração dos pesos e limiares (hoje: hipótese de engenharia)
- [ ] Adaptadores Nessus / OpenVAS / Qualys / Burp
