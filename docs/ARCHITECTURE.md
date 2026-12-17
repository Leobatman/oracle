# Arquitetura (implementação atual)

```mermaid
flowchart TD
    N[Nmap XML] --> NA[NmapAdapter]
    U[Nuclei JSONL] --> UA[NucleiAdapter]
    NA --> NO[Normalizer<br/>merge de ativos + dedup]
    UA --> NO
    CTX[Contexto dos ativos<br/>criticidade / exposição] --> NO
    NO --> ES[EvidenceStore<br/>hash + proveniência]
    NO --> IA[IntelAggregator]
    NVD[NVD] --> IA
    KEV[CISA KEV] --> IA
    EPSS[EPSS] --> IA
    ES --> EX[assess_exploitability]
    IA --> EX
    EX --> RK[assess_risk]
    RK --> RP[Relatório MD / JSON]
    RK --> API[FastAPI]
```

## Fluxo de uma descoberta

1. **Ingestão**: o adaptador cria `Asset`, `Finding` e `Evidence`. CVE inferida de versão
   (script NSE) recebe `SUSPECTED` e confiança 0.3. Match de template Nuclei recebe `OBSERVED` e 0.7.
2. **Normalização**: ativos com o mesmo endereço são unificados. Findings com a mesma chave
   `(ativo, serviço, CVE)` são fundidos, acumulando fontes e evidências.
3. **Status agregado**: com duas ou mais fontes independentes, vira `CORROBORATED`.
4. **Explorabilidade**: média ponderada de applicability (0.35), exposure (0.20),
   exploit intel (0.30) e configuration (0.15). Detecção só por versão em distro com backport
   reduz a applicability e gera uma limitação.
5. **Risco**: média geométrica de S, E, A, X, C (ver ADR 0002).
6. **Explicação**: cada fator é marcado como `fact`, `inference` ou `assumption`.

## Onde mexer

| Quero... | Arquivo |
|---|---|
| Adicionar um scanner | `ingestion/<scanner>.py` + registrar em `ingestion/__init__.py` |
| Nova fonte de intel | `intelligence/sources.py` (implementar `enrich(record)`) |
| Mudar pesos / limiares | `reasoning/exploitability.py`, `reasoning/risk.py` + ADR |
| Novo formato de relatório | `explainability/report.py` |
