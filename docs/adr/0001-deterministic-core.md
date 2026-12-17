# ADR 0001: Núcleo determinístico, IA como assistente

**Status:** Aceito · **Data:** 2026-12

## Contexto
O conceito (seção 8) define que a IA é assistência analítica e **não** a autoridade final.
Classificações precisam ser reproduzíveis e auditáveis (critérios de aceitação do MVP).

## Decisão
- Toda classificação oficial (`ExploitabilityAssessment`, `RiskAssessment`) é produzida por
  código determinístico em `oracle.reasoning`.
- Agentes de IA (Phase 5) só podem criar `Evidence` com `origin=AI_INFERENCE` e status
  `SUSPECTED` ou `INCONCLUSIVE`. Isso é validado no próprio modelo de domínio.
- `aggregate_status` ignora inferências de IA ao decidir OBSERVED/CORROBORATED.

## Consequências
- O mesmo input sempre gera o mesmo output (testado em `test_classification_is_reproducible`).
- A IA pode sugerir hipóteses e explicações, mas não consegue sozinha promover um risco.
