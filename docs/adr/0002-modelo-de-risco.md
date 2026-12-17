# ADR 0002: Média geométrica no lugar do produto puro

**Status:** Aceito (provisório, até a calibração da Phase 6) · **Data:** 2026-12

## Contexto
O conceito propõe `R = S × E × A × X × C`, com fatores normalizados em [0, 1].
O produto de cinco fatores encolhe rápido: cinco fatores de 0.8 resultam em 0.33, e dois
fatores medianos já empurram qualquer achado para "baixo". Isso torna os limiares difíceis
de definir e de explicar.

## Decisão
Usar `R = (S · E · A · X · C) ^ (1/5)`, a média geométrica.

- É **monotônica** em relação ao produto: a **ordenação** dos achados é idêntica à da fórmula original.
- Mantém a propriedade de "qualquer fator muito baixo derruba o risco".
- Coloca o score na mesma escala dos fatores, o que permite limiares legíveis.
- Usamos um piso de 0.01 por fator para não zerar tudo por causa de um único dado ausente.

Limiares iniciais: CRITICAL ≥ 0.80 · HIGH ≥ 0.65 · MEDIUM ≥ 0.50 · LOW ≥ 0.30.

A confiança (`C`) entra no score **e** é reportada separadamente. Abaixo de
`ORACLE_MIN_CONFIDENCE` (padrão 0.35), o resultado é `INCONCLUSIVE`, independente do score.

## Consequências
- Pesos e limiares são **hipóteses de engenharia**, não verdade. Todo relatório marca
  `calibration_status: PENDING` até existir dataset rotulado (Phase 6).
- Para alterar limiares, edite `THRESHOLDS` em `reasoning/risk.py` e atualize este ADR.
