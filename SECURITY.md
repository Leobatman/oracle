# Política de Segurança

## Reportando uma vulnerabilidade no ORACLE

Não abra issue pública. Envie os detalhes diretamente aos mantenedores
(ou use **Security → Report a vulnerability** no GitHub, se estiver habilitado).

## Escopo atual (v0.1.0)

A API **não tem autenticação** nesta versão e guarda os dados em memória.
**Não exponha o serviço fora de localhost / rede de laboratório.**

## Modelo de ameaça resumido

| Entrada | Tratamento |
|---|---|
| XML do Nmap | `defusedxml` (XXE, entity expansion) e limite de 50 MB |
| JSONL do Nuclei | linha inválida é ignorada com aviso; texto sanitizado |
| Feeds externos (NVD/KEV/EPSS) | falha isolada por provedor, sem derrubar a análise |
| Conteúdo para agentes de IA (futuro) | tratado como não confiável (prompt injection) |
