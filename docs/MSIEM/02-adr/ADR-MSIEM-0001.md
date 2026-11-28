---
id: ADR-MSIEM-0001
type: ADR
title: "FastAPI com API key em hash, HMAC-SHA256 anti-replay e rate limit em memória na ingestão"
status: in_review
project: "MSIEM"
owner: "Varpei"
created: "2026-11-28"
updated: "2026-11-28"
relates_to: [RFC-MSIEM-0001, SPEC-MSIEM-0001]
parent_rfc: RFC-MSIEM-0001
strategic_impact: false
decision: "Ingestão em FastAPI; tenant autenticado por SHA-256 da API key e HMAC-SHA256 de timestamp+corpo com janela de 300 s; rate limit em memória por tenant."
provenance: authored
supersedes: null
superseded_by: null
tags: [epico-1, ingestao, appsec, fastapi]
---

# FastAPI com API key em hash, HMAC-SHA256 anti-replay e rate limit em memória na ingestão

## Status
`in_review`

## Contexto

A RFC-MSIEM-0001 pede uma API de ingestão multi-tenant cujo primeiro
requisito é segurança: autenticar o tenant, provar que o corpo não foi
alterado em trânsito, recusar reenvio de requisição capturada e conter
flood. Não há banco nesta etapa.

## Decisão

1. **Framework**: FastAPI sobre Starlette, schema com Pydantic v2.
2. **Identidade do tenant**: `X-API-Key`. O servidor guarda só o
   SHA-256 hex da chave (`api_key_sha256`); compara o hash da chave
   recebida com `hmac.compare_digest` contra todos os tenants, sem
   saída antecipada. O `tenant_id` do evento normalizado vem sempre do
   tenant autenticado, nunca do payload.
3. **Integridade**: `X-Signature-256: sha256=<hex>` com
   `HMAC-SHA256(hmac_secret, "<X-Timestamp>." || corpo_bruto)`. O
   timestamp entra na mensagem assinada, então mudar o timestamp
   invalida a assinatura.
4. **Anti-replay**: `X-Timestamp` em segundos Unix inteiros; diferença
   absoluta maior que 300 s para o relógio do servidor é 401.
5. **Rate limit**: janela deslizante em memória por `tenant_id`
   (log de timestamps em `deque` com lock), `MSIEM_RATE_LIMIT_REQUESTS`
   requisições por `MSIEM_RATE_LIMIT_WINDOW_SECONDS`; excesso é 429 com
   `Retry-After`.
6. **Falha fechada**: sem tenants configurados, toda requisição é 401.
   Toda falha de autenticação devolve a mesma mensagem genérica.

## Alternativas consideradas

- **mTLS por tenant**: autenticação mais forte, mas exige PKI por cliente
  e terminação TLS controlada; adiado.
- **JWT**: não cobre a integridade do corpo bruto sem esquema extra.
- **Nonce armazenado contra replay**: fecha a janela de 300 s, mas exige
  estado compartilhado (banco/Redis) que o Épico 1 não tem.
- **Rate limit em Redis**: correto para várias réplicas, mas dependência
  nova sem necessidade com instância única.

## Consequências

- Mais fácil: zero dependência de infraestrutura; testes rodam sem rede.
- Mais difícil: escalar horizontalmente exige trocar o rate limiter por
  armazenamento compartilhado; replay dentro da janela de 300 s continua
  possível até haver store de nonce (Épico 2, com PostgreSQL).
- O segredo HMAC é simétrico e existe em claro no ambiente do servidor;
  a API key, não.

## Impacto estratégico
Não (`strategic_impact: false`).
