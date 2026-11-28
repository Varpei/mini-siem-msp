# Registry — Projeto MSIEM

_Gerado automaticamente a partir de `registry.yaml`. Não editar manualmente. Framework v2.8.0._

Repositório de código: https://github.com/Varpei/mini-siem-msp

Total de documentos: **3**


## RFC (1)

| ID | Título | Status | Owner | Atualizado | Relacionados |
|---|---|---|---|---|---|
| `RFC-MSIEM-0001` | Épico 1: API de ingestão autenticada e assinada do Mini-SIEM multi-tenant | in_review | Varpei | 2026-11-28 | ADR-MSIEM-0001, SPEC-MSIEM-0001 |


## ADR (1)

| ID | Título | Status | Owner | Atualizado | Relacionados |
|---|---|---|---|---|---|
| `ADR-MSIEM-0001` | FastAPI com API key em hash, HMAC-SHA256 anti-replay e rate limit em memória na ingestão | in_review | Varpei | 2026-11-28 | RFC-MSIEM-0001, SPEC-MSIEM-0001 |


## SPEC (1)

| ID | Título | Status | Owner | Atualizado | Relacionados |
|---|---|---|---|---|---|
| `SPEC-MSIEM-0001` | Épico 1: ingestão segura POST /api/v1/ingest com autenticação, assinatura, anti-replay, rate limit e normalização | in_review | Varpei | 2026-11-28 | RFC-MSIEM-0001, ADR-MSIEM-0001, SDD-MSIEM-0001 |

## Documentos originados

| Pai | Documento | Tipo | Status |
|---|---|---|---|
| `ADR-MSIEM-0001` | `SPEC-MSIEM-0001` | SPEC | in_review |
| `RFC-MSIEM-0001` | `ADR-MSIEM-0001` | ADR | in_review |
| `RFC-MSIEM-0001` | `SPEC-MSIEM-0001` | SPEC | in_review |
