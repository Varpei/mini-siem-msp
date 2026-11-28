---
id: RFC-MSIEM-0001
type: RFC
title: "Épico 1: API de ingestão autenticada e assinada do Mini-SIEM multi-tenant"
status: in_review
project: "MSIEM"
owner: "Varpei"
created: "2026-11-28"
updated: "2026-11-28"
relates_to: [ADR-MSIEM-0001, SPEC-MSIEM-0001]
parent_strategy: null
parent_postmortem: null
requires_adr: true
decision_gate_criteria_met: [novo_padrao_arquitetural, troca_tecnologia_vendor, trade_off_tecnico_relevante]
supersedes: null
superseded_by: null
tags: [epico-1, ingestao, appsec, multi-tenant]
---

# Épico 1: API de ingestão autenticada e assinada do Mini-SIEM multi-tenant

> Documentos originados: visão gerada no registry.md (generate_registry_md.py), a partir de parent_strategy e parent_postmortem.

## Contexto

O `mini-siem-msp` é um Mini-SIEM multi-tenant para PMEs e MSPs. Cada
tenant (cliente do MSP) envia eventos de segurança de agentes e
coletores para o SIEM. O repositório ainda não tem código de aplicação:
este é o primeiro serviço.

## Problema

A porta de entrada de um SIEM é o alvo mais exposto do produto. Sem
autenticação forte por tenant, integridade do corpo e proteção contra
replay, qualquer um pode injetar eventos falsos no histórico de um
cliente, inundar o serviço ou forjar linhas de log (Log Injection) que
enganam o analista.

## Objetivos

1. Endpoint `POST /api/v1/ingest` que aceita lotes de até 100 eventos e
   corpo de até 512 KB.
2. Autenticação por `X-API-Key`, guardada só como hash SHA-256.
3. Integridade e autenticidade por `X-Signature-256` (HMAC-SHA256 do
   timestamp e do corpo bruto) e anti-replay por `X-Timestamp` com
   tolerância de 300 segundos.
4. Rate limit por tenant em janela deslizante, configurável por ambiente.
5. Normalização para um schema canônico com sanitização contra Log
   Injection e `raw_hash` SHA-256 de cada evento.
6. Headers de segurança em toda resposta.
7. Suíte de segurança automatizada que prova cada controle.

## Não objetivos

- Persistência (PostgreSQL com RLS fica para o Épico 2).
- Motor de regras YAML (Épico 2).
- Frontend, painel, alertas.
- Gestão de tenants por API (cadastro é por variável de ambiente nesta etapa).

## Alternativas consideradas

| Alternativa | Por que não |
|---|---|
| Flask + extensões | Validação de schema e async exigem libs extras; Pydantic nativo do FastAPI cobre o schema canônico. |
| mTLS por tenant em vez de API key + HMAC | Exige PKI por cliente; caro para PME/MSP na primeira entrega. Fica como evolução. |
| JWT assinado pelo cliente | Não protege o corpo bruto contra tampering sem esquema extra; HMAC do corpo é mais simples e direto. |
| Rate limit em Redis | Dependência externa nova sem persistência no Épico 1; em memória basta para instância única e fica atrás de interface trocável. |

## Proposta

Serviço Python 3.12+ com FastAPI. Camadas: `app/core/` (segurança e rate
limit, sem dependência de ingestão), `app/ingestion/` (schemas,
normalização, rota) e `app/main.py` (montagem e middleware de headers).
Ordem de checagem por requisição, da mais barata à mais cara: tamanho do
corpo, API key, timestamp, assinatura, rate limit, schema, normalização.
Detalhe de contrato na SPEC-MSIEM-0001; decisão de stack no ADR-MSIEM-0001.

## Impactos

Primeiro código de aplicação do repositório. Introduz as dependências
`fastapi`, `httpx` (cliente de teste) e `bandit` (SAST).

## Riscos

- Rate limit em memória não é compartilhado entre réplicas: aceitável
  com uma instância; registrado no ADR.
- Segredo HMAC precisa existir em claro no servidor (é simétrico);
  mitigado por vir só de variável de ambiente, nunca do código.

## Plano

RFC e ADR, depois SPEC-MSIEM-0001, depois SDD-MSIEM-0001, depois a
implementação na branch da sessão, levada a main por PR.

## Métricas de sucesso

- 100% dos casos da suíte `tests/security_harness/` passando.
- `ruff check` e `bandit -r app` sem apontamento.

---

## Gate de decisão: esta RFC exige um ADR?

- [x] Introduz ou altera um padrão arquitetural
- [ ] Decisão de alto custo ou difícil reversão
- [x] Trade-off técnico relevante entre alternativas viáveis
- [ ] Impacto cross-team (mais de um time/domínio afetado)
- [x] Troca ou introdução de tecnologia/vendor/dependência externa relevante

**Decisão do gate:** `requires_adr = true`
**Justificativa:** primeiro serviço do produto (novo componente
estrutural), introduz FastAPI como framework web e fixa o esquema de
autenticação de ingestão (API key + HMAC + anti-replay) entre alternativas
viáveis (mTLS, JWT). Preenchido antes da aprovação da RFC por autorização
explícita do owner nesta sessão para conduzir docs e código juntos; a
aprovação formal segue pendente na review da PR.
