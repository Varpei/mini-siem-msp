---
id: SDD-MSIEM-0001
type: SDD
title: "Épico 1: ingestão segura POST /api/v1/ingest (auth por hash, HMAC anti-replay, rate limit, normalização e suíte de segurança)"
status: in_review
project: "MSIEM"
owner: "Varpei"
created: "2026-11-28"
updated: "2026-11-28"
relates_to: [SPEC-MSIEM-0001, ADR-MSIEM-0001, RFC-MSIEM-0001]
source_docs:
  - id: "SPEC-MSIEM-0001"
    url: "https://github.com/Varpei/mini-siem-msp/blob/main/docs/MSIEM/03-spec/SPEC-MSIEM-0001.md"
  - id: "ADR-MSIEM-0001"
    url: "https://github.com/Varpei/mini-siem-msp/blob/main/docs/MSIEM/02-adr/ADR-MSIEM-0001.md"
consumption_instructions: "Leia a SPEC-MSIEM-0001 (Parte 1 para critério EARS, Parte 2 para contratos e nomes exatos) e o ADR-MSIEM-0001 antes de tocar código. Implemente só os arquivos listados aqui. Nenhum banco, motor YAML ou frontend. Zero credencial no código, zero shell=True, eval ou exec. Feche com pytest, ruff check e bandit -r app sem apontamento."
sizing: "large"
supersedes: null
superseded_by: null
tags: [epico-1, ingestao, appsec, multi-tenant]
---

# Épico 1: ingestão segura POST /api/v1/ingest (auth por hash, HMAC anti-replay, rate limit, normalização e suíte de segurança)

> Compilada de `source_docs`. Desenho e decisão ficam na SPEC-MSIEM-0001 e
> no ADR-MSIEM-0001, lidos pela url.

## Resumo executivo

Primeiro serviço do Mini-SIEM: `POST /api/v1/ingest` em FastAPI, que só
aceita lote de um tenant autenticado (API key comparada por hash),
íntegro (HMAC-SHA256 do timestamp e do corpo bruto), recente (300 s) e
dentro da cota do tenant, e devolve cada evento no schema canônico,
sanitizado contra Log Injection e com `raw_hash`.

Situação dos documentos de origem: RFC, ADR e SPEC em `in_review`. O owner
autorizou nesta sessão conduzir documentação e código juntos; esta SDD
fica em `in_review` porque a aprovação por policy exige origem `approved`
(`check_source_docs.py`), e segue para `approved` depois da review humana
da SPEC na PR.

## Requisitos consolidados

| RF-ID | Origem | Requisito (resumo) | Arquivos |
|---|---|---|---|
| RF01 | SPEC-MSIEM-0001 | `X-API-Key` validada pelo SHA-256 com `hmac.compare_digest`; ausente ou desconhecida é 401. | app/core/security.py |
| RF02 | SPEC-MSIEM-0001 | `X-Signature-256` = HMAC-SHA256 de `"<ts>."` + corpo bruto com o segredo do tenant; divergência é 401. | app/core/security.py |
| RF03 | SPEC-MSIEM-0001 | `X-Timestamp` ausente, não inteiro ou a mais de 300 s do servidor é 401. | app/core/security.py |
| RF04 | SPEC-MSIEM-0001 | Janela deslizante em memória por tenant, configurável por env; excesso é 429 com `Retry-After`. | app/core/rate_limit.py |
| RF05 | SPEC-MSIEM-0001 | `POST /api/v1/ingest`: 202 no lote válido; corpo > 524288 bytes é 413; 0 ou > 100 eventos é 422. | app/ingestion/router.py, app/ingestion/schemas.py |
| RF06 | SPEC-MSIEM-0001 | Schema canônico de 8 campos; `tenant_id` do tenant autenticado; `raw_hash` SHA-256 do JSON canônico recebido. | app/ingestion/schemas.py, app/ingestion/normalizer.py |
| RF07 | SPEC-MSIEM-0001 | Texto sem ANSI, `\r`/`\n` viram `\\r`/`\\n` literais, demais controles removidos, HTML escapado. | app/ingestion/normalizer.py |
| RF08 | SPEC-MSIEM-0001 | `nosniff`, `DENY` e `no-store` em toda resposta, inclusive erros. | app/main.py |
| RF09 | SPEC-MSIEM-0001 | Tenants de `MSIEM_TENANTS` (JSON) e limites de env; ausente ou inválido falha fechado (401). | app/core/config.py |
| RF10 | SPEC-MSIEM-0001 | Suíte Pytest: 202 válido, replay 401, tampering 401, Log Injection sanitizada, flood 429. | tests/security_harness/test_ingestion_security.py, tests/security_harness/conftest.py |

## Decomposição em tasks

| # | Task | RF(s) de origem | Arquivos tocados | Depende de (#) |
|---|---|---|---|---|
| 1 | Pacotes e configuração por ambiente | RF09 | app/__init__.py, app/core/__init__.py, app/ingestion/__init__.py, app/core/config.py | — |
| 2 | Autenticação, assinatura e anti-replay | RF01, RF02, RF03 | app/core/security.py | 1 |
| 3 | Rate limiter por tenant | RF04 | app/core/rate_limit.py | — |
| 4 | Schemas, normalização e rota | RF05, RF06, RF07 | app/ingestion/schemas.py, app/ingestion/normalizer.py, app/ingestion/router.py | 2, 3 |
| 5 | App e middleware de headers | RF08 | app/main.py | 4 |
| 6 | Suíte de segurança e tooling | RF10 | tests/security_harness/conftest.py, tests/security_harness/test_ingestion_security.py, tests/__init__.py, tests/security_harness/__init__.py, pyproject.toml, requirements-app.txt | 5 |

## Critérios de aceite / definição de pronto

| # | Critério (origem: RF-ID / contrato) | Comando de verificação | Resultado esperado | Perfil esperado |
|---|---|---|---|---|
| 1 | RF05, RF06, RF08, RF10: ingestão válida assinada | `python3 -m pytest tests/security_harness -k valid_signed` | 202, schema exato, headers de segurança | automatizado |
| 2 | RF03, RF10: replay com timestamp expirado | `python3 -m pytest tests/security_harness -k replay` | 401 | automatizado |
| 3 | RF02, RF10: tampering de 1 byte | `python3 -m pytest tests/security_harness -k tamper` | 401 | automatizado |
| 4 | RF07, RF10: Log Injection `\r\nFAKE_LOG`, `<script>` e ANSI | `python3 -m pytest tests/security_harness -k injection` | campos sem CR/LF/ESC e sem `<script>` | automatizado |
| 5 | RF04, RF10: flood acima do rate limit | `python3 -m pytest tests/security_harness -k flood` | 429 com `Retry-After`; outro tenant 202 | automatizado |
| 6 | RF01, RF09: API key ausente, errada, sem tenants | `python3 -m pytest tests/security_harness -k "api_key or no_tenants"` | 401 | automatizado |
| 7 | RF05: limites de lote e de corpo | `python3 -m pytest tests/security_harness -k "batch or body"` | 422 e 413 | automatizado |
| 8 | Requisitos não funcionais: lint e SAST | `ruff check app tests && bandit -r app -q` | zero apontamento | automatizado |

## Instruções específicas para a IA implementadora

- Nomes de função, classe e variável de ambiente exatamente como na Parte 2 da SPEC-MSIEM-0001.
- Ordem da rota: corpo limitado (413) → `authenticate_request` (401) → rate limit (429) → JSON e schema (422) → normalização (202).
- Testes geram API key e segredo em tempo de execução (`secrets.token_urlsafe`); nenhum literal de credencial.
- Não alterar `_framework/`, nem as SDD-DTF existentes.
- Também entram, fora das tasks, `docs/03-spec/README.md` (ponteiro para `docs/MSIEM/03-spec/`) e `CONTEXTO_INICIAL.md` (log de execução), pedidos pelo owner.

## Verificação de escopo (nada a mais, nada a menos)

- [ ] Todo requisito consolidado acima tem código correspondente.
- [ ] Todo arquivo tocado aparece em `Arquivos` dos requisitos, das tasks ou nas instruções.
- [ ] Nenhuma abstração, config, feature flag ou refactor extra.

## Evidência de verificação (preencher antes de status `implemented`)

Preenchida pela skill `verify-sdd`, em sessão separada da que implementou.

**Verificador independente:** não — ainda não verificada

| # | Comando rodado | Saída (resumo) | Sensor | Passou? | Assertion (file:line) | Perfil usado |
|---|---|---|---|---|---|---|

## Rastreabilidade
| Campo | Valor |
|---|---|
| source_docs | SPEC-MSIEM-0001, ADR-MSIEM-0001 |
