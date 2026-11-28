---
id: SPEC-MSIEM-0001
type: SPEC
title: "Épico 1: ingestão segura POST /api/v1/ingest com autenticação, assinatura, anti-replay, rate limit e normalização"
status: in_review
project: "MSIEM"
owner: "Varpei"
created: "2026-11-28"
updated: "2026-11-28"
relates_to: [RFC-MSIEM-0001, ADR-MSIEM-0001, SDD-MSIEM-0001]
parent_rfc: RFC-MSIEM-0001
parent_adr: ADR-MSIEM-0001
sizing: "large"
supersedes: null
superseded_by: null
tags: [epico-1, ingestao, appsec, multi-tenant]
---

# Épico 1: ingestão segura POST /api/v1/ingest com autenticação, assinatura, anti-replay, rate limit e normalização

> Documentos originados: visão gerada no registry.md (generate_registry_md.py), a partir de parent_rfc e parent_adr.

## Objetivo

Entregar a porta de entrada do Mini-SIEM: um endpoint que só aceita
eventos de um tenant autenticado, com corpo íntegro e recente, dentro do
limite de volume do tenant, e que devolve cada evento no schema canônico,
sanitizado contra Log Injection e com `raw_hash`.

---

# Parte 1 — Requisito (o QUÊ)

## Requisitos funcionais

| RF-ID | Requisito | Critério de aceite (EARS) | Arquivos |
|---|---|---|---|
| RF01 | Autenticar o tenant pela `X-API-Key` comparando hashes SHA-256 em tempo constante. | Se `X-API-Key` estiver ausente ou o SHA-256 dela não casar com o `api_key_sha256` de nenhum tenant, então o sistema deve responder 401 sem processar o corpo. | app/core/security.py |
| RF02 | Validar `X-Signature-256` como HMAC-SHA256 de `"<X-Timestamp>."` concatenado ao corpo bruto, com o segredo do tenant. | Se a assinatura estiver ausente, malformada ou diferente do HMAC calculado (inclusive por 1 byte alterado no corpo), então o sistema deve responder 401. | app/core/security.py |
| RF03 | Rejeitar requisição com `X-Timestamp` fora da janela de 300 s. | Se `X-Timestamp` estiver ausente, não for inteiro, ou diferir do relógio do servidor em mais de 300 segundos, então o sistema deve responder 401. | app/core/security.py |
| RF04 | Limitar requisições por `tenant_id` em janela deslizante configurável por ambiente. | Quando um tenant exceder `MSIEM_RATE_LIMIT_REQUESTS` requisições autenticadas dentro de `MSIEM_RATE_LIMIT_WINDOW_SECONDS`, o sistema deve responder 429 com header `Retry-After`. | app/core/rate_limit.py |
| RF05 | Expor `POST /api/v1/ingest` com lote de 1 a 100 eventos e corpo de até 512 KB. | Quando um lote válido, autenticado e assinado for recebido, o sistema deve responder 202; se o corpo passar de 524288 bytes, então deve responder 413; se o lote tiver 0 ou mais de 100 eventos, então deve responder 422. | app/ingestion/router.py, app/ingestion/schemas.py |
| RF06 | Normalizar cada evento para o schema canônico com `raw_hash` SHA-256. | O sistema deve devolver cada evento aceito com exatamente `timestamp`, `tenant_id`, `source_ip`, `user`, `event_type`, `action`, `severity`, `raw_hash`, sendo `tenant_id` o do tenant autenticado e `raw_hash` o SHA-256 hex do JSON canônico do evento recebido. | app/ingestion/schemas.py, app/ingestion/normalizer.py |
| RF07 | Sanitizar todo campo de texto contra Log Injection. | O sistema deve remover sequências ANSI, trocar `\r` e `\n` pelas sequências literais `\\r` e `\\n`, remover os demais caracteres de controle e escapar `<`, `>`, `&`, `"` e `'` como entidades HTML em todo campo de texto do evento normalizado. | app/ingestion/normalizer.py |
| RF08 | Aplicar headers de segurança em toda resposta. | O sistema deve incluir `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` e `Cache-Control: no-store` em toda resposta, inclusive 401, 413, 422 e 429. | app/main.py |
| RF09 | Ler tenants e limites só de variáveis de ambiente, sem credencial no código. | O sistema deve carregar tenants de `MSIEM_TENANTS` (JSON) e limites de `MSIEM_RATE_LIMIT_REQUESTS`/`MSIEM_RATE_LIMIT_WINDOW_SECONDS`; se `MSIEM_TENANTS` estiver ausente ou inválido, então deve operar sem tenants e responder 401 a toda ingestão. | app/core/config.py |
| RF10 | Suíte de segurança automatizada cobrindo os controles. | O sistema deve ter testes Pytest para ingestão válida (202), replay expirado (401), tampering de 1 byte (401), Log Injection (`\r\nFAKE_LOG` e `<script>`) sanitizada e flood (429). | tests/security_harness/test_ingestion_security.py, tests/security_harness/conftest.py |

## Casos de borda / condições de erro

| Caso | RF relacionado | Comportamento esperado |
|---|---|---|
| `X-API-Key` ausente | RF01 | 401 `{"detail": "unauthorized"}` |
| API key válida de um tenant com assinatura feita com segredo de outro | RF02 | 401 |
| `X-Signature-256` sem prefixo `sha256=` ou com hex inválido | RF02 | 401 |
| `X-Timestamp` não numérico, vazio ou com fração | RF03 | 401 |
| `X-Timestamp` 301 s no passado ou no futuro | RF03 | 401 |
| Timestamp alterado com a assinatura original | RF02, RF03 | 401 (o timestamp faz parte da mensagem assinada) |
| Corpo com 524289 bytes | RF05 | 413, antes de autenticar |
| Corpo não é JSON, ou JSON não é objeto com `events` | RF05 | 422 |
| Evento com campo extra (ex.: `tenant_id` no payload) | RF05, RF06 | 422 — o tenant nunca vem do payload |
| `source_ip` inválido, `severity` fora do enum, `timestamp` sem fuso | RF06 | 422 |
| Campo de texto vazio ou maior que o limite | RF06 | 422 |
| Requisição N+1 de um tenant na janela; outro tenant na mesma janela | RF04 | 429 para o primeiro; o segundo segue aceito |
| Requisição recusada por auth | RF04 | não consome cota do tenant |
| `MSIEM_TENANTS` ausente ou com JSON inválido | RF09 | toda ingestão 401 (falha fechada) |

## Requisitos não funcionais

- Python 3.12+; nenhuma chamada de rede ou disco no caminho da requisição.
- Nenhum `shell=True`, `eval`, `exec` nem credencial no código; `bandit -r app` sem apontamento.
- Toda comparação de segredo por `hmac.compare_digest`.
- Mensagem de erro de autenticação única e genérica (não revela qual header falhou).

## Requisitos transversais (sweep)

| Categoria | Destino (RF-ID ou n/a) | Motivo (obrigatório se n/a) |
|---|---|---|
| Autorização / permissão | RF01 | |
| Concorrência | RF04 | |
| Idempotência | n/a | Sem persistência no Épico 1; o `raw_hash` (RF06) é a chave de deduplicação para o Épico 2. |
| Observabilidade | n/a | Logging e métricas ficam para o épico de operação; o Épico 1 não escreve log de evento. |
| Falha de dependência externa | n/a | Não há dependência externa no caminho da requisição. |
| Validação de entrada | RF05 | |
| Limite de volume / rate | RF04 | |

## Fora de escopo

- PostgreSQL, RLS, persistência dos eventos e store de nonce.
- Motor de regras YAML, correlação, alertas.
- Frontend e qualquer endpoint além de `POST /api/v1/ingest`.
- Cadastro de tenant por API e rotação de chave.
- Rate limit compartilhado entre réplicas.

---

# Parte 2 — Desenho (o COMO e o ONDE)

## Visão geral da solução

`create_app(settings)` em `app/main.py` monta o FastAPI com o middleware
de headers e o router de ingestão. A rota lê o corpo em streaming até
524288 bytes, chama `authenticate_request` (`app/core/security.py`), depois
`SlidingWindowRateLimiter.check` (`app/core/rate_limit.py`), valida com
`IngestBatch` (`app/ingestion/schemas.py`) e normaliza com
`normalize_event` (`app/ingestion/normalizer.py`).

## Contratos técnicos (APIs, eventos, schemas)

**Consumes**

- Ambiente: `MSIEM_TENANTS` = JSON `{"<tenant_id>": {"api_key_sha256": "<64 hex>", "hmac_secret": "<str>"}}`;
  `MSIEM_RATE_LIMIT_REQUESTS` (int, padrão 60); `MSIEM_RATE_LIMIT_WINDOW_SECONDS` (float, padrão 60).
- HTTP: `POST /api/v1/ingest`, headers `X-API-Key`, `X-Timestamp` (int, segundos Unix),
  `X-Signature-256` (`sha256=<hex>`), corpo JSON `{"events": [InboundEvent, ...]}`.
- `InboundEvent`: `timestamp` (ISO 8601 com fuso), `source_ip` (IPv4/IPv6), `user` (str 1..256),
  `event_type` (str 1..128), `action` (str 1..128), `severity` (`info|low|medium|high|critical`); campo extra é recusado.

**Produces**

- `app/core/config.py`: `TenantConfig(tenant_id: str, api_key_sha256: str, hmac_secret: bytes)`,
  `Settings(tenants: tuple[TenantConfig, ...], rate_limit_requests: int, rate_limit_window_seconds: float, max_body_bytes: int = 524288, max_batch_events: int = 100, timestamp_tolerance_seconds: int = 300)`,
  `load_settings(env: Mapping[str, str] | None = None) -> Settings`.
- `app/core/security.py`: `hash_api_key(api_key: str) -> str`;
  `compute_signature(secret: bytes, timestamp: str, body: bytes) -> str`;
  `find_tenant(api_key: str | None, tenants) -> TenantConfig | None`;
  `verify_timestamp(timestamp: str | None, now: float, tolerance: int) -> bool`;
  `verify_signature(secret: bytes, timestamp: str, body: bytes, signature_header: str | None) -> bool`;
  `authenticate_request(headers: Mapping[str, str], body: bytes, settings: Settings, now: float | None = None) -> TenantConfig`,
  que levanta `AuthenticationError` (HTTP 401).
- `app/core/rate_limit.py`: `SlidingWindowRateLimiter(max_requests: int, window_seconds: float, clock: Callable[[], float] = time.monotonic)`,
  `.check(tenant_id: str) -> RateLimitDecision(allowed: bool, retry_after: int)`.
- `app/ingestion/schemas.py`: `Severity` (enum), `InboundEvent`, `IngestBatch(events: list[InboundEvent], 1..100)`,
  `NormalizedEvent(timestamp: str, tenant_id: str, source_ip: str, user: str, event_type: str, action: str, severity: Severity, raw_hash: str)`,
  `IngestResponse(accepted: int, events: list[NormalizedEvent])`.
- `app/ingestion/normalizer.py`: `sanitize_text(value: str) -> str`; `compute_raw_hash(raw_event: Mapping[str, Any]) -> str`
  (SHA-256 hex de `json.dumps(raw_event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` em UTF-8);
  `normalize_event(event: InboundEvent, raw_event: Mapping[str, Any], tenant_id: str) -> NormalizedEvent`.
- `app/ingestion/router.py`: `router` (APIRouter, `POST /api/v1/ingest`, 202 com `IngestResponse`).
- `app/main.py`: `create_app(settings: Settings | None = None) -> FastAPI`, `app = create_app()`.

## Tratamento de erro por contrato

| Caso | RF relacionado | Comportamento esperado | Onde é tratado |
|---|---|---|---|
| API key ausente ou desconhecida | RF01 | `AuthenticationError` → 401 | app/core/security.py `authenticate_request`; app/ingestion/router.py |
| Assinatura ausente, malformada ou divergente | RF02 | `AuthenticationError` → 401 | app/core/security.py `verify_signature` |
| Timestamp ausente, inválido ou fora de 300 s | RF03 | `AuthenticationError` → 401 | app/core/security.py `verify_timestamp` |
| Cota do tenant esgotada | RF04 | 429 + `Retry-After` | app/core/rate_limit.py; app/ingestion/router.py |
| Corpo maior que 524288 bytes | RF05 | 413 | app/ingestion/router.py `_read_body_limited` |
| JSON inválido, lote vazio ou com mais de 100 eventos, campo extra | RF05, RF06 | 422 | app/ingestion/router.py; app/ingestion/schemas.py |
| `MSIEM_TENANTS` ausente ou inválido | RF09 | `Settings.tenants` vazio → 401 | app/core/config.py `load_settings` |
| Resposta de erro sem headers de segurança | RF08 | headers aplicados por middleware a toda resposta | app/main.py |

## Estratégia de teste

| RF-ID / contrato | Tipo de teste | Mock? | Arquivo de teste |
|---|---|---|---|
| RF01 | integração HTTP (TestClient): key ausente e key errada → 401 | não | tests/security_harness/test_ingestion_security.py |
| RF02 | integração HTTP: 1 byte alterado no corpo → 401; segredo errado → 401 | não | tests/security_harness/test_ingestion_security.py |
| RF03 | integração HTTP: timestamp 301 s no passado → 401 | não | tests/security_harness/test_ingestion_security.py |
| RF04 | integração HTTP: limite N, requisição N+1 → 429; outro tenant → 202 | não | tests/security_harness/test_ingestion_security.py |
| RF05 | integração HTTP: lote válido → 202; 101 eventos → 422; corpo > 512 KB → 413 | não | tests/security_harness/test_ingestion_security.py |
| RF06 | integração HTTP: chaves exatas do schema, `tenant_id` do tenant, `raw_hash` igual ao recalculado | não | tests/security_harness/test_ingestion_security.py |
| RF07 | integração HTTP: `\r\nFAKE_LOG`, `<script>` e ANSI sanitizados | não | tests/security_harness/test_ingestion_security.py |
| RF08 | integração HTTP: headers em 202 e em 401 | não | tests/security_harness/test_ingestion_security.py |
| RF09 | unidade: `load_settings` com env vazio e JSON inválido → sem tenants → 401 | não | tests/security_harness/test_ingestion_security.py |
| RF10 | a própria suíte, rodada por `pytest` | não | tests/security_harness/test_ingestion_security.py |

## Plano de implementação

1. `app/__init__.py`, `app/core/__init__.py`, `app/ingestion/__init__.py`: pacotes.
2. `app/core/config.py`: `TenantConfig`, `Settings`, `load_settings`.
3. `app/core/security.py`: hash, HMAC, timestamp, `authenticate_request`.
4. `app/core/rate_limit.py`: `SlidingWindowRateLimiter`.
5. `app/ingestion/schemas.py`, `app/ingestion/normalizer.py`, `app/ingestion/router.py`.
6. `app/main.py`: `create_app` e middleware de headers.
7. `tests/security_harness/conftest.py` e `tests/security_harness/test_ingestion_security.py`.
8. `pyproject.toml`: testpaths, pythonpath e config do bandit; `requirements-app.txt` com as dependências fixadas.

## Riscos operacionais e mitigação

- Replay dentro da janela de 300 s: aceito no Épico 1 (ADR-MSIEM-0001); store de nonce no Épico 2.
- Rate limit perdido em restart e não compartilhado entre réplicas: implantar com uma réplica até o Épico 2.
- Desvio de relógio do cliente: tolerância de 300 s; clientes devem usar NTP.

## Autorrevisão antes de status `in_review`

- [x] Todo requisito tem RF-ID próprio e critério de aceite em EARS.
- [x] Todo contrato tem assinatura/schema exato e arquivo/módulo (onde).
- [x] Todo RF tem tratamento de erro mapeado na Parte 2.
- [x] Todo critério de aceite tem teste correspondente na estratégia de teste.
- [x] Nenhum placeholder e nenhum marcador de ambiguidade pendente.
- [x] Nomes de contrato consistentes entre as seções.
- [x] "Fora de escopo" preenchido, não deixado vazio por omissão.
