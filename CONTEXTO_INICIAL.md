# CONTEXTO_INICIAL — mini-siem-msp

Mini-SIEM multi-tenant para PMEs e MSPs, sob governança DTF-VARPEI
(framework de documentação e rastreabilidade 2.8.0, em `_framework/`).

- **Código do projeto (`PROJECT_CODE`):** `MSIEM`
- **Central (decisões):** `docs/MSIEM/` (RFC, ADR, SPEC + `registry.yaml`)
- **SDD (lida pela IA ao implementar):** `docs/sdd/SDD-MSIEM-*.md`
- **Código:** `app/` · **Testes de segurança:** `tests/security_harness/`
- `docs/03-spec/` é só um ponteiro para `docs/MSIEM/03-spec/`.

## Roadmap de épicos

| Épico | Escopo | Situação |
|---|---|---|
| 1 | Ingestão segura `POST /api/v1/ingest` (Issues 1.1 a 1.4) | implementado, aguardando auditoria e aprovação |
| 2 | PostgreSQL com RLS por tenant + motor de regras YAML | bloqueado até a auditoria do Épico 1 |

---

## Log de Execução — Épico 1 (2026-11-28)

### Governança

| Documento | Status | Observação |
|---|---|---|
| [RFC-MSIEM-0001](docs/MSIEM/01-rfc/RFC-MSIEM-0001.md) | in_review | Gate RFC→ADR: `requires_adr: true` (novo_padrao_arquitetural, troca_tecnologia_vendor, trade_off_tecnico_relevante) |
| [ADR-MSIEM-0001](docs/MSIEM/02-adr/ADR-MSIEM-0001.md) | in_review | FastAPI; API key por SHA-256; HMAC-SHA256 de `ts.` + corpo; janela de 300 s; rate limit em memória |
| [SPEC-MSIEM-0001](docs/MSIEM/03-spec/SPEC-MSIEM-0001.md) | in_review | sizing `large`, RF01 a RF10 em EARS |
| [SDD-MSIEM-0001](docs/sdd/SDD-MSIEM-0001.md) | in_review | compilada da SPEC e do ADR (`source_docs`) |

**Desvio registrado:** o owner autorizou explicitamente, nesta sessão,
fazer os documentos e o código juntos antes da review humana da SPEC.
Nenhum `approved_by` foi forjado. Por isso `check_source_docs.py` continua
acusando SPEC e ADR em `in_review`, e esse é o estado real. A SDD só vai a
`approved` (policy) depois que a SPEC for aprovada na PR, e só vai a
`implemented` depois do `verify-sdd` numa sessão separada.

**Branch:** `claude/tender-planck-8a78we`. A convenção do framework pede
`sdd/SDD-MSIEM-0001`, mas o ambiente desta sessão só permite push nessa
branch. A ida para main é por PR.

### Entregas por Issue

| Issue | Entrega | Arquivos |
|---|---|---|
| 1.1 | Estrutura de diretórios + config por env (falha fechada) | `app/core/`, `app/ingestion/`, `tests/security_harness/`, `docs/03-spec/`, `app/core/config.py` |
| 1.2 | `X-API-Key` por SHA-256 + `compare_digest`; `X-Signature-256` (HMAC-SHA256 de `"<ts>." + corpo bruto`); anti-replay ±300 s → 401 genérico | `app/core/security.py` |
| 1.3 | Rate limit em janela deslizante por `tenant_id` (`MSIEM_RATE_LIMIT_REQUESTS`, `MSIEM_RATE_LIMIT_WINDOW_SECONDS`) → 429 + `Retry-After` | `app/core/rate_limit.py` |
| 1.4 | `POST /api/v1/ingest` (1 a 100 eventos, corpo ≤ 512 KB lido em streaming → 413), schema canônico, sanitização, `raw_hash`, headers de segurança | `app/ingestion/{schemas,normalizer,router}.py`, `app/main.py` |

### Decisões de segurança relevantes para a auditoria

1. **Ordem por requisição:** 413 (tamanho) → 401 (auth) → 429 (rate) → 422 (schema) → 202. Corpo grande é cortado antes de calcular o HMAC. Requisição não autenticada não consome a cota do tenant.
2. **O tenant nunca vem do payload:** `tenant_id` sai da API key autenticada. Evento com campo extra (inclusive `tenant_id`) é 422 (`extra="forbid"`).
3. **Assinatura amarra o timestamp:** trocar `X-Timestamp` invalida o HMAC.
4. **Erros genéricos:** toda falha de auth devolve `{"detail":"unauthorized"}`, e erro de schema não ecoa o input.
5. **Sanitização (RF07):** remove ANSI (CSI/OSC/Fe, inclusive CSI de 8 bits), `\r`/`\n` viram `\\r`/`\\n` literais, remove C0/DEL/C1, U+2028/2029 e controles bidi, e escapa HTML. `raw_hash` é o SHA-256 do JSON canônico **original**, então a evidência continua verificável.
6. **Segredos:** `MSIEM_TENANTS` (JSON em env) guarda `api_key_sha256` e `hmac_secret`. O segredo HMAC é simétrico e existe em claro no servidor; a API key, não. Os testes geram credenciais com `secrets.token_urlsafe`.
7. **Limites conhecidos (ADR-MSIEM-0001):** replay dentro da janela de 300 s ainda é possível (falta um store de nonce, previsto para o Épico 2 com PostgreSQL). O rate limit não é compartilhado entre réplicas.

### Comandos rodados nesta sessão e saída real

```
$ python3 -m pytest tests/security_harness -v
... 44 passed in 0.26s
  (inclui: test_valid_signed_ingestion_returns_202_with_canonical_schema,
   test_replay_with_expired_timestamp_returns_401,
   test_tamper_one_byte_in_payload_returns_401,
   test_injection_crlf_fake_log_is_neutralized,
   test_injection_script_tag_is_escaped,
   test_flood_exceeding_rate_limit_returns_429)

$ python3 -m pytest -q                 # suíte inteira (framework + app)
604 passed in 96.58s (0:01:36)

$ ruff check .
All checks passed!
$ ruff format --check app tests
14 files already formatted

$ bandit -c pyproject.toml -r app
Test results:
	No issues identified.
	Total lines of code: 369
	Total lines skipped (#nosec): 0

$ bandit -r tests -s B101              # testes; B101 = assert do pytest
Test results:
	No issues identified.

$ python3 _framework/scripts/framework_check.py --auto
✅ Todas as verificações do framework passaram.
```

**Sensor de discriminação** (cada controle desligado num espaço temporário e restaurado em seguida; a suíte tem que falhar):

```
KILLED: timestamp check off: 3 failed, 41 passed
KILLED: signature check off: 3 failed, 41 passed
KILLED: api key any: 2 failed, 42 passed
KILLED: no crlf escape: 1 failed, 43 passed
KILLED: no html escape: 1 failed, 43 passed
KILLED: no ansi: 1 failed, 43 passed
KILLED: no rate limit: 2 failed, 42 passed
KILLED: no body limit: 1 failed, 43 passed
KILLED: headers off: 5 failed, 39 passed
KILLED: tenant from payload ok: 1 failed, 43 passed
```

### Apontamentos corrigidos durante a execução

- **Mutação sobrevivente:** o corte do corpo em streaming não era testado, porque o check de `Content-Length` barrava antes. Adicionei `test_body_chunked_without_content_length_over_512kb_returns_413`.
- **ruff E501 e format:** 3 linhas longas e 4 arquivos fora do formato. Corrigido com `ruff format`.
- **bandit B613 (trojan source):** o `ruff format` converteu o escape `‮` do teste num caractere bidi literal. Troquei por `chr(0x202E)`.

### Pendências

- [ ] Review humana e aprovação de RFC, ADR e SPEC na PR (com `review_approval.py`)
- [ ] SDD-MSIEM-0001 → `approved` (policy), depois da SPEC aprovada
- [ ] `verify-sdd` em sessão separada → `implemented`
- [ ] Dependências da aplicação em `requirements-app.txt` (fastapi 0.165.0, httpx 0.29.0, pydantic 2.13.5, bandit 1.9.4)

---

## PROMPT PARA O GEMINI

```
Você é auditor AppSec sênior do projeto mini-siem-msp (Mini-SIEM multi-tenant
para PMEs/MSPs, governança DTF-VARPEI). Audite o Épico 1 na branch
claude/tender-planck-8a78we do repositório Varpei/mini-siem-msp e decida se
o Épico 2 (PostgreSQL com RLS + motor de regras YAML) pode ser liberado.

Leia, nesta ordem:
1. docs/MSIEM/01-rfc/RFC-MSIEM-0001.md, docs/MSIEM/02-adr/ADR-MSIEM-0001.md,
   docs/MSIEM/03-spec/SPEC-MSIEM-0001.md (RF01–RF10 em EARS) e
   docs/sdd/SDD-MSIEM-0001.md.
2. app/core/config.py, app/core/security.py, app/core/rate_limit.py,
   app/ingestion/schemas.py, app/ingestion/normalizer.py,
   app/ingestion/router.py, app/main.py.
3. tests/security_harness/conftest.py e test_ingestion_security.py.
4. CONTEXTO_INICIAL.md (log de execução e saídas reais).

Verifique e responda com evidência (arquivo:linha) para cada item:
A. Autenticação: a X-API-Key é comparada só via SHA-256 + hmac.compare_digest,
   sem curto-circuito por tenant? Existe algum caminho em que o tenant_id
   venha do payload?
B. Assinatura: o HMAC-SHA256 cobre "<X-Timestamp>." + corpo bruto exato, sem
   reserialização? A comparação é em tempo constante? Um header malformado
   pode causar exceção não tratada (500)?
C. Anti-replay: o limite de ±300 s está correto nas duas direções? Formatos
   como "1e9", "-10", "+5", " 5" ou dígitos Unicode passam?
D. Rate limit: a janela deslizante está correta e thread-safe? Requisição
   não autenticada consome a cota? Há crescimento de memória sem limite
   (um tenant_id por chave de dict: só tenants autenticados entram)?
E. Limites: o corpo de 512 KB é aplicado também sem Content-Length (chunked)
   e antes do HMAC? O lote de 100 eventos é aplicado?
F. Log Injection: a sanitização cobre CR/LF, ANSI (CSI/OSC/8 bits), C0/C1,
   U+2028/2029, bidi e HTML? O raw_hash usa o evento original? A ordem
   sanitização → escape HTML está correta?
G. Headers: nosniff, DENY e no-store saem em TODAS as respostas (202, 401,
   413, 422, 429, 404)?
H. Restrições: zero credenciais hardcoded, zero shell=True, zero eval/exec.
   Rode: pytest tests/security_harness -v ; ruff check . ;
   bandit -c pyproject.toml -r app ; bandit -r tests -s B101 ;
   python3 _framework/scripts/framework_check.py --auto
I. Governança: RFC/ADR/SPEC/SDD estão em in_review sem approved_by forjado.
   Confirme que o desvio (código antes da review da SPEC) está registrado.
J. Riscos aceitos no ADR-MSIEM-0001 (replay dentro de 300 s sem store de
   nonce; rate limit não distribuído): concorda em adiá-los para o Épico 2?
   Proponha requisitos concretos para eles na SPEC do Épico 2.

Formato da resposta:
- Tabela A–J: Aprovado / Aprovado com ressalva / Reprovado + evidência.
- Achados ordenados por severidade (Crítico/Alto/Médio/Baixo), cada um com
  arquivo:linha, cenário de exploração e correção proposta.
- Veredito final: "ÉPICO 2 LIBERADO" ou "ÉPICO 2 BLOQUEADO", com a lista
  mínima do que precisa ser corrigido antes.
- Insumos para o Épico 2: requisitos de RLS por tenant_id (SET LOCAL
  app.tenant_id, políticas por tabela, usuário de app sem BYPASSRLS),
  deduplicação por raw_hash, store de nonce anti-replay e sandbox do motor
  YAML (yaml.safe_load, sem eval, limites de complexidade das regras).
```
