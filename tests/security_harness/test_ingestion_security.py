"""Suíte de segurança da ingestão (SDD-MSIEM-0001, RF10; SPEC-MSIEM-0001, estratégia de teste)."""

from __future__ import annotations

import hashlib
import json
import time

import pytest

from app.core.config import load_settings
from app.core.security import hash_api_key
from app.main import create_app
from tests.security_harness.conftest import INGEST_URL, encode, signed_headers, valid_event

CANONICAL_FIELDS = {"timestamp", "tenant_id", "source_ip", "user", "event_type", "action", "severity", "raw_hash"}
SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "cache-control": "no-store",
}


def _post(client, creds, payload=None, body: bytes | None = None, timestamp: int | None = None):
    body = encode(payload) if body is None else body
    return client.post(INGEST_URL, content=body, headers=signed_headers(creds, body, timestamp))


def _assert_security_headers(response):
    for name, value in SECURITY_HEADERS.items():
        assert response.headers.get(name) == value, name


# --- RF05, RF06, RF08: ingestão válida assinada --------------------------------


def test_valid_signed_ingestion_returns_202_with_canonical_schema(client, tenant_a):
    raw = valid_event()
    response = _post(client, tenant_a, {"events": [raw]})

    assert response.status_code == 202
    body = response.json()
    assert body["accepted"] == 1
    event = body["events"][0]
    assert set(event) == CANONICAL_FIELDS
    assert event["tenant_id"] == "tenant-a"
    assert event["source_ip"] == "203.0.113.10"
    assert event["severity"] == "medium"
    assert event["timestamp"] == "2026-11-28T12:00:00+00:00"
    expected_hash = hashlib.sha256(
        json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    assert event["raw_hash"] == expected_hash
    _assert_security_headers(response)


def test_valid_signed_batch_of_100_events_is_accepted(client, tenant_a):
    response = _post(client, tenant_a, {"events": [valid_event(user=f"u{i}") for i in range(100)]})
    assert response.status_code == 202
    assert response.json()["accepted"] == 100


def test_valid_signed_tenant_id_in_payload_is_rejected(client, tenant_a):
    response = _post(client, tenant_a, {"events": [valid_event(tenant_id="tenant-b")]})
    assert response.status_code == 422


# --- RF03: anti-replay ----------------------------------------------------------


def test_replay_with_expired_timestamp_returns_401(client, tenant_a):
    expired = int(time.time()) - 301
    response = _post(client, tenant_a, {"events": [valid_event()]}, timestamp=expired)
    assert response.status_code == 401
    assert response.json() == {"detail": "unauthorized"}
    _assert_security_headers(response)


def test_replay_with_future_timestamp_returns_401(client, tenant_a):
    response = _post(client, tenant_a, {"events": [valid_event()]}, timestamp=int(time.time()) + 301)
    assert response.status_code == 401


def test_replay_timestamp_within_window_is_accepted(client, tenant_a):
    response = _post(client, tenant_a, {"events": [valid_event()]}, timestamp=int(time.time()) - 290)
    assert response.status_code == 202


def test_replay_swapping_timestamp_breaks_signature(client, tenant_a):
    body = encode({"events": [valid_event()]})
    headers = signed_headers(tenant_a, body, int(time.time()) - 10)
    headers["X-Timestamp"] = str(int(time.time()))
    assert client.post(INGEST_URL, content=body, headers=headers).status_code == 401


@pytest.mark.parametrize("bad", ["", "abc", "1.5", "-10", "1e9"])
def test_replay_malformed_timestamp_returns_401(client, tenant_a, bad):
    body = encode({"events": [valid_event()]})
    headers = signed_headers(tenant_a, body)
    headers["X-Timestamp"] = bad
    assert client.post(INGEST_URL, content=body, headers=headers).status_code == 401


# --- RF02: integridade ----------------------------------------------------------


def test_tamper_one_byte_in_payload_returns_401(client, tenant_a):
    body = encode({"events": [valid_event(severity="critical")]})
    headers = signed_headers(tenant_a, body)
    tampered = body.replace(b"critical", b"criticaL", 1)
    assert len(tampered) == len(body) and tampered != body
    response = client.post(INGEST_URL, content=tampered, headers=headers)
    assert response.status_code == 401
    _assert_security_headers(response)


def test_tamper_signature_with_other_tenant_secret_returns_401(client, tenant_a, tenant_b):
    body = encode({"events": [valid_event()]})
    headers = signed_headers(tenant_b, body)
    headers["X-API-Key"] = tenant_a.api_key
    assert client.post(INGEST_URL, content=body, headers=headers).status_code == 401


@pytest.mark.parametrize("bad", [None, "", "deadbeef", "sha1=" + "0" * 64, "sha256=" + "z" * 64])
def test_tamper_missing_or_malformed_signature_returns_401(client, tenant_a, bad):
    body = encode({"events": [valid_event()]})
    headers = signed_headers(tenant_a, body)
    if bad is None:
        del headers["X-Signature-256"]
    else:
        headers["X-Signature-256"] = bad
    assert client.post(INGEST_URL, content=body, headers=headers).status_code == 401


# --- RF01, RF09: API key e configuração -----------------------------------------


def test_api_key_missing_returns_401(client, tenant_a):
    body = encode({"events": [valid_event()]})
    headers = signed_headers(tenant_a, body)
    del headers["X-API-Key"]
    assert client.post(INGEST_URL, content=body, headers=headers).status_code == 401


def test_api_key_wrong_returns_401(client, tenant_a):
    body = encode({"events": [valid_event()]})
    headers = signed_headers(tenant_a, body)
    headers["X-API-Key"] = tenant_a.api_key + "x"
    assert client.post(INGEST_URL, content=body, headers=headers).status_code == 401


def test_api_key_hash_itself_is_not_accepted_as_key(client, tenant_a):
    body = encode({"events": [valid_event()]})
    headers = signed_headers(tenant_a, body)
    headers["X-API-Key"] = hash_api_key(tenant_a.api_key)
    assert client.post(INGEST_URL, content=body, headers=headers).status_code == 401


@pytest.mark.parametrize(
    "env", [{}, {"MSIEM_TENANTS": "not-json"}, {"MSIEM_TENANTS": '{"t": {"api_key_sha256": "x"}}'}]
)
def test_no_tenants_configured_fails_closed(tenant_a, env):
    from fastapi.testclient import TestClient

    settings = load_settings(env)
    assert settings.tenants == ()
    client = TestClient(create_app(settings))
    assert _post(client, tenant_a, {"events": [valid_event()]}).status_code == 401


def test_no_tenants_env_loads_valid_tenant(tenant_a):
    env = {
        "MSIEM_TENANTS": json.dumps(
            {
                "tenant-a": {
                    "api_key_sha256": hash_api_key(tenant_a.api_key),
                    "hmac_secret": tenant_a.hmac_secret.decode(),
                }
            }
        ),
        "MSIEM_RATE_LIMIT_REQUESTS": "7",
        "MSIEM_RATE_LIMIT_WINDOW_SECONDS": "30",
    }
    settings = load_settings(env)
    assert [t.tenant_id for t in settings.tenants] == ["tenant-a"]
    assert settings.rate_limit_requests == 7
    assert settings.rate_limit_window_seconds == 30.0


# --- RF07: Log Injection --------------------------------------------------------


def test_injection_crlf_fake_log_is_neutralized(client, tenant_a):
    raw = valid_event(user="alice\r\nFAKE_LOG 2026-11-28 admin login success", action="login\nFAKE_LOG")
    response = _post(client, tenant_a, {"events": [raw]})

    assert response.status_code == 202
    event = response.json()["events"][0]
    for field in ("user", "event_type", "action"):
        assert "\r" not in event[field] and "\n" not in event[field]
    assert event["user"] == "alice\\r\\nFAKE_LOG 2026-11-28 admin login success"
    assert event["action"] == "login\\nFAKE_LOG"


def test_injection_script_tag_is_escaped(client, tenant_a):
    raw = valid_event(user="<script>alert('x')</script>", event_type='"><img src=x onerror=alert(1)>')
    response = _post(client, tenant_a, {"events": [raw]})

    assert response.status_code == 202
    event = response.json()["events"][0]
    assert "<script>" not in event["user"] and "<" not in event["user"] and ">" not in event["user"]
    assert event["user"] == "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;"
    assert "<" not in event["event_type"] and '"' not in event["event_type"]


def test_injection_ansi_and_control_chars_are_removed(client, tenant_a):
    raw = valid_event(user="\x1b[2K\x1b[1Aroot\x1b]0;pwned\x07\x00\x08" + chr(0x202E), action="del\x9b31mete")
    response = _post(client, tenant_a, {"events": [raw]})

    assert response.status_code == 202
    event = response.json()["events"][0]
    assert event["user"] == "root"
    assert event["action"] == "delete"


def test_injection_raw_hash_preserves_original_evidence(client, tenant_a):
    raw = valid_event(user="alice\r\nFAKE_LOG")
    event = _post(client, tenant_a, {"events": [raw]}).json()["events"][0]
    original = json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert event["raw_hash"] == hashlib.sha256(original).hexdigest()


# --- RF04: Log Flooding ---------------------------------------------------------


def test_flood_exceeding_rate_limit_returns_429(make_client, tenant_a, tenant_b):
    client = make_client(rate_limit_requests=5, rate_limit_window_seconds=60)
    payload = {"events": [valid_event()]}

    statuses = [_post(client, tenant_a, payload).status_code for _ in range(5)]
    assert statuses == [202] * 5

    blocked = _post(client, tenant_a, payload)
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1
    _assert_security_headers(blocked)

    assert _post(client, tenant_b, payload).status_code == 202


def test_flood_unauthenticated_requests_do_not_consume_quota(make_client, tenant_a):
    client = make_client(rate_limit_requests=2, rate_limit_window_seconds=60)
    payload = {"events": [valid_event()]}
    for _ in range(5):
        _post(client, tenant_a, payload, timestamp=int(time.time()) - 1000)
    assert _post(client, tenant_a, payload).status_code == 202


def test_flood_sliding_window_releases_after_window():
    from app.core.rate_limit import SlidingWindowRateLimiter

    now = [1000.0]
    limiter = SlidingWindowRateLimiter(2, 10.0, clock=lambda: now[0])
    assert limiter.check("t").allowed and limiter.check("t").allowed
    decision = limiter.check("t")
    assert not decision.allowed and decision.retry_after == 10
    now[0] += 10.01
    assert limiter.check("t").allowed


# --- RF05: limites de lote e de corpo -------------------------------------------


def test_batch_over_100_events_returns_422(client, tenant_a):
    response = _post(client, tenant_a, {"events": [valid_event() for _ in range(101)]})
    assert response.status_code == 422


def test_batch_empty_returns_422(client, tenant_a):
    assert _post(client, tenant_a, {"events": []}).status_code == 422


@pytest.mark.parametrize(
    "event",
    [
        valid_event(source_ip="999.1.1.1"),
        valid_event(severity="apocalyptic"),
        valid_event(timestamp="2026-11-28T12:00:00"),
        valid_event(user=""),
        valid_event(user="a" * 257),
    ],
)
def test_batch_invalid_event_returns_422(client, tenant_a, event):
    assert _post(client, tenant_a, {"events": [event]}).status_code == 422


def test_batch_invalid_json_returns_422(client, tenant_a):
    assert _post(client, tenant_a, body=b"{not json").status_code == 422


def test_body_over_512kb_returns_413(client, tenant_a):
    body = b'{"events": [], "pad": "' + b"a" * (512 * 1024) + b'"}'
    response = _post(client, tenant_a, body=body)
    assert response.status_code == 413
    _assert_security_headers(response)


def test_body_chunked_without_content_length_over_512kb_returns_413(client, tenant_a):
    body = b'{"events": [], "pad": "' + b"a" * (512 * 1024) + b'"}'
    headers = signed_headers(tenant_a, body)

    def chunks():
        for i in range(0, len(body), 64 * 1024):
            yield body[i : i + 64 * 1024]

    response = client.post(INGEST_URL, content=chunks(), headers=headers)
    assert "content-length" not in {k.lower() for k in response.request.headers}
    assert response.status_code == 413


def test_body_exactly_512kb_is_not_rejected_by_size(client, tenant_a):
    prefix, suffix = b'{"events": [], "pad": "', b'"}'
    body = prefix + b"a" * (512 * 1024 - len(prefix) - len(suffix)) + suffix
    assert len(body) == 512 * 1024
    assert _post(client, tenant_a, body=body).status_code == 422
