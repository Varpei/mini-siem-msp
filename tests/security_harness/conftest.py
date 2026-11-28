"""Fixtures da suíte de segurança (SDD-MSIEM-0001, RF10).

Credenciais são geradas em tempo de execução: nenhum literal de segredo no repo.
"""

from __future__ import annotations

import json
import secrets
import time
from dataclasses import dataclass

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings, TenantConfig
from app.core.security import compute_signature, hash_api_key
from app.main import create_app

INGEST_URL = "/api/v1/ingest"


@dataclass(frozen=True)
class TenantCredentials:
    tenant_id: str
    api_key: str
    hmac_secret: bytes

    def config(self) -> TenantConfig:
        return TenantConfig(self.tenant_id, hash_api_key(self.api_key), self.hmac_secret)


def make_credentials(tenant_id: str) -> TenantCredentials:
    return TenantCredentials(tenant_id, secrets.token_urlsafe(32), secrets.token_urlsafe(32).encode())


def valid_event(**overrides) -> dict:
    event = {
        "timestamp": "2026-11-28T12:00:00+00:00",
        "source_ip": "203.0.113.10",
        "user": "alice",
        "event_type": "authentication",
        "action": "login_failed",
        "severity": "medium",
    }
    event.update(overrides)
    return event


def encode(payload) -> bytes:
    return json.dumps(payload).encode("utf-8")


def signed_headers(creds: TenantCredentials, body: bytes, timestamp: int | None = None) -> dict[str, str]:
    ts = str(int(time.time()) if timestamp is None else timestamp)
    return {
        "Content-Type": "application/json",
        "X-API-Key": creds.api_key,
        "X-Timestamp": ts,
        "X-Signature-256": "sha256=" + compute_signature(creds.hmac_secret, ts, body),
    }


@pytest.fixture
def tenant_a() -> TenantCredentials:
    return make_credentials("tenant-a")


@pytest.fixture
def tenant_b() -> TenantCredentials:
    return make_credentials("tenant-b")


@pytest.fixture
def make_client(tenant_a, tenant_b):
    def _make(rate_limit_requests: int = 1000, rate_limit_window_seconds: float = 60.0, tenants=None) -> TestClient:
        configs = tuple(t.config() for t in (tenants if tenants is not None else (tenant_a, tenant_b)))
        settings = Settings(
            tenants=configs,
            rate_limit_requests=rate_limit_requests,
            rate_limit_window_seconds=rate_limit_window_seconds,
        )
        return TestClient(create_app(settings))

    return _make


@pytest.fixture
def client(make_client) -> TestClient:
    return make_client()
