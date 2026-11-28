"""Autenticação da ingestão (SDD-MSIEM-0001, RF01 a RF03; ADR-MSIEM-0001).

- ``X-API-Key``: comparada pelo SHA-256, nunca em texto claro, com
  ``hmac.compare_digest`` contra todos os tenants (sem saída antecipada).
- ``X-Signature-256``: ``sha256=<hex>`` de HMAC-SHA256(segredo, "<ts>." + corpo bruto).
- ``X-Timestamp``: segundos Unix inteiros, no máximo 300 s de diferença.

Toda falha levanta ``AuthenticationError`` com a mesma mensagem genérica.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from collections.abc import Iterable, Mapping

from app.core.config import Settings, TenantConfig

SIGNATURE_PREFIX = "sha256="
_TIMESTAMP = re.compile(r"^[0-9]{1,12}$")
_SIGNATURE_HEX = re.compile(r"^[0-9a-f]{64}$")


class AuthenticationError(Exception):
    """Requisição não autenticada; vira HTTP 401 sem detalhe do motivo."""

    status_code = 401
    detail = "unauthorized"


def hash_api_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def compute_signature(secret: bytes, timestamp: str, body: bytes) -> str:
    message = timestamp.encode("ascii") + b"." + body
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def find_tenant(api_key: str | None, tenants: Iterable[TenantConfig]) -> TenantConfig | None:
    if not api_key:
        return None
    candidate = hash_api_key(api_key).encode("ascii")
    match = None
    for tenant in tenants:
        # Percorre todos os tenants para não vazar, por tempo, a posição do casamento.
        if hmac.compare_digest(candidate, tenant.api_key_sha256.encode("ascii")):
            match = tenant
    return match


def verify_timestamp(timestamp: str | None, now: float, tolerance: int) -> bool:
    if not timestamp or not _TIMESTAMP.match(timestamp):
        return False
    return abs(now - int(timestamp)) <= tolerance


def verify_signature(secret: bytes, timestamp: str, body: bytes, signature_header: str | None) -> bool:
    if not signature_header or not signature_header.startswith(SIGNATURE_PREFIX):
        return False
    received = signature_header[len(SIGNATURE_PREFIX) :].lower()
    if not _SIGNATURE_HEX.match(received):
        return False
    expected = compute_signature(secret, timestamp, body)
    return hmac.compare_digest(expected.encode("ascii"), received.encode("ascii"))


def authenticate_request(
    headers: Mapping[str, str],
    body: bytes,
    settings: Settings,
    now: float | None = None,
) -> TenantConfig:
    now = time.time() if now is None else now
    tenant = find_tenant(headers.get("x-api-key"), settings.tenants)
    if tenant is None:
        raise AuthenticationError()
    timestamp = headers.get("x-timestamp")
    if timestamp is None or not verify_timestamp(timestamp, now, settings.timestamp_tolerance_seconds):
        raise AuthenticationError()
    if not verify_signature(tenant.hmac_secret, timestamp, body, headers.get("x-signature-256")):
        raise AuthenticationError()
    return tenant
