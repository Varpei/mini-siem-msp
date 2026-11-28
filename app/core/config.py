"""Configuração lida só de variáveis de ambiente (SDD-MSIEM-0001, RF09).

Nenhuma credencial vive no código. Formato de ``MSIEM_TENANTS``::

    {"<tenant_id>": {"api_key_sha256": "<64 hex>", "hmac_secret": "<segredo>"}}

Qualquer tenant malformado invalida a configuração inteira e o serviço opera
sem tenants: toda ingestão responde 401 (falha fechada).
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field

DEFAULT_RATE_LIMIT_REQUESTS = 60
DEFAULT_RATE_LIMIT_WINDOW_SECONDS = 60.0
MAX_BODY_BYTES = 512 * 1024
MAX_BATCH_EVENTS = 100
TIMESTAMP_TOLERANCE_SECONDS = 300

_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_TENANT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


@dataclass(frozen=True)
class TenantConfig:
    tenant_id: str
    api_key_sha256: str
    hmac_secret: bytes = field(repr=False)


@dataclass(frozen=True)
class Settings:
    tenants: tuple[TenantConfig, ...]
    rate_limit_requests: int = DEFAULT_RATE_LIMIT_REQUESTS
    rate_limit_window_seconds: float = DEFAULT_RATE_LIMIT_WINDOW_SECONDS
    max_body_bytes: int = MAX_BODY_BYTES
    max_batch_events: int = MAX_BATCH_EVENTS
    timestamp_tolerance_seconds: int = TIMESTAMP_TOLERANCE_SECONDS


def _parse_tenants(raw: str | None) -> tuple[TenantConfig, ...]:
    if not raw:
        return ()
    try:
        data = json.loads(raw)
    except ValueError:
        return ()
    if not isinstance(data, dict):
        return ()
    tenants = []
    for tenant_id, cfg in data.items():
        if not isinstance(tenant_id, str) or not _TENANT_ID.match(tenant_id) or not isinstance(cfg, dict):
            return ()
        key_hash = cfg.get("api_key_sha256")
        secret = cfg.get("hmac_secret")
        if not isinstance(key_hash, str) or not _SHA256_HEX.match(key_hash.lower()):
            return ()
        if not isinstance(secret, str) or len(secret) < 16:
            return ()
        tenants.append(TenantConfig(tenant_id, key_hash.lower(), secret.encode("utf-8")))
    return tuple(tenants)


def _positive_int(raw: str | None, default: int) -> int:
    try:
        value = int(raw) if raw is not None else default
    except ValueError:
        return default
    return value if value > 0 else default


def _positive_float(raw: str | None, default: float) -> float:
    try:
        value = float(raw) if raw is not None else default
    except ValueError:
        return default
    return value if value > 0 else default


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    env = os.environ if env is None else env
    return Settings(
        tenants=_parse_tenants(env.get("MSIEM_TENANTS")),
        rate_limit_requests=_positive_int(env.get("MSIEM_RATE_LIMIT_REQUESTS"), DEFAULT_RATE_LIMIT_REQUESTS),
        rate_limit_window_seconds=_positive_float(
            env.get("MSIEM_RATE_LIMIT_WINDOW_SECONDS"), DEFAULT_RATE_LIMIT_WINDOW_SECONDS
        ),
    )
