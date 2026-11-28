"""Normalização para o schema canônico (SDD-MSIEM-0001, RF06 e RF07).

``sanitize_text`` neutraliza Log Injection em quatro passos, nesta ordem:

1. remove sequências de escape ANSI (CSI, OSC e ESC de dois bytes, inclusive o CSI de 8 bits);
2. troca ``\\r`` e ``\\n`` pelas sequências literais ``\\\\r`` e ``\\\\n`` (o evento continua legível,
   mas não quebra linha em log nenhum);
3. remove os demais caracteres de controle (C0 inclusive TAB, DEL, C1, separadores de linha Unicode e
   controles bidirecionais);
4. escapa ``<``, ``>``, ``&``, ``"`` e ``'`` como entidades HTML.

``raw_hash`` é o SHA-256 do JSON canônico do evento como recebido, antes da
sanitização, para que a evidência original continue verificável.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from collections.abc import Mapping
from datetime import timezone
from typing import Any

from app.ingestion.schemas import InboundEvent, NormalizedEvent

_ANSI_ESCAPE = re.compile(
    r"""
    (?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]          # CSI: ESC [ ... final, ou CSI de 8 bits
    | (?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?  # OSC: até BEL ou ST
    | \x1b[@-_]                               # ESC de dois bytes (Fe)
    """,
    re.VERBOSE,
)
_CONTROL = re.compile("[\x00-\x09\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def sanitize_text(value: str) -> str:
    value = _ANSI_ESCAPE.sub("", value)
    value = value.replace("\r", "\\r").replace("\n", "\\n")
    value = _CONTROL.sub("", value)
    return html.escape(value, quote=True)


def compute_raw_hash(raw_event: Mapping[str, Any]) -> str:
    canonical = json.dumps(raw_event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def normalize_event(event: InboundEvent, raw_event: Mapping[str, Any], tenant_id: str) -> NormalizedEvent:
    return NormalizedEvent(
        timestamp=event.timestamp.astimezone(timezone.utc).isoformat(),
        tenant_id=tenant_id,
        source_ip=str(event.source_ip),
        user=sanitize_text(event.user),
        event_type=sanitize_text(event.event_type),
        action=sanitize_text(event.action),
        severity=event.severity,
        raw_hash=compute_raw_hash(raw_event),
    )
