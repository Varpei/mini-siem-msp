"""Schemas da ingestão (SDD-MSIEM-0001, RF05 e RF06).

``InboundEvent`` é o que o cliente envia; ``NormalizedEvent`` é o schema
canônico devolvido. ``tenant_id`` nunca vem do payload: campo extra é recusado.
"""

from __future__ import annotations

from enum import Enum
from ipaddress import IPv4Address, IPv6Address

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from app.core.config import MAX_BATCH_EVENTS


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class InboundEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timestamp: AwareDatetime
    source_ip: IPv4Address | IPv6Address
    user: str = Field(min_length=1, max_length=256)
    event_type: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    severity: Severity


class IngestBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    events: list[InboundEvent] = Field(min_length=1, max_length=MAX_BATCH_EVENTS)


class NormalizedEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timestamp: str
    tenant_id: str
    source_ip: str
    user: str
    event_type: str
    action: str
    severity: Severity
    raw_hash: str


class IngestResponse(BaseModel):
    accepted: int
    events: list[NormalizedEvent]
