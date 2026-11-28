"""Rota ``POST /api/v1/ingest`` (SDD-MSIEM-0001, RF05).

Ordem, da checagem mais barata à mais cara:
corpo limitado (413) → autenticação (401) → rate limit (429) → JSON e schema (422) → normalização (202).
O corpo é lido em streaming e cortado no limite, para não alocar corpo gigante
nem calcular HMAC sobre ele.
"""

from __future__ import annotations

import json

from fastapi import APIRouter, Request, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from app.core.config import Settings
from app.core.rate_limit import SlidingWindowRateLimiter
from app.core.security import AuthenticationError, authenticate_request
from app.ingestion.normalizer import normalize_event
from app.ingestion.schemas import IngestBatch, IngestResponse

router = APIRouter(prefix="/api/v1")


class BodyTooLargeError(Exception):
    pass


async def _read_body_limited(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None:
        if not declared.isdigit():
            raise BodyTooLargeError()
        if int(declared) > limit:
            raise BodyTooLargeError()
    chunks = bytearray()
    async for chunk in request.stream():
        chunks.extend(chunk)
        if len(chunks) > limit:
            raise BodyTooLargeError()
    return bytes(chunks)


def _error(status_code: int, detail: str, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"detail": detail}, headers=headers)


@router.post(
    "/ingest",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=IngestResponse,
    responses={401: {}, 413: {}, 422: {}, 429: {}},
)
async def ingest(request: Request):
    settings: Settings = request.app.state.settings
    limiter: SlidingWindowRateLimiter = request.app.state.rate_limiter

    try:
        body = await _read_body_limited(request, settings.max_body_bytes)
    except BodyTooLargeError:
        return _error(status.HTTP_413_CONTENT_TOO_LARGE, "payload too large")

    try:
        tenant = authenticate_request(request.headers, body, settings)
    except AuthenticationError as exc:
        return _error(exc.status_code, exc.detail)

    decision = limiter.check(tenant.tenant_id)
    if not decision.allowed:
        return _error(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "rate limit exceeded",
            headers={"Retry-After": str(decision.retry_after)},
        )

    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return _error(status.HTTP_422_UNPROCESSABLE_CONTENT, "invalid json")
    try:
        batch = IngestBatch.model_validate(payload)
    except ValidationError:
        return _error(status.HTTP_422_UNPROCESSABLE_CONTENT, "invalid batch")

    events = [
        normalize_event(event, raw, tenant.tenant_id)
        for event, raw in zip(batch.events, payload["events"], strict=True)
    ]
    response = IngestResponse(accepted=len(events), events=events)
    return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content=response.model_dump(mode="json"))
