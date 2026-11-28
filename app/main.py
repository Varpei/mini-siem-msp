"""Montagem da aplicação (SDD-MSIEM-0001, RF08).

O middleware aplica os headers de segurança a toda resposta, inclusive às de
erro geradas pelo próprio framework (404, 405) e pela rota (401, 413, 422, 429).
"""

from __future__ import annotations

from fastapi import FastAPI, Request

from app.core.config import Settings, load_settings
from app.core.rate_limit import SlidingWindowRateLimiter
from app.ingestion.router import router as ingestion_router

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = load_settings() if settings is None else settings
    app = FastAPI(title="mini-siem-msp", version="0.1.0")
    app.state.settings = settings
    app.state.rate_limiter = SlidingWindowRateLimiter(settings.rate_limit_requests, settings.rate_limit_window_seconds)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers[name] = value
        return response

    app.include_router(ingestion_router)
    return app


app = create_app()
