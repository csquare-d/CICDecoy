"""PayGrid API - main application entry point."""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from src.api.middleware.auth import APIKeyMiddleware
from src.api.middleware.request_id import RequestIDMiddleware
from src.api.routes import health, merchants, payments, settlements, webhooks
from src.config import settings
from src.db import engine, sessionmanager

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application startup and shutdown."""
    sessionmanager.init(engine)
    logger.info("PayGrid API starting up", extra={"environment": settings.ENVIRONMENT})
    yield
    await sessionmanager.close()
    logger.info("PayGrid API shutting down")


app = FastAPI(
    title="PayGrid API",
    version="0.14.2",
    docs_url="/docs" if settings.ENVIRONMENT != "production" else None,
    redoc_url=None,
    lifespan=lifespan,
)

# -- Middleware (order matters - outermost first) --
app.add_middleware(RequestIDMiddleware)
app.add_middleware(APIKeyMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
if settings.ENVIRONMENT == "production":
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["api.paygrid.dev"])

# -- Routers --
app.include_router(health.router, tags=["health"])
app.include_router(payments.router, prefix="/v1/payments", tags=["payments"])
app.include_router(merchants.router, prefix="/v1/merchants", tags=["merchants"])
app.include_router(webhooks.router, prefix="/v1/webhooks", tags=["webhooks"])
app.include_router(settlements.router, prefix="/v1/settlements", tags=["settlements"])


# TODO(jchen): move this to a proper opentelemetry setup once we migrate off
# the datadog agent. tracked in GRID-412
@app.middleware("http")
async def log_requests(request, call_next):
    import time

    start = time.perf_counter()
    response = await call_next(request)
    elapsed = time.perf_counter() - start
    logger.info(
        "request completed",
        extra={
            "method": request.method,
            "path": request.url.path,
            "status": response.status_code,
            "duration_ms": round(elapsed * 1000, 2),
        },
    )
    return response
