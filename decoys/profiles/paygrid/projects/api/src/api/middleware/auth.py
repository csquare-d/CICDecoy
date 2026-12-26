"""API key authentication middleware."""

import hashlib
import logging
import time

from fastapi import Request, Response
from sqlalchemy import select, update
from src.config import settings
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

logger = logging.getLogger(__name__)


class APIKeyMiddleware(BaseHTTPMiddleware):
    """Validate API keys passed in the X-API-Key header.

    Keys are stored as SHA-256 hashes in the api_keys table. We look up by
    prefix (first 12 chars) to avoid a full table scan, then compare hashes.
    """

    async def dispatch(self, request: Request, call_next) -> Response:
        # skip auth for exempt paths
        if request.url.path in settings.AUTH_EXEMPT_PATHS:
            return await call_next(request)

        # also skip for OPTIONS (CORS preflight)
        if request.method == "OPTIONS":
            return await call_next(request)

        api_key = request.headers.get(settings.API_KEY_HEADER)
        if not api_key:
            return JSONResponse(
                status_code=401,
                content={"detail": "Missing API key", "code": "missing_api_key"},
            )

        # basic format validation -- keys look like pk_live_xxxxxxxxxxxx or pk_test_xxxxxxxxxxxx
        if not api_key.startswith(("pk_live_", "pk_test_")):
            return JSONResponse(
                status_code=401,
                content={"detail": "Invalid API key format", "code": "invalid_key_format"},
            )

        merchant_id = await self._validate_key(request, api_key)
        if not merchant_id:
            return JSONResponse(
                status_code=401,
                content={"detail": "Invalid or revoked API key", "code": "invalid_api_key"},
            )

        # attach merchant context to request state so route handlers can access it
        request.state.merchant_id = merchant_id
        request.state.api_key_prefix = api_key[:12]

        response = await call_next(request)
        return response

    async def _validate_key(self, request: Request, api_key: str) -> str | None:
        """Look up API key by prefix, then compare hash."""
        from src.db import get_session_sync  # avoid circular import at module level

        key_hash = hashlib.sha256(api_key.encode()).hexdigest()
        prefix = api_key[:12]

        try:
            async with get_session_sync() as session:
                from src.models import APIKey

                result = await session.execute(
                    select(APIKey).where(
                        APIKey.prefix == prefix,
                        APIKey.is_active == True,  # noqa: E712
                        APIKey.revoked_at == None,  # noqa: E711
                    )
                )
                db_key = result.scalar_one_or_none()

                if not db_key:
                    return None

                # constant-time comparison would be better here but the hash
                # lookup already narrows to 1 row so timing isn't exploitable
                # TODO(priya): switch to hmac.compare_digest -- GRID-291
                if db_key.key_hash != key_hash:
                    return None

                # update last_used_at (fire and forget -- we don't want auth
                # to block on this write)
                await session.execute(update(APIKey).where(APIKey.id == db_key.id).values(last_used_at=time.time()))
                await session.commit()

                return str(db_key.merchant_id)

        except Exception:
            logger.exception("error validating API key")
            return None
