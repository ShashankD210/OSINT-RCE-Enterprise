import time
import uuid

import structlog
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import settings

logger = structlog.get_logger()


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        request_id = str(uuid.uuid4())
        request.state.request_id = request_id

        start_time = time.time()

        logger.info(
            "Request started",
            request_id=request_id,
            method=request.method,
            path=request.url.path,
            query_params=dict(request.query_params),
            client_ip=request.client.host if request.client else None,
        )

        response = await call_next(request)

        process_time = time.time() - start_time

        logger.info(
            "Request completed",
            request_id=request_id,
            method=request.method,
            path=request.url.path,
            status_code=response.status_code,
            process_time_ms=round(process_time * 1000, 2),
        )

        response.headers["X-Request-ID"] = request_id
        response.headers["X-Process-Time"] = str(round(process_time * 1000, 2))

        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)

        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers[
            "Permissions-Policy"
        ] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"

        return response


class RedisRateLimitMiddleware(BaseHTTPMiddleware):
    """Distributed rate limiting using Redis"""

    def __init__(self, app, requests: int = 100, window: int = 60):
        super().__init__(app)
        self.requests = requests
        self.window = window
        self._redis = None

    async def _get_redis(self):
        if self._redis is None:
            try:
                from app.core.redis_client import get_redis

                self._redis = await get_redis()
            except Exception:
                self._redis = False  # Mark as unavailable
        return self._redis if self._redis is not False else None

    async def dispatch(self, request: Request, call_next):
        # Skip rate limiting for health checks
        if request.url.path in ["/health", "/ready", "/metrics"]:
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        key = f"rate_limit:{client_ip}:{request.url.path}"

        try:
            redis_client = await self._get_redis()
            if redis_client is None:
                # Redis not available - FAIL CLOSED if configured
                if settings.RATE_LIMIT_FAIL_CLOSED:
                    logger.error("Rate limit: Redis unavailable, failing closed")
                    return Response(
                        content='{"error": "Rate limit service unavailable", "retry_after": 60}',
                        status_code=503,
                        media_type="application/json",
                        headers={"Retry-After": "60"},
                    )
                # Fail open - allow request if Redis is unavailable (dev only)
                logger.warning("Rate limit: Redis unavailable, failing open (dev mode)")
                return await call_next(request)

            current_time = time.time()

            # Use Redis sorted set for sliding window
            pipe = redis_client.pipeline()
            pipe.zremrangebyscore(key, 0, current_time - self.window)
            pipe.zcard(key)
            pipe.zadd(key, {str(current_time): current_time})
            pipe.expire(key, self.window)
            results = await pipe.execute()

            request_count = results[1]

            if request_count >= self.requests:
                # Get oldest request to calculate retry-after
                oldest = await redis_client.zrange(key, 0, 0, withscores=True)
                if oldest:
                    retry_after = int(oldest[0][1] + self.window - current_time) + 1
                else:
                    retry_after = self.window

                return Response(
                    content='{"error": "Rate limit exceeded", "retry_after": '
                    + str(retry_after)
                    + "}",
                    status_code=429,
                    media_type="application/json",
                    headers={"Retry-After": str(retry_after)},
                )

        except Exception as e:
            logger.warning("Rate limit check failed", error=str(e))
            if settings.RATE_LIMIT_FAIL_CLOSED:
                logger.error("Rate limit: Exception occurred, failing closed")
                return Response(
                    content='{"error": "Rate limit service error", "retry_after": 60}',
                    status_code=503,
                    media_type="application/json",
                    headers={"Retry-After": "60"},
                )
            # Fail open - allow request if Redis is unavailable (dev only)
            logger.warning("Rate limit: Exception occurred, failing open (dev mode)")

        return await call_next(request)


class AuditLogMiddleware(BaseHTTPMiddleware):
    """Automatically log mutating operations to audit log"""

    MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
    AUDIT_PATHS = ["/api/v1/"]

    async def dispatch(self, request: Request, call_next):
        should_audit = request.method in self.MUTATING_METHODS and any(
            request.url.path.startswith(path) for path in self.AUDIT_PATHS
        )

        # Skip audit for certain paths
        if any(
            request.url.path.startswith(path)
            for path in ["/api/v1/auth/", "/health", "/ready", "/metrics"]
        ):
            should_audit = False

        response = await call_next(request)

        if should_audit and hasattr(request.state, "user"):
            try:
                from sqlalchemy import insert

                from app.main import async_session_maker
                from app.models.audit_log import AuditLog

                async with async_session_maker() as db:
                    await db.execute(
                        insert(AuditLog).values(
                            organization_id=request.state.user.organization_id,
                            user_id=request.state.user.id,
                            action=f"{request.method} {request.url.path}",
                            resource_type=self._extract_resource_type(request.url.path),
                            resource_id=self._extract_resource_id(request.url.path),
                            ip_address=request.client.host if request.client else None,
                            user_agent=request.headers.get("user-agent"),
                            success=200 <= response.status_code < 400,
                        )
                    )
                    await db.commit()
            except Exception as e:
                logger.warning("Failed to write audit log", error=str(e))

        return response

    def _extract_resource_type(self, path: str) -> str:
        parts = path.strip("/").split("/")
        if len(parts) >= 3 and parts[0] == "api" and parts[1] == "v1":
            return parts[2].rstrip("s")  # assets -> asset
        return "unknown"

    def _extract_resource_id(self, path: str) -> str:
        parts = path.strip("/").split("/")
        # Check for UUID in path
        import re

        uuid_pattern = re.compile(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
        )
        for part in parts:
            if uuid_pattern.match(part):
                return part
        return None


def setup_middleware(app) -> None:
    app.add_middleware(RequestLoggingMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)

    if settings.RATE_LIMIT_ENABLED:
        app.add_middleware(
            RedisRateLimitMiddleware,
            requests=settings.RATE_LIMIT_REQUESTS,
            window=settings.RATE_LIMIT_WINDOW,
        )

    # Audit logging (enable in production)
    if settings.ENVIRONMENT == "production":
        app.add_middleware(AuditLogMiddleware)
