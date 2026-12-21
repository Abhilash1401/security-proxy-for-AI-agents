"""FastAPI application entrypoint with managed clients and request controls."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import time
import uuid

from fastapi import FastAPI, Request, Response
import httpx

from proxy.api.routes import router
from proxy.config import get_settings
from proxy.core.audit import AuditChain
from proxy.core.middleware import RequestSecurityMiddleware
from proxy.services.policy_engine import PolicyEngine


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Manage PolicyEngine and shared async httpx client lifecycle."""
    settings = get_settings()
    app.state.policy_engine = PolicyEngine(settings.policy_path)
    app.state.audit_chain = AuditChain(settings.audit_hmac_key, settings.audit_database_path)
    app.state.http_client = httpx.AsyncClient(
        base_url=settings.downstream_tool_url,
        timeout=settings.forward_timeout_seconds,
    )
    try:
        yield
    finally:
        await app.state.http_client.aclose()


app = FastAPI(
    title="Agent Guard Proxy",
    version="0.1.0",
    description="AI Agent Runtime Action-Boundary Security Proxy",
    lifespan=lifespan,
)


@app.middleware("http")
async def process_time_middleware(request: Request, call_next) -> Response:
    """Attach request ID and processing-time headers to every HTTP response."""
    request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
    request.state.request_id = request_id
    start_time = time.perf_counter()
    response = await call_next(request)
    elapsed_ms = (time.perf_counter() - start_time) * 1000.0
    response.headers["X-Process-Time-Ms"] = f"{elapsed_ms:.3f}"
    response.headers["X-Request-ID"] = request_id
    return response


app.add_middleware(RequestSecurityMiddleware)
app.include_router(router)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000, reload=False)
