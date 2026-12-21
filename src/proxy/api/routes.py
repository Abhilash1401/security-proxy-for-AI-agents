"""FastAPI routes for /health and /v1/proxy/execute."""

import logging
import time
from typing import Annotated

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
    Security,
    status,
)
from fastapi.security import HTTPAuthorizationCredentials

from proxy.config import Settings, get_settings
from proxy.core.audit import log_audit_event
from proxy.core.auth import UserContext, bearer_scheme, get_current_user
from proxy.schemas.tool_call import ProxyResponse, ToolCallRequest
from proxy.services.forwarder import DownstreamForwarder
from proxy.services.policy_engine import PolicyEngine

router = APIRouter()
_logger = logging.getLogger(__name__)


@router.get("/health", tags=["system"])
async def health_check(request: Request) -> dict[str, object]:
    """Return proxy health and loaded policy metadata."""
    engine: PolicyEngine = request.app.state.policy_engine
    return {
        "status": "ok",
        "policy_loaded": True,
        "rules_count": engine.rules_count,
    }


@router.post("/v1/proxy/execute", response_model=ProxyResponse, tags=["proxy"])
async def execute_tool_call(
    payload: ToolCallRequest,
    request: Request,
    credentials: Annotated[
        HTTPAuthorizationCredentials | None, Security(bearer_scheme)
    ],
    settings: Annotated[Settings, Depends(get_settings)],
) -> ProxyResponse:
    """Authenticate, evaluate deterministic security policy, audit, and forward."""
    user = get_current_user(credentials, settings)
    eval_start = time.perf_counter()
    engine: PolicyEngine = request.app.state.policy_engine
    request_id: str | None = getattr(request.state, "request_id", None)
    try:
        decision = engine.evaluate(
            role=user.role,
            tool_name=payload.tool_name,
            arguments=payload.arguments,
        )
    except Exception:
        policy_latency_ms = (time.perf_counter() - eval_start) * 1000.0
        _logger.exception("Policy evaluation failed; denying tool call.")
        log_audit_event(
            request.app.state.audit_chain,
            user_id=user.user_id,
            role=user.role,
            agent_id=payload.agent_id,
            tool_name=payload.tool_name,
            verdict="DENY",
            reason="Policy evaluation failed; request denied.",
            latency_ms=policy_latency_ms,
            request_id=request_id,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "status": "blocked",
                "tool_name": payload.tool_name,
                "user_id": user.user_id,
                "role": user.role,
                "agent_id": payload.agent_id,
                "verdict_reason": "Policy evaluation failed; request denied.",
                "latency_ms": round(policy_latency_ms, 3),
            },
        ) from None
    policy_latency_ms = (time.perf_counter() - eval_start) * 1000.0

    if not decision.allowed:
        log_audit_event(
            request.app.state.audit_chain,
            user_id=user.user_id,
            role=user.role,
            agent_id=payload.agent_id,
            tool_name=payload.tool_name,
            verdict="DENY",
            reason=decision.reason,
            latency_ms=policy_latency_ms,
            request_id=request_id,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "status": "blocked",
                "tool_name": payload.tool_name,
                "user_id": user.user_id,
                "role": user.role,
                "agent_id": payload.agent_id,
                "verdict_reason": decision.reason,
                "latency_ms": round(policy_latency_ms, 3),
            },
        )

    # Persist the authorization decision before invoking an external side effect.
    # If the audit store is unavailable, the downstream action must not run.
    log_audit_event(
        request.app.state.audit_chain,
        user_id=user.user_id,
        role=user.role,
        agent_id=payload.agent_id,
        tool_name=payload.tool_name,
        verdict="ALLOW",
        reason=decision.reason,
        latency_ms=policy_latency_ms,
        request_id=request_id,
    )

    forwarder = DownstreamForwarder(request.app.state.http_client)
    try:
        downstream_result = await forwarder.forward_tool_call(
            tool_name=payload.tool_name,
            arguments=payload.arguments,
            user=user,
        )
    except HTTPException as exc:
        total_latency_ms = (time.perf_counter() - eval_start) * 1000.0
        log_audit_event(
            request.app.state.audit_chain,
            user_id=user.user_id,
            role=user.role,
            agent_id=payload.agent_id,
            tool_name=payload.tool_name,
            verdict="ERROR",
            reason=str(exc.detail),
            latency_ms=total_latency_ms,
            request_id=request_id,
        )
        raise

    total_latency_ms = (time.perf_counter() - eval_start) * 1000.0

    return ProxyResponse(
        status="allowed",
        tool_name=payload.tool_name,
        user_id=user.user_id,
        role=user.role,
        agent_id=payload.agent_id,
        verdict_reason=decision.reason,
        latency_ms=round(total_latency_ms, 3),
        result=downstream_result,
    )
