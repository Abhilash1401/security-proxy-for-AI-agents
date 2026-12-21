"""Async httpx forwarder for approved tool calls to downstream MCP/tool servers."""

import json
from typing import Any

from fastapi import HTTPException, status
import httpx

from proxy.core.auth import UserContext


class DownstreamForwarder:
    """Forwards policy-approved tool calls over a shared async httpx client."""

    def __init__(self, client: httpx.AsyncClient) -> None:
        """Initialize forwarder with a managed httpx.AsyncClient."""
        self._client = client

    async def forward_tool_call(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        user: UserContext,
    ) -> Any:
        """Send an approved tool call to the downstream tool server."""
        headers = {
            "X-Delegated-User": user.user_id,
            "X-Delegated-Role": user.role,
        }
        try:
            response = await self._client.post(
                f"/v1/tools/{tool_name}",
                json={"arguments": arguments},
                headers=headers,
            )
        except httpx.TimeoutException as exc:
            raise HTTPException(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                detail="Downstream tool server timed out.",
            ) from exc
        except httpx.RequestError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Failed to reach downstream tool server.",
            ) from exc

        if 400 <= response.status_code < 500:
            try:
                body = response.json()
            except (json.JSONDecodeError, ValueError):
                body = {}
            detail = body.get("detail") if isinstance(body, dict) else None
            if not isinstance(detail, str):
                detail = (
                    f"Downstream tool server rejected the request "
                    f"with HTTP {response.status_code}."
                )
            raise HTTPException(
                status_code=response.status_code,
                detail=detail[:1000],
            )
        if not 200 <= response.status_code < 300:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Downstream tool server failed to process the request.",
            )

        try:
            return response.json()
        except (json.JSONDecodeError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Downstream tool server returned invalid JSON.",
            ) from exc
