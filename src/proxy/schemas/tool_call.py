"""Strict Pydantic v2 schemas for the action-boundary proxy."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ToolCallRequest(BaseModel):
    """Inbound tool execution request from an autonomous agent.

    Security note: `extra="forbid"` rejects any injected or spoofed fields
    such as `role`, `user_id`, or `is_admin` in the JSON payload body.
    """

    model_config = ConfigDict(extra="forbid", strict=True)

    tool_name: str = Field(
        ...,
        min_length=1,
        max_length=128,
        pattern=r"^[a-zA-Z0-9_\-]+$",
        description="Identifier of the downstream tool to invoke.",
    )
    agent_id: str = Field(
        default="default-agent",
        min_length=1,
        max_length=128,
        pattern=r"^[a-zA-Z0-9_.\-]+$",
        description="Identifier of the calling autonomous agent instance.",
    )
    arguments: dict[str, Any] = Field(
        default_factory=dict,
        description="Tool-specific key/value parameters.",
    )


class ProxyResponse(BaseModel):
    """Standardized response envelope returned by the security proxy."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["allowed", "blocked"]
    tool_name: str
    user_id: str
    role: str
    agent_id: str
    verdict_reason: str
    latency_ms: float
    result: Any = None
