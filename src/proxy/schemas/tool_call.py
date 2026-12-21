"""Strict Pydantic v2 schemas for the action-boundary proxy."""

import math
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

_MAX_ARGUMENT_DEPTH = 12
_MAX_ARGUMENT_NODES = 512
_MAX_STRING_LENGTH = 4096
_MAX_KEY_LENGTH = 128
_MAX_INTEGER_BITS = 256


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
        pattern=r"^[a-zA-Z0-9_\\-]+$",
        description="Identifier of the downstream tool to invoke.",
    )
    agent_id: str = Field(
        default="default-agent",
        min_length=1,
        max_length=128,
        pattern=r"^[a-zA-Z0-9_.\\-]+$",
        description="Identifier of the calling autonomous agent instance.",
    )
    arguments: dict[str, Any] = Field(
        default_factory=dict,
        max_length=128,
        description="Tool-specific key/value parameters.",
    )

    @field_validator("arguments")
    @classmethod
    def bound_argument_tree(cls, arguments: dict[str, Any]) -> dict[str, Any]:
        """Reject oversized/deep values before policy evaluation or forwarding."""
        node_count = 0

        def visit(value: Any, depth: int) -> None:
            nonlocal node_count
            node_count += 1
            if node_count > _MAX_ARGUMENT_NODES:
                raise ValueError(
                    f"arguments may contain at most {_MAX_ARGUMENT_NODES} values."
                )
            if depth > _MAX_ARGUMENT_DEPTH:
                raise ValueError(
                    f"arguments may be nested at most {_MAX_ARGUMENT_DEPTH} levels."
                )

            if isinstance(value, dict):
                for key, child in value.items():
                    if not isinstance(key, str) or len(key) > _MAX_KEY_LENGTH:
                        raise ValueError(
                            f"argument object keys must be strings of at most "
                            f"{_MAX_KEY_LENGTH} characters."
                        )
                    visit(child, depth + 1)
            elif isinstance(value, list):
                for child in value:
                    visit(child, depth + 1)
            elif isinstance(value, str):
                if len(value) > _MAX_STRING_LENGTH:
                    raise ValueError(
                        f"argument strings may contain at most "
                        f"{_MAX_STRING_LENGTH} characters."
                    )
            elif isinstance(value, float):
                if not math.isfinite(value):
                    raise ValueError("argument numbers must be finite.")
            elif isinstance(value, int) and not isinstance(value, bool):
                if value.bit_length() > _MAX_INTEGER_BITS:
                    raise ValueError("argument integers are too large.")
            elif value is not None and not isinstance(value, bool):
                raise ValueError("arguments must contain JSON-compatible values.")

        visit(arguments, 0)
        return arguments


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
