"""Default-deny YAML policy engine with bounded-time regular-expression matching."""

from dataclasses import dataclass, field
import math
from pathlib import Path
import regex as re
from typing import Any

import yaml

_MAX_PATTERN_LENGTH = 256
_MAX_PATTERNS_PER_RULE = 64
_REGEX_MATCH_TIMEOUT_SECONDS = 0.02


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Result of evaluating a tool call against compiled security policies."""

    allowed: bool
    reason: str


@dataclass(frozen=True, slots=True)
class _CompiledToolRule:
    """Pre-compiled constraints for a single (role, tool_name) allow rule."""

    min_numeric_limits: dict[str, float] = field(default_factory=dict)
    max_numeric_limits: dict[str, float] = field(default_factory=dict)
    blocked_patterns: tuple[re.Pattern, ...] = ()
    required_patterns: dict[str, re.Pattern] = field(default_factory=dict)


class PolicyEngine:
    """Loads YAML policies and evaluates tool calls with default-deny semantics."""

    def __init__(self, policy_path: Path) -> None:
        self.policy_path = Path(policy_path)
        self._global_blocked: tuple[re.Pattern, ...] = ()
        self._role_rules: dict[str, dict[str, _CompiledToolRule]] = {}
        self.reload()

    @property
    def rules_count(self) -> int:
        return sum(len(tools) for tools in self._role_rules.values())

    @staticmethod
    def _compile_pattern(pattern: str, description: str) -> re.Pattern:
        if len(pattern) > _MAX_PATTERN_LENGTH:
            raise ValueError(
                f"Policy regex '{description}' exceeds {_MAX_PATTERN_LENGTH} characters."
            )
        try:
            return re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"Invalid policy regex '{description}': {exc}") from exc

    def reload(self) -> None:
        raw_text = self.policy_path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text) or {}
        if not isinstance(data, dict):
            raise ValueError("Policy document must contain a YAML mapping.")

        global_patterns = self._compile_patterns(
            data.get("global_blocked_patterns", []), "global_blocked_patterns"
        )
        role_rules: dict[str, dict[str, _CompiledToolRule]] = {}

        roles_data = data.get("roles", {})
        if not isinstance(roles_data, dict):
            raise ValueError("Policy 'roles' must be a YAML mapping.")
        for role_name, role_cfg in roles_data.items():
            if not isinstance(role_cfg, dict):
                raise ValueError(f"Policy for role '{role_name}' must be a mapping.")
            allowed_tools_cfg = role_cfg.get("allowed_tools") or {}
            if not isinstance(allowed_tools_cfg, dict):
                raise ValueError(
                    f"Policy 'allowed_tools' for role '{role_name}' must be a mapping."
                )
            compiled_tools: dict[str, _CompiledToolRule] = {}

            for tool_name, rule_cfg in allowed_tools_cfg.items():
                if rule_cfg is None:
                    cfg = {}
                elif isinstance(rule_cfg, dict):
                    cfg = rule_cfg
                else:
                    raise ValueError(
                        f"Policy rule for '{role_name}.{tool_name}' must be a mapping."
                    )
                min_limits = {
                    str(k): self._finite_limit(v, role_name, tool_name, k)
                    for k, v in self._limits_mapping(
                        cfg.get("min_numeric_limits"), role_name, tool_name
                    ).items()
                }
                max_limits = {
                    str(k): self._finite_limit(v, role_name, tool_name, k)
                    for k, v in self._limits_mapping(
                        cfg.get("max_numeric_limits"), role_name, tool_name
                    ).items()
                }
                for key in min_limits.keys() & max_limits.keys():
                    if min_limits[key] > max_limits[key]:
                        raise ValueError(
                            f"Minimum limit exceeds maximum for '{role_name}.{tool_name}.{key}'."
                        )

                patterns = tuple(self._compile_patterns(
                    cfg.get("blocked_patterns", []),
                    f"{role_name}.{tool_name}.blocked_patterns",
                ))
                required_cfg = cfg.get("required_patterns", {})
                if not isinstance(required_cfg, dict) or not all(
                    isinstance(key, str) and isinstance(pattern, str)
                    for key, pattern in required_cfg.items()
                ):
                    raise ValueError(
                        f"Policy '{role_name}.{tool_name}.required_patterns' "
                        "must map argument names to regex strings."
                    )
                if len(required_cfg) > _MAX_PATTERNS_PER_RULE:
                    raise ValueError("A tool rule may define at most 64 required patterns.")
                required_patterns = {
                    key: self._compile_pattern(pattern, f"{role_name}.{tool_name}.{key}")
                    for key, pattern in required_cfg.items()
                }
                compiled_tools[str(tool_name)] = _CompiledToolRule(
                    min_numeric_limits=min_limits,
                    max_numeric_limits=max_limits,
                    blocked_patterns=patterns,
                    required_patterns=required_patterns,
                )

            role_rules[str(role_name)] = compiled_tools

        self._global_blocked = tuple(global_patterns)
        self._role_rules = role_rules

    @classmethod
    def _compile_patterns(cls, patterns: Any, description: str) -> list[re.Pattern]:
        if not isinstance(patterns, list) or not all(
            isinstance(pattern, str) for pattern in patterns
        ):
            raise ValueError(f"Policy '{description}' must be a list of strings.")
        if len(patterns) > _MAX_PATTERNS_PER_RULE:
            raise ValueError(f"Policy '{description}' may contain at most 64 patterns.")
        return [
            cls._compile_pattern(pattern, f"{description}[{index}]")
            for index, pattern in enumerate(patterns)
        ]

    @staticmethod
    def _limits_mapping(limits: Any, role_name: str, tool_name: str) -> dict[Any, Any]:
        if limits is None:
            return {}
        if not isinstance(limits, dict):
            raise ValueError(f"Numeric limits for '{role_name}.{tool_name}' must be a mapping.")
        return limits

    @staticmethod
    def _finite_limit(value: Any, role_name: str, tool_name: str, key: Any) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"Numeric limit for '{role_name}.{tool_name}.{key}' must be finite.")
        numeric_value = float(value)
        if not math.isfinite(numeric_value):
            raise ValueError(f"Numeric limit for '{role_name}.{tool_name}.{key}' must be finite.")
        return numeric_value

    def evaluate(self, *, role: str, tool_name: str, arguments: dict[str, Any]) -> PolicyDecision:
        role_tools = self._role_rules.get(role)
        if role_tools is None:
            return PolicyDecision(False, f"Default-deny: role '{role}' has no policy permissions.")
        rule = role_tools.get(tool_name)
        if rule is None:
            return PolicyDecision(False, f"Default-deny: tool '{tool_name}' is not permitted for role '{role}'.")

        required_decision = self._check_required_patterns(rule, arguments)
        if required_decision is not None:
            return required_decision
        numeric_decision = self._check_numeric_limits(rule, arguments)
        if numeric_decision is not None:
            return numeric_decision
        pattern_decision = self._check_blocked_patterns(
            self._global_blocked + rule.blocked_patterns, arguments
        )
        if pattern_decision is not None:
            return pattern_decision
        return PolicyDecision(True, f"Allowed by policy for role '{role}' on tool '{tool_name}'.")

    @staticmethod
    def _check_required_patterns(
        rule: _CompiledToolRule, arguments: dict[str, Any]
    ) -> PolicyDecision | None:
        for key, pattern in rule.required_patterns.items():
            value = arguments.get(key)
            if not isinstance(value, str):
                return PolicyDecision(False, f"Parameter '{key}' does not match an allowed format.")
            try:
                matched = pattern.search(value, timeout=_REGEX_MATCH_TIMEOUT_SECONDS)
            except TimeoutError:
                return PolicyDecision(False, "Policy regex evaluation timed out; request denied.")
            if matched is None:
                return PolicyDecision(False, f"Parameter '{key}' does not match an allowed format.")
        return None

    @staticmethod
    def _check_numeric_limits(rule: _CompiledToolRule, arguments: dict[str, Any]) -> PolicyDecision | None:
        checked_keys = set(rule.min_numeric_limits) | set(rule.max_numeric_limits)
        for key in checked_keys:
            if key not in arguments:
                return PolicyDecision(False, f"Required numeric parameter '{key}' is missing.")
            value = arguments[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return PolicyDecision(False, f"Parameter '{key}' must be a finite number.")
            numeric_val = float(value)
            if not math.isfinite(numeric_val):
                return PolicyDecision(False, f"Parameter '{key}' must be a finite number.")
            max_limit = rule.max_numeric_limits.get(key)
            if max_limit is not None and numeric_val > max_limit:
                return PolicyDecision(False, f"Parameter '{key}' value {numeric_val} exceeds maximum allowed limit {max_limit}.")
            min_limit = rule.min_numeric_limits.get(key)
            if min_limit is not None and numeric_val < min_limit:
                return PolicyDecision(False, f"Parameter '{key}' value {numeric_val} is below minimum allowed limit {min_limit}.")
        return None

    @classmethod
    def _check_blocked_patterns(
        cls, patterns: tuple[re.Pattern, ...], value: Any, path: str = "arguments"
    ) -> PolicyDecision | None:
        if isinstance(value, str):
            for pattern in patterns:
                try:
                    matched = pattern.search(value, timeout=_REGEX_MATCH_TIMEOUT_SECONDS)
                except TimeoutError:
                    return PolicyDecision(False, "Policy regex evaluation timed out; request denied.")
                if matched:
                    return PolicyDecision(False, f"Parameter '{path}' matched blocked security pattern.")
            return None
        if isinstance(value, dict):
            for key, child in value.items():
                key_decision = cls._check_blocked_patterns(patterns, str(key), f"{path}.{key}")
                if key_decision is not None:
                    return key_decision
                decision = cls._check_blocked_patterns(patterns, child, f"{path}.{key}")
                if decision is not None:
                    return decision
        elif isinstance(value, list):
            for index, child in enumerate(value):
                decision = cls._check_blocked_patterns(patterns, child, f"{path}[{index}]")
                if decision is not None:
                    return decision
        return None
