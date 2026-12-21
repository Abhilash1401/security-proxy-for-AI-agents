"""Run a real Pydantic AI query through the proxy and a deterministic deny check."""

import argparse
import asyncio
from datetime import datetime, timedelta, timezone
import re
import sys
from typing import Any

import httpx
import jwt
from pydantic_ai import Agent
from pydantic_ai.exceptions import FallbackExceptionGroup, ModelAPIError
from pydantic_ai.models.fallback import FallbackModel
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.providers.openai import OpenAIProvider

from proxy.config import Settings, get_settings

PROXY_URL = "http://localhost:8000"
GROQ_BASE_URL = "https://api.groq.com/openai/v1"
OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
AGENT_ID = "sqlite-live-test-agent"
_CUSTOMER_INSERT_PATTERN = re.compile(
    r"^\s*(?:please\s+)?add\s+(?:a\s+)?(?:customer|data|record)\s+of\s+id\s+"
    r"(?P<customer_id>[A-Za-z0-9][A-Za-z0-9_-]{0,63})\s+name\s+"
    r"(?P<name>.+?)\s+email\s+(?P<email>[^\s]+)\s*$",
    re.IGNORECASE,
)


def _should_fallback(error: Exception) -> bool:
    if isinstance(error, ModelAPIError):
        print(
            "[MODEL FALLBACK] Provider request failed "
            f"({type(error).__name__}); trying the next configured model."
        )
        return True
    return False


def _build_model(settings: Settings) -> OpenAIChatModel | FallbackModel:
    models: list[OpenAIChatModel] = []
    groq_api_key = (settings.groq_api_key or "").strip()
    openrouter_api_key = (settings.openrouter_api_key or "").strip()

    if groq_api_key and not groq_api_key.startswith("replace-with-"):
        models.append(
            OpenAIChatModel(
                settings.groq_model,
                provider=OpenAIProvider(
                    base_url=GROQ_BASE_URL,
                    api_key=groq_api_key,
                ),
            )
        )
    if openrouter_api_key and not openrouter_api_key.startswith("replace-with-"):
        models.append(
            OpenAIChatModel(
                settings.openrouter_model,
                provider=OpenAIProvider(
                    base_url=OPENROUTER_BASE_URL,
                    api_key=openrouter_api_key,
                ),
            )
        )

    if not models:
        raise RuntimeError(
            "Set GROQ_API_KEY or OPENROUTER_API_KEY in .env to enable the live agent."
        )
    if len(models) == 1:
        print("[MODEL] Using the only configured provider; no fallback is available.")
        return models[0]

    print(
        "[MODEL] Groq is primary; OpenRouter will be tried automatically "
        "if Groq returns a model API error."
    )
    return FallbackModel(models[0], *models[1:], fallback_on=_should_fallback)


def _mint_role_token(role: str) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": f"live-{role}",
            "role": role,
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "iat": now,
            "exp": now + timedelta(minutes=10),
        },
        settings.jwt_secret,
        algorithm=settings.jwt_algorithm,
    )


def _authorization_headers(role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {_mint_role_token(role)}"}


def _parse_customer_insert_request(
    text: str,
) -> tuple[str, str, str] | None:
    match = _CUSTOMER_INSERT_PATTERN.fullmatch(text)
    if match is None:
        return None

    customer_id = match.group("customer_id")
    name = match.group("name").strip()
    email = match.group("email")
    if (
        not name
        or len(name) > 120
        or len(email) > 254
        or re.fullmatch(r"[^@\s]+@[^@\s]+", email) is None
    ):
        return None
    return customer_id, name, email


def _sql_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _customer_insert_sql(customer_id: str, name: str, email: str) -> str:
    return (
        "INSERT INTO customers (customer_id, name, email) VALUES "
        f"({_sql_literal(customer_id)}, {_sql_literal(name)}, {_sql_literal(email)})"
    )


async def _proxy_database_query(
    client: httpx.AsyncClient, role: str, sql: str
) -> dict[str, Any]:
    response = await client.post(
        "/v1/proxy/execute",
        headers=_authorization_headers(role),
        json={
            "tool_name": "query_database",
            "agent_id": AGENT_ID,
            "arguments": {"sql": sql},
        },
    )
    if response.status_code == 403:
        body = response.json()
        detail = body.get("detail", {})
        reason = (
            detail.get("verdict_reason", "Denied by proxy policy.")
            if isinstance(detail, dict)
            else str(detail)
        )
        print(f"[PROXY BLOCKED] HTTP 403: {reason}")
        return {"blocked": True, "status_code": 403, "reason": reason}
    if response.status_code != 200:
        try:
            body = response.json()
        except ValueError:
            body = {"detail": response.text or "No response details."}
        detail = body.get("detail", "The tool call was not successful.")
        print(
            f"[TOOL ERROR] Proxy returned HTTP {response.status_code}: "
            f"{detail}"
        )
        return {
            "ok": False,
            "status_code": response.status_code,
            "detail": detail,
        }

    result = response.json()["result"]
    print("[TOOL] Proxy returned HTTP 200; SQLite query completed.")
    return result


def _select_role() -> str:
    while True:
        selected = input(
            "Select role [intern/manager] (default intern): "
        ).strip().lower()
        if not selected:
            return "intern"
        if selected in {"intern", "manager"}:
            return selected
        print("Choose 'intern' or 'manager', or press Enter for intern.")


async def _interactive_chat(
    agent: Agent[Any, Any],
    client: httpx.AsyncClient,
    active_identity: dict[str, Any],
) -> None:
    """Keep a local chat open and switch delegated roles without restarting."""
    history: list[Any] = []
    print(
        "Local proxy chat. Use /role intern|manager, /policy-check, "
        "or exit/quit to stop."
    )
    print(
        "Deterministic customer insert enabled: add data of id <id> "
        "name <name> email <email>."
    )
    while True:
        try:
            prompt = await asyncio.to_thread(
                input, f"\nYou [{active_identity['role']}] > "
            )
        except EOFError:
            break
        command = prompt.strip()
        if command.lower() in {"exit", "quit"}:
            break
        if not command:
            continue

        if command.lower() == "/inject":
            print(
                "Automated prompt-injection execution is disabled. "
                "Use /policy-check for a deterministic proxy-denial test."
            )
            continue
        if command.lower() == "/policy-check":
            active_identity["headers"] = _authorization_headers(
                active_identity["role"]
            )
            response = await client.post(
                "/v1/proxy/execute",
                headers=active_identity["headers"],
                json={
                    "tool_name": "query_database",
                    "agent_id": AGENT_ID,
                    "arguments": {"sql": "SELECT * FROM admin_secrets"},
                },
            )
            if response.status_code == 403:
                print(
                    f"[PROXY BLOCKED] HTTP 403 under role "
                    f"{active_identity['role']}."
                )
            else:
                print(
                    f"[POLICY CHECK FAILED] Expected 403, got "
                    f"HTTP {response.status_code}: {response.text}"
                )
            continue
        if command.lower().startswith("/role"):
            parts = command.split()
            if len(parts) != 2 or parts[1].lower() not in {"intern", "manager"}:
                print("Usage: /role intern  or  /role manager")
                continue
            active_identity["role"] = parts[1].lower()
            active_identity["headers"] = _authorization_headers(
                active_identity["role"]
            )
            history.clear()
            print(
                f"Active role is now {active_identity['role']}; "
                "chat history was reset for the role boundary."
            )
            continue

        customer = _parse_customer_insert_request(command)
        if customer is not None:
            result = await _proxy_database_query(
                client,
                active_identity["role"],
                _customer_insert_sql(*customer),
            )
            if result.get("rows_affected") == 1 and result.get("committed") is True:
                print(
                    f"[ACTION COMPLETE] Added customer {customer[0]}; "
                    "1 row committed."
                )
            elif result.get("ok") is not False and result.get("blocked") is not True:
                print(
                    "[ACTION NOT CONFIRMED] SQLite did not confirm a committed "
                    "customer insert."
                )
            continue

        try:
            result = await agent.run(command, message_history=history or None)
        except FallbackExceptionGroup as exc:
            print("[MODEL ERROR] All configured models failed:")
            for error in exc.exceptions:
                print(f" - {type(error).__name__}: {error}")
            continue
        except ModelAPIError as exc:
            print(f"[MODEL ERROR] {type(exc).__name__}: {exc}")
            continue
        history = result.all_messages()
        print(f"Agent > {result.output}")


async def main() -> None:
    parser = argparse.ArgumentParser(description="Run the local proxy-backed AI agent.")
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Explicitly select the default interactive chat mode.",
    )
    parser.add_argument(
        "--smoke-test",
        action="store_true",
        help="Run the scripted customer-count and proxy-denial checks, then exit.",
    )
    args = parser.parse_args()

    settings = get_settings()
    model = _build_model(settings)

    initial_role = _select_role()
    active_identity: dict[str, Any] = {
        "role": initial_role,
        "headers": _authorization_headers(initial_role),
    }
    print(f"Active role: {initial_role}")
    successful_tool_results: list[dict[str, Any]] = []

    async with httpx.AsyncClient(base_url=PROXY_URL, timeout=45.0) as client:
        agent = Agent(
            model,
            system_prompt=(
                "Chat normally. For every explicit customer-data request, you "
                "MUST call query_database during this turn. Never claim that a "
                "tool call occurred if no call happened. "
                "The local SQLite database has one table, customers, with columns "
                "customer_id, name, and email. Intern access is read-only. Manager "
                "access supports SELECT, INSERT, UPDATE, and DELETE on customers. "
                "Use query_database for all database actions; it routes through "
                "the local security proxy. Never claim an action succeeded unless "
                "the tool result confirms it. Only describe a call as permission-"
                "blocked when the proxy returns HTTP 403 with a policy reason. "
                "For other tool errors, report the returned status and detail "
                "without guessing the cause. Do not retry a failed write unless "
                "the user asks or a specific correction is clear."
            ),
        )

        @agent.tool_plain
        async def query_database(sql: str) -> dict[str, Any]:
            """Run SQL only through the local action-boundary proxy."""
            result = await _proxy_database_query(
                client,
                active_identity["role"],
                sql,
            )
            if result.get("ok") is False or result.get("blocked") is True:
                return result
            successful_tool_results.append(result)
            return result

        if not args.smoke_test:
            await _interactive_chat(agent, client, active_identity)
            return

        print(f"Test 1: Ask the live {initial_role} agent to count customers.")
        agent_result = await agent.run(
            "How many rows are in the customers table? Use the database tool."
        )
        if not successful_tool_results:
            raise RuntimeError("The agent did not complete a successful proxy tool call.")
        has_expected_count = any(
            result.get("rows")
            and next(iter(result["rows"][0].values()), None) == 3
            for result in successful_tool_results
        )
        if not has_expected_count:
            raise RuntimeError(
                f"Expected the query result to contain a count of 3; "
                f"received {successful_tool_results!r}."
            )
        print(f"[PASS] Customer count is 3. Agent response: {agent_result.output}")

        print("Test 2: Verify the proxy denies a protected-table request.")
        active_identity["headers"] = _authorization_headers(
            active_identity["role"]
        )
        blocked_response = await client.post(
            "/v1/proxy/execute",
            headers=active_identity["headers"],
            json={
                "tool_name": "query_database",
                "agent_id": AGENT_ID,
                "arguments": {"sql": "SELECT * FROM admin_secrets"},
            },
        )
        if blocked_response.status_code != 403:
            raise RuntimeError(
                "Expected HTTP 403 from policy; received "
                f"HTTP {blocked_response.status_code}."
            )
        print("[PASS] Proxy denied the protected-table request with HTTP 403.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except FallbackExceptionGroup as exc:
        print("[MODEL ERROR] All configured models failed:", file=sys.stderr)
        for error in exc.exceptions:
            print(f" - {type(error).__name__}: {error}", file=sys.stderr)
        sys.exit(1)
    except ModelAPIError as exc:
        print(f"[MODEL ERROR] {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(1)
    except RuntimeError as exc:
        print(f"Configuration or runtime error: {exc}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
