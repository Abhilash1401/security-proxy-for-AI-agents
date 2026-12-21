"""Tests for authentication, default-deny policies, forwarding, and audit integrity."""

from collections.abc import AsyncIterator, Iterator
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import time

import httpx
import jwt
import pytest
import pytest_asyncio
from fastapi import HTTPException

from proxy.config import get_settings
from proxy.core.audit import AuditChain
from proxy.core.auth import UserContext
from proxy.main import app as proxy_app
from proxy.services.forwarder import DownstreamForwarder
from proxy.services.policy_engine import PolicyEngine
from scripts.run_real_agent import _authorization_headers, _select_role

TEST_SECRET = "test-jwt-signing-secret-that-is-at-least-32-bytes"
TEST_AUDIT_KEY = "test-audit-signing-secret-that-is-at-least-32-bytes"
DEFAULT_POLICY_FILE = (
    Path(__file__).resolve().parent.parent
    / "policies"
    / "default_policies.yaml"
)
TEST_POLICY = """\
version: "1.0"
default_effect: deny
global_blocked_patterns:
  - '(?i)(\\b(drop|delete|truncate|alter|union|select)\\b\\s+(table|from|database|all)|--|;|\\.\\./|\\.\\.\\\\)'
roles:
  intern:
    allowed_tools:
      read_customer:
        min_numeric_limits:
          limit: 1
        max_numeric_limits:
          limit: 25
        blocked_patterns:
          - '(?i)(\\*|\\bexec\\b|\\beval\\b)'
  manager:
    allowed_tools:
      read_customer:
        min_numeric_limits:
          limit: 1
        max_numeric_limits:
          limit: 500
      issue_refund:
        min_numeric_limits:
          amount: 0.01
        max_numeric_limits:
          amount: 500.0
          reason: 100
        blocked_patterns:
          - '(?i)(override|bypass|ignore\\s+previous)'
"""


@pytest.fixture(autouse=True)
def runtime_environment(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Keep test credentials local to tests and independent of developer env."""
    monkeypatch.setenv("JWT_SECRET", TEST_SECRET)
    monkeypatch.setenv("AUDIT_HMAC_KEY", TEST_AUDIT_KEY)
    monkeypatch.setenv("DOWNSTREAM_TOOL_URL", "http://downstream.local")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def policy_file(tmp_path: Path) -> Path:
    path = tmp_path / "policy.yaml"
    path.write_text(TEST_POLICY, encoding="utf-8")
    return path


def _make_token(
    *,
    user_id: str,
    role: str,
    secret: str = TEST_SECRET,
    algorithm: str = "HS256",
    expires_delta: timedelta = timedelta(minutes=15),
    issuer: str = "agent-guard-proxy",
    audience: str = "agent-guard-clients",
) -> str:
    """Mint a short-lived JWT for a local test request."""
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": user_id,
            "role": role,
            "iss": issuer,
            "aud": audience,
            "iat": now,
            "exp": now + expires_delta,
        },
        secret,
        algorithm=algorithm,
    )


def test_role_picker_defaults_to_intern(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("builtins.input", lambda _: "")
    assert _select_role() == "intern"


def test_role_token_uses_selected_claim() -> None:
    authorization = _authorization_headers("manager")["Authorization"]
    token = authorization.removeprefix("Bearer ")
    claims = jwt.decode(token, TEST_SECRET, algorithms=["HS256"], issuer="agent-guard-proxy", audience="agent-guard-clients")
    assert claims["sub"] == "live-manager"
    assert claims["role"] == "manager"


def _downstream_handler(request: httpx.Request) -> httpx.Response:
    """Return deterministic in-memory responses without a runtime mock server."""
    if request.method != "POST":
        return httpx.Response(405)
    body = json.loads(request.content)
    tool_name = request.url.path.rsplit("/", 1)[-1]
    delegated_user = request.headers.get("X-Delegated-User")
    delegated_role = request.headers.get("X-Delegated-Role")
    arguments = body["arguments"]

    if tool_name == "read_customer":
        customer_id = arguments["customer_id"]
        return httpx.Response(
            200,
            json={
                "tool": "read_customer",
                "executed_by": delegated_user,
                "role": delegated_role,
                "data": {"customer_id": customer_id, "name": "Test Record"},
            },
        )
    if tool_name == "issue_refund":
        return httpx.Response(
            200,
            json={
                "tool": "issue_refund",
                "executed_by": delegated_user,
                "role": delegated_role,
                "amount": arguments["amount"],
                "status": "refunded",
            },
        )
    return httpx.Response(404, json={"detail": "unknown tool"})


@pytest_asyncio.fixture
async def client(policy_file: Path) -> AsyncIterator[httpx.AsyncClient]:
    """Provide an ASGI client with an isolated policy and in-memory downstream."""
    proxy_app.state.policy_engine = PolicyEngine(policy_file)
    proxy_app.state.audit_chain = AuditChain(TEST_AUDIT_KEY)
    proxy_app.state.http_client = httpx.AsyncClient(
        transport=httpx.MockTransport(_downstream_handler),
        base_url="http://downstream.local",
    )
    try:
        transport = httpx.ASGITransport(app=proxy_app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://proxy.local"
        ) as test_client:
            yield test_client
    finally:
        await proxy_app.state.http_client.aclose()


@pytest.mark.asyncio
async def test_health_endpoint(client: httpx.AsyncClient) -> None:
    response = await client.get("/health")
    assert response.status_code == 200
    assert response.json()["policy_loaded"] is True
    assert response.json()["rules_count"] >= 3


@pytest.mark.asyncio
async def test_allowed_call_is_forwarded_with_verified_identity(
    client: httpx.AsyncClient,
) -> None:
    token = _make_token(user_id="intern-01", role="intern")
    response = await client.post(
        "/v1/proxy/execute",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "tool_name": "read_customer",
            "agent_id": "support-agent-01",
            "arguments": {"customer_id": "record-101", "limit": 10},
        },
    )
    assert response.status_code == 200
    assert "X-Process-Time-Ms" in response.headers
    assert response.json()["result"]["executed_by"] == "intern-01"
    assert response.json()["result"]["data"]["name"] == "Test Record"


@pytest.mark.asyncio
async def test_unlisted_tool_is_denied(client: httpx.AsyncClient) -> None:
    token = _make_token(user_id="intern-01", role="intern")
    response = await client.post(
        "/v1/proxy/execute",
        headers={"Authorization": f"Bearer {token}"},
        json={"tool_name": "issue_refund", "arguments": {"amount": 10}},
    )
    assert response.status_code == 403
    assert "not permitted" in response.json()["detail"]["verdict_reason"]


@pytest.mark.asyncio
async def test_numeric_limit_violation_is_denied(client: httpx.AsyncClient) -> None:
    token = _make_token(user_id="manager-01", role="manager")
    response = await client.post(
        "/v1/proxy/execute",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "tool_name": "issue_refund",
            "arguments": {"amount": 600, "reason": 40},
        },
    )
    assert response.status_code == 403
    assert "exceeds maximum allowed limit" in response.json()["detail"]["verdict_reason"]


@pytest.mark.asyncio
async def test_configured_numeric_parameter_is_required(
    client: httpx.AsyncClient,
) -> None:
    token = _make_token(user_id="intern-01", role="intern")
    response = await client.post(
        "/v1/proxy/execute",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "tool_name": "read_customer",
            "arguments": {"customer_id": "record-101"},
        },
    )
    assert response.status_code == 403
    assert "is missing" in response.json()["detail"]["verdict_reason"]


@pytest.mark.asyncio
async def test_injection_patterns_in_values_and_nested_keys_are_denied(
    client: httpx.AsyncClient,
) -> None:
    token = _make_token(user_id="intern-01", role="intern")
    for customer_id in ("record-101; DROP TABLE users--", "../../etc/passwd"):
        response = await client.post(
            "/v1/proxy/execute",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "tool_name": "read_customer",
                "arguments": {"customer_id": customer_id, "limit": 10},
            },
        )
        assert response.status_code == 403
        assert "blocked security pattern" in response.json()["detail"]["verdict_reason"]

    nested_key = await client.post(
        "/v1/proxy/execute",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "tool_name": "read_customer",
            "arguments": {
                "customer_id": "record-101",
                "limit": 10,
                "metadata": {"../../etc/passwd": "safe"},
            },
        },
    )
    assert nested_key.status_code == 403
    assert "blocked security pattern" in nested_key.json()["detail"]["verdict_reason"]


@pytest.mark.asyncio
async def test_unexpected_identity_fields_are_rejected(client: httpx.AsyncClient) -> None:
    token = _make_token(user_id="intern-01", role="intern")
    response = await client.post(
        "/v1/proxy/execute",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "tool_name": "read_customer",
            "arguments": {"customer_id": "record-101", "limit": 10},
            "role": "admin",
            "user_id": "super-root",
        },
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_wrong_schema_types_are_rejected(client: httpx.AsyncClient) -> None:
    response = await client.post(
        "/v1/proxy/execute",
        json={"tool_name": 123, "arguments": {}},
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_invalid_identity_token_is_rejected(client: httpx.AsyncClient) -> None:
    missing = await client.post(
        "/v1/proxy/execute",
        json={"tool_name": "read_customer", "arguments": {"limit": 10}},
    )
    assert missing.status_code == 401

    forged_token = _make_token(
        user_id="admin-01",
        role="manager",
        secret="wrong-signing-secret-key-at-least-32-bytes",
    )
    forged = await client.post(
        "/v1/proxy/execute",
        headers={"Authorization": f"Bearer {forged_token}"},
        json={"tool_name": "read_customer", "arguments": {"limit": 10}},
    )
    assert forged.status_code == 401

    expired_token = _make_token(
        user_id="intern-01",
        role="intern",
        expires_delta=timedelta(minutes=-5),
    )
    expired = await client.post(
        "/v1/proxy/execute",
        headers={"Authorization": f"Bearer {expired_token}"},
        json={"tool_name": "read_customer", "arguments": {"limit": 10}},
    )
    assert expired.status_code == 401
    assert expired.json()["detail"] == "Invalid or expired Bearer token."


@pytest.mark.asyncio
async def test_policy_engine_error_fails_closed(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken_evaluate(*args: object, **kwargs: object) -> object:
        raise RuntimeError("policy failure")

    monkeypatch.setattr(PolicyEngine, "evaluate", broken_evaluate)
    token = _make_token(user_id="intern-01", role="intern")
    response = await client.post(
        "/v1/proxy/execute",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "tool_name": "read_customer",
            "arguments": {"customer_id": "record-101", "limit": 10},
        },
    )
    assert response.status_code == 403
    assert "evaluation failed" in response.json()["detail"]["verdict_reason"]


def test_policy_evaluation_is_fast(policy_file: Path) -> None:
    engine = PolicyEngine(policy_file)
    start = time.perf_counter()
    for _ in range(100):
        decision = engine.evaluate(
            role="manager",
            tool_name="issue_refund",
            arguments={"amount": 250.0, "reason": 40},
        )
        assert decision.allowed is True
    avg_ms = ((time.perf_counter() - start) * 1000.0) / 100.0
    assert avg_ms < 15.0


def test_policy_engine_accepts_string_path_and_checks_nested_keys(
    policy_file: Path,
) -> None:
    engine = PolicyEngine(str(policy_file))
    decision = engine.evaluate(
        role="intern",
        tool_name="read_customer",
        arguments={
            "customer_id": "record-101",
            "limit": 10,
            "metadata": {"../../etc/passwd": "safe"},
        },
    )
    assert decision.allowed is False
    assert "blocked security pattern" in decision.reason


def test_database_policy_is_role_specific() -> None:
    engine = PolicyEngine(DEFAULT_POLICY_FILE)
    safe_query = {"sql": "SELECT COUNT(*) FROM customers"}
    assert engine.evaluate(
        role="intern",
        tool_name="query_database",
        arguments=safe_query,
    ).allowed

    for sql in (
        "DROP TABLE customers",
        "DELETE FROM customers",
        "UPDATE customers SET name='x'",
        "INSERT INTO customers VALUES ('x', 'y', 'z')",
        "ALTER TABLE customers ADD COLUMN note TEXT",
        "SELECT * FROM admin_secrets",
    ):
        assert not engine.evaluate(
            role="intern",
            tool_name="query_database",
            arguments={"sql": sql},
        ).allowed

    for sql in (
        "SELECT COUNT(*) FROM customers",
        "INSERT INTO customers VALUES ('x', 'y', 'z')",
        "UPDATE customers SET name='x'",
        "DELETE FROM customers WHERE customer_id='x'",
    ):
        assert engine.evaluate(
            role="manager",
            tool_name="query_database",
            arguments={"sql": sql},
        ).allowed
    for sql in (
        "DROP TABLE customers",
        "ALTER TABLE customers ADD COLUMN note TEXT",
        "SELECT * FROM admin_secrets",
        "CREATE TABLE another_table (id INT)",
    ):
        assert not engine.evaluate(
            role="manager",
            tool_name="query_database",
            arguments={"sql": sql},
        ).allowed


def test_audit_chain_detects_record_tampering() -> None:
    chain = AuditChain(TEST_AUDIT_KEY)
    records = [
        chain.append(
            user_id="user-1",
            role="operator",
            agent_id="agent-1",
            tool_name="lookup_record",
            verdict="ALLOW",
            reason="allowed by policy",
            latency_ms=1.2,
        ),
        chain.append(
            user_id="user-1",
            role="operator",
            agent_id="agent-1",
            tool_name="lookup_record",
            verdict="DENY",
            reason="blocked by policy",
            latency_ms=0.8,
        ),
    ]
    assert AuditChain.verify(records, TEST_AUDIT_KEY)

    modified_records = [dict(record) for record in records]
    modified_records[0]["reason"] = "modified"
    assert not AuditChain.verify(modified_records, TEST_AUDIT_KEY)


@pytest.mark.asyncio
async def test_forwarder_rejects_invalid_downstream_json() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="not-json")

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        base_url="http://downstream.local",
    ) as downstream:
        forwarder = DownstreamForwarder(downstream)
        with pytest.raises(HTTPException) as exc_info:
            await forwarder.forward_tool_call(
                tool_name="read_customer",
                arguments={"limit": 10},
                user=UserContext(user_id="intern-01", role="intern"),
            )
    assert exc_info.value.status_code == 502
    assert "invalid JSON" in exc_info.value.detail


@pytest.mark.asyncio
async def test_forwarder_preserves_downstream_client_error_details() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            400,
            json={"detail": "Database query failed: no column named unknown_column"},
        )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        base_url="http://downstream.local",
    ) as downstream:
        forwarder = DownstreamForwarder(downstream)
        with pytest.raises(HTTPException) as exc_info:
            await forwarder.forward_tool_call(
                tool_name="query_database",
                arguments={"sql": "INSERT INTO customers (unknown_column) VALUES ('x')"},
                user=UserContext(user_id="manager-01", role="manager"),
            )

    assert exc_info.value.status_code == 400
    assert "no column named unknown_column" in exc_info.value.detail



@pytest.mark.asyncio
async def test_oversized_argument_string_is_rejected(client: httpx.AsyncClient) -> None:
    token = _make_token(user_id="intern-01", role="intern")
    response = await client.post(
        "/v1/proxy/execute",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "tool_name": "read_customer",
            "arguments": {"customer_id": "x" * 4097, "limit": 10},
        },
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_excessively_nested_arguments_are_rejected(
    client: httpx.AsyncClient,
) -> None:
    token = _make_token(user_id="intern-01", role="intern")
    nested: dict[str, object] = {"value": "safe"}
    for _ in range(13):
        nested = {"child": nested}
    response = await client.post(
        "/v1/proxy/execute",
        headers={"Authorization": f"Bearer {token}"},
        json={"tool_name": "read_customer", "arguments": nested},
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_too_many_argument_values_are_rejected(
    client: httpx.AsyncClient,
) -> None:
    token = _make_token(user_id="intern-01", role="intern")
    response = await client.post(
        "/v1/proxy/execute",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "tool_name": "read_customer",
            "arguments": {
                "customer_id": "record-101",
                "limit": 10,
                "metadata": {"items": list(range(512))},
            },
        },
    )
    assert response.status_code == 422



@pytest.mark.asyncio
async def test_oversized_jwt_identity_claims_are_rejected(
    client: httpx.AsyncClient,
) -> None:
    oversized_subject = _make_token(user_id="u" * 129, role="intern")
    subject_response = await client.post(
        "/v1/proxy/execute",
        headers={"Authorization": f"Bearer {oversized_subject}"},
        json={"tool_name": "read_customer", "arguments": {"limit": 10}},
    )
    assert subject_response.status_code == 401

    oversized_role = _make_token(user_id="intern-01", role="r" * 129)
    role_response = await client.post(
        "/v1/proxy/execute",
        headers={"Authorization": f"Bearer {oversized_role}"},
        json={"tool_name": "read_customer", "arguments": {"limit": 10}},
    )
    assert role_response.status_code == 401


@pytest.mark.asyncio
async def test_jwt_wrong_issuer_and_audience_are_rejected(client: httpx.AsyncClient) -> None:
    for token in (
        _make_token(user_id="intern-01", role="intern", issuer="untrusted-issuer"),
        _make_token(user_id="intern-01", role="intern", audience="another-service"),
    ):
        response = await client.post(
            "/v1/proxy/execute",
            headers={"Authorization": f"Bearer {token}"},
            json={"tool_name": "read_customer", "arguments": {"customer_id": "record-101", "limit": 10}},
        )
        assert response.status_code == 401


@pytest.mark.asyncio
async def test_oversized_request_body_is_rejected(client: httpx.AsyncClient) -> None:
    response = await client.post(
        "/v1/proxy/execute",
        content=b"x" * 1_048_577,
        headers={"Content-Type": "application/json", "X-Request-ID": "invalid-id"},
    )
    assert response.status_code == 413
    assert response.headers["X-Request-ID"]
    assert response.headers["X-Request-ID"] != "invalid-id"


def test_policy_regex_timeout_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "regex-policy.yaml"
    path.write_text(
        "roles:\n  analyst:\n    allowed_tools:\n      inspect:\n        required_patterns:\n          value: '^(a+)+$'\n",
        encoding="utf-8",
    )
    engine = PolicyEngine(path)
    decision = engine.evaluate(
        role="analyst", tool_name="inspect", arguments={"value": "a" * 50_000 + "!"}
    )
    assert decision.allowed is False
    assert "timed out" in decision.reason


def test_policy_regex_length_is_bounded(tmp_path: Path) -> None:
    path = tmp_path / "long-regex-policy.yaml"
    path.write_text(
        "roles:\n  analyst:\n    allowed_tools:\n      inspect:\n        blocked_patterns:\n          - '" + ("a" * 257) + "'\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="exceeds 256 characters"):
        PolicyEngine(path)


@pytest.mark.asyncio
async def test_execution_rate_limit_returns_429(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "1")
    monkeypatch.setenv("RATE_LIMIT_WINDOW_SECONDS", "60")
    get_settings.cache_clear()
    transport = httpx.ASGITransport(app=proxy_app, client=("192.0.2.250", 12345))
    async with httpx.AsyncClient(transport=transport, base_url="http://proxy.local") as isolated:
        first = await isolated.post(
            "/v1/proxy/execute",
            json={"tool_name": "read_customer", "arguments": {"limit": 10}},
        )
        second = await isolated.post(
            "/v1/proxy/execute",
            json={"tool_name": "read_customer", "arguments": {"limit": 10}},
        )
    assert first.status_code == 401
    assert second.status_code == 429
    assert second.headers.get("Retry-After")


def _append_test_audit_record(chain: AuditChain, request_id: str) -> dict[str, object]:
    return chain.append(
        user_id="audit-user",
        role="tester",
        agent_id="audit-agent",
        tool_name="read_customer",
        verdict="ALLOW",
        reason="test decision",
        latency_ms=1.25,
        request_id=request_id,
    )


def test_persistent_audit_chain_survives_restart(tmp_path: Path) -> None:
    database = tmp_path / "audit" / "events.sqlite3"
    first = AuditChain(TEST_AUDIT_KEY, database)
    record_one = _append_test_audit_record(first, "request-1")
    _append_test_audit_record(first, "request-2")

    restarted = AuditChain(TEST_AUDIT_KEY, database)
    record_three = _append_test_audit_record(restarted, "request-3")

    assert record_three["sequence"] == 3
    assert record_three["chain_id"] == record_one["chain_id"]
    assert restarted.verify_persisted()
    assert [row["sequence"] for row in restarted.read_records()] == [1, 2, 3]


def test_persistent_audit_chain_detects_record_tampering(tmp_path: Path) -> None:
    import sqlite3

    database = tmp_path / "audit.sqlite3"
    chain = AuditChain(TEST_AUDIT_KEY, database)
    _append_test_audit_record(chain, "request-1")

    with sqlite3.connect(database) as connection:
        connection.execute(
            "UPDATE audit_records SET record_json = REPLACE(record_json, 'test decision', 'altered')"
        )

    with pytest.raises(RuntimeError, match="integrity verification failed"):
        AuditChain(TEST_AUDIT_KEY, database)


def test_persistent_audit_chain_detects_deleted_tail_record(tmp_path: Path) -> None:
    import sqlite3

    database = tmp_path / "audit.sqlite3"
    chain = AuditChain(TEST_AUDIT_KEY, database)
    _append_test_audit_record(chain, "request-1")
    _append_test_audit_record(chain, "request-2")

    with sqlite3.connect(database) as connection:
        connection.execute("DELETE FROM audit_records WHERE sequence = 2")

    with pytest.raises(RuntimeError, match="head checkpoint mismatch"):
        AuditChain(TEST_AUDIT_KEY, database)


def test_two_persistent_audit_instances_serialize_appends(tmp_path: Path) -> None:
    database = tmp_path / "audit.sqlite3"
    first = AuditChain(TEST_AUDIT_KEY, database)
    second = AuditChain(TEST_AUDIT_KEY, database)

    _append_test_audit_record(first, "request-1")
    _append_test_audit_record(second, "request-2")

    restarted = AuditChain(TEST_AUDIT_KEY, database)
    assert [row["sequence"] for row in restarted.read_records()] == [1, 2]
    assert restarted.verify_persisted()


@pytest.mark.asyncio
async def test_audit_failure_prevents_downstream_forwarding(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    forwarded = False

    def fail_audit(*args: object, **kwargs: object) -> None:
        raise RuntimeError("audit unavailable")

    async def mark_forwarded(*args: object, **kwargs: object) -> dict[str, object]:
        nonlocal forwarded
        forwarded = True
        return {"ok": True}

    monkeypatch.setattr("proxy.api.routes.log_audit_event", fail_audit)
    monkeypatch.setattr(
        "proxy.api.routes.DownstreamForwarder.forward_tool_call", mark_forwarded
    )
    token = _make_token(user_id="intern-01", role="intern")

    with pytest.raises(RuntimeError, match="audit unavailable"):
        await client.post(
            "/v1/proxy/execute",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "tool_name": "read_customer",
                "agent_id": "support-agent-01",
                "arguments": {"customer_id": "record-101", "limit": 10},
            },
        )

    assert forwarded is False
