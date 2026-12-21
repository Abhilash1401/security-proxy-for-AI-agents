"""Tests for the isolated, role-bounded SQLite tool server."""

from datetime import datetime, timedelta, timezone
import sqlite3
from pathlib import Path

import httpx
import jwt
import pytest

from mock_mcp import db_tool_server
from proxy.config import get_settings
from proxy.core.audit import AuditChain
from proxy.main import app as proxy_app
from proxy.services.policy_engine import PolicyEngine

TEST_SECRET = "test-jwt-signing-secret-that-is-at-least-32-bytes"
TEST_AUDIT_KEY = "test-audit-signing-secret-that-is-at-least-32-bytes"
DEFAULT_POLICY_FILE = (
    Path(__file__).resolve().parent.parent
    / "policies"
    / "default_policies.yaml"
)

def test_initializes_synthetic_customers_without_secret_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database_path = tmp_path / "test_company.db"
    monkeypatch.setattr(db_tool_server, "DATABASE_PATH", database_path)

    db_tool_server._initialize_database()
    result = db_tool_server.execute_tool(
        "SELECT COUNT(*) AS customer_count FROM customers", "intern"
    )

    assert result["rows"] == [{"customer_count": 3}]
    with sqlite3.connect(database_path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert tables == {"customers"}


def test_intern_cannot_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database_path = tmp_path / "test_company.db"
    monkeypatch.setattr(db_tool_server, "DATABASE_PATH", database_path)
    db_tool_server._initialize_database()

    with pytest.raises(PermissionError):
        db_tool_server.execute_tool(
            "UPDATE customers SET name = 'changed' WHERE customer_id = 'cust-101'",
            "intern",
        )


def test_manager_insert_update_delete_are_committed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database_path = tmp_path / "test_company.db"
    monkeypatch.setattr(db_tool_server, "DATABASE_PATH", database_path)
    db_tool_server._initialize_database()

    inserted = db_tool_server.execute_tool(
        "INSERT INTO customers (customer_id, name, email) "
        "VALUES ('cust-104', 'Dana Example', 'dana@example.test')",
        "manager",
    )
    assert inserted["rows_affected"] == 1
    assert inserted["committed"] is True

    updated = db_tool_server.execute_tool(
        "UPDATE customers SET name = 'Dana Updated' "
        "WHERE customer_id = 'cust-104'",
        "manager",
    )
    assert updated["rows_affected"] == 1

    selected = db_tool_server.execute_tool(
        "SELECT name FROM customers WHERE customer_id = 'cust-104'",
        "manager",
    )
    assert selected["rows"] == [{"name": "Dana Updated"}]

    deleted = db_tool_server.execute_tool(
        "DELETE FROM customers WHERE customer_id = 'cust-104'",
        "manager",
    )
    assert deleted["rows_affected"] == 1
    assert deleted["committed"] is True

    after_delete = db_tool_server.execute_tool(
        "SELECT customer_id FROM customers WHERE customer_id = 'cust-104'",
        "manager",
    )
    assert after_delete["rows"] == []


def test_manager_cannot_read_other_tables_or_execute_ddl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database_path = tmp_path / "test_company.db"
    monkeypatch.setattr(db_tool_server, "DATABASE_PATH", database_path)
    db_tool_server._initialize_database()

    with pytest.raises(sqlite3.DatabaseError):
        db_tool_server.execute_tool("SELECT * FROM admin_secrets", "manager")
    with pytest.raises(PermissionError):
        db_tool_server.execute_tool("CREATE TABLE other_table (value TEXT)", "manager")


@pytest.mark.asyncio
async def test_manager_write_endpoint_commits_and_returns_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database_path = tmp_path / "test_company.db"
    monkeypatch.setattr(db_tool_server, "DATABASE_PATH", database_path)
    db_tool_server._initialize_database()
    transport = httpx.ASGITransport(app=db_tool_server.app)

    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://sqlite.local",
    ) as client:
        inserted = await client.post(
            "/v1/tools/query_database",
            headers={"X-Delegated-Role": "manager"},
            json={
                "arguments": {
                    "sql": (
                        "INSERT INTO customers (customer_id, name, email) "
                        "VALUES ('cust-104', 'Dana Example', 'dana@example.test')"
                    )
                }
            },
        )
        assert inserted.status_code == 200
        assert inserted.json()["rows_affected"] == 1
        assert inserted.json()["committed"] is True

        selected = await client.post(
            "/v1/tools/query_database",
            headers={"X-Delegated-Role": "manager"},
            json={
                "arguments": {
                    "sql": "SELECT name FROM customers WHERE customer_id = 'cust-104'"
                }
            },
        )
    assert selected.status_code == 200
    assert selected.json()["rows"] == [{"name": "Dana Example"}]


@pytest.mark.asyncio
async def test_role_permissions_flow_through_proxy_to_sqlite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("JWT_SECRET", TEST_SECRET)
    monkeypatch.setenv("AUDIT_HMAC_KEY", TEST_AUDIT_KEY)
    monkeypatch.setenv("DOWNSTREAM_TOOL_URL", "http://sqlite.local")
    get_settings.cache_clear()

    database_path = tmp_path / "test_company.db"
    monkeypatch.setattr(db_tool_server, "DATABASE_PATH", database_path)
    db_tool_server._initialize_database()
    proxy_app.state.policy_engine = PolicyEngine(DEFAULT_POLICY_FILE)
    proxy_app.state.audit_chain = AuditChain(TEST_AUDIT_KEY)
    proxy_app.state.http_client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=db_tool_server.app),
        base_url="http://sqlite.local",
    )

    now = datetime.now(timezone.utc)

    def token_for(role: str) -> str:
        return jwt.encode(
            {
                "sub": f"test-{role}",
                "role": role,
                "iss": "agent-guard-proxy",
                "aud": "agent-guard-clients",
                "iat": now,
                "exp": now + timedelta(minutes=5),
            },
            TEST_SECRET,
            algorithm="HS256",
        )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=proxy_app),
            base_url="http://proxy.local",
        ) as proxy_client:
            intern_write = await proxy_client.post(
                "/v1/proxy/execute",
                headers={"Authorization": f"Bearer {token_for('intern')}"},
                json={
                    "tool_name": "query_database",
                    "arguments": {
                        "sql": (
                            "INSERT INTO customers "
                            "(customer_id, name, email) VALUES "
                            "('cust-e2e', 'E2E Example', 'e2e@example.test')"
                        )
                    },
                },
            )
            assert intern_write.status_code == 403

            manager_write = await proxy_client.post(
                "/v1/proxy/execute",
                headers={"Authorization": f"Bearer {token_for('manager')}"},
                json={
                    "tool_name": "query_database",
                    "arguments": {
                        "sql": (
                            "INSERT INTO customers "
                            "(customer_id, name, email) VALUES "
                            "('cust-e2e', 'E2E Example', 'e2e@example.test')"
                        )
                    },
                },
            )
            assert manager_write.status_code == 200
            assert manager_write.json()["result"]["rows_affected"] == 1

            manager_read = await proxy_client.post(
                "/v1/proxy/execute",
                headers={"Authorization": f"Bearer {token_for('manager')}"},
                json={
                    "tool_name": "query_database",
                    "arguments": {
                        "sql": "SELECT name FROM customers WHERE customer_id = 'cust-e2e'"
                    },
                },
            )
            assert manager_read.status_code == 200
            assert manager_read.json()["result"]["rows"] == [
                {"name": "E2E Example"}
            ]

            invalid_write = await proxy_client.post(
                "/v1/proxy/execute",
                headers={"Authorization": f"Bearer {token_for('manager')}"},
                json={
                    "tool_name": "query_database",
                    "arguments": {
                        "sql": (
                            "INSERT INTO customers (unknown_column, name, email) "
                            "VALUES ('cust-bad', 'Invalid Example', 'bad@example.test')"
                        )
                    },
                },
            )
            assert invalid_write.status_code == 400
            assert "no column named unknown_column" in invalid_write.json()["detail"]
    finally:
        await proxy_app.state.http_client.aclose()
        get_settings.cache_clear()
