"""Role-bounded local SQLite server implementing the proxy's REST contract."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
import re
import sqlite3
from typing import Any

from fastapi import FastAPI, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
import uvicorn

DATABASE_PATH = Path(__file__).with_name("test_company.db")
_SAMPLE_CUSTOMERS = (
    ("cust-101", "Alex Example", "alex@example.test"),
    ("cust-102", "Blair Sample", "blair@example.test"),
    ("cust-103", "Casey Demo", "casey@example.test"),
)
_READ_FUNCTIONS = {"avg", "count", "max", "min", "sum"}
_ALLOWED_SQL = re.compile(r"^\s*(SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
_WRITE_ACTIONS = {
    sqlite3.SQLITE_INSERT,
    sqlite3.SQLITE_UPDATE,
    sqlite3.SQLITE_DELETE,
}


def _initialize_database() -> None:
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS customers (
                customer_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT NOT NULL
            )
            """
        )
        connection.executemany(
            """
            INSERT OR IGNORE INTO customers (customer_id, name, email)
            VALUES (?, ?, ?)
            """,
            _SAMPLE_CUSTOMERS,
        )


def _customer_authorizer(role: str):
    def authorize(
        action: int,
        argument_one: str | None,
        argument_two: str | None,
        database_name: str | None,
        trigger_name: str | None,
    ) -> int:
        del database_name, trigger_name
        if action == sqlite3.SQLITE_SELECT:
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_READ and argument_one == "customers":
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_FUNCTION:
            function_name = (argument_two or argument_one or "").lower()
            if function_name in _READ_FUNCTIONS:
                return sqlite3.SQLITE_OK
        if role == "manager":
            if action in _WRITE_ACTIONS and argument_one == "customers":
                return sqlite3.SQLITE_OK
            if (
                action == sqlite3.SQLITE_TRANSACTION
                and (argument_one or "").upper() in {"BEGIN", "COMMIT", "ROLLBACK"}
            ):
                return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    return authorize


def execute_tool(sql: str, role: str) -> dict[str, Any]:
    """Execute one permitted statement and commit manager customer mutations."""
    if role not in {"intern", "manager"}:
        raise PermissionError("Unknown delegated role.")

    match = _ALLOWED_SQL.match(sql)
    if match is None:
        raise PermissionError("Only SELECT, INSERT, UPDATE, or DELETE is supported.")
    operation = match.group(1).upper()
    if role == "intern" and operation != "SELECT":
        raise PermissionError("Intern database access is read-only.")

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    try:
        if role == "intern":
            connection.execute("PRAGMA query_only = ON")
        connection.set_authorizer(_customer_authorizer(role))
        cursor = connection.execute(sql)

        if operation == "SELECT":
            rows = [dict(row) for row in cursor.fetchall()]
            return {
                "operation": operation,
                "columns": [column[0] for column in cursor.description or ()],
                "rows": rows,
                "row_count": len(rows),
            }

        returned_rows = (
            [dict(row) for row in cursor.fetchall()] if cursor.description else []
        )
        rows_affected = cursor.rowcount
        last_insert_id = cursor.lastrowid if operation == "INSERT" else None
        connection.commit()
        result: dict[str, Any] = {
            "operation": operation,
            "rows_affected": rows_affected,
            "committed": True,
        }
        if last_insert_id is not None:
            result["last_insert_id"] = last_insert_id
        if cursor.description:
            result["rows"] = returned_rows
        return result
    except sqlite3.Error:
        connection.rollback()
        raise
    finally:
        connection.close()


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    await asyncio.to_thread(_initialize_database)
    yield


app = FastAPI(
    title="Local SQLite Tool Server",
    description="Local SQLite tool server for proxy integration testing.",
    lifespan=lifespan,
)


class ToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    arguments: dict[str, Any] = Field(default_factory=dict)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/tools/{tool_name}")
async def invoke_tool(
    tool_name: str,
    request: ToolRequest,
    delegated_role: str | None = Header(default=None, alias="X-Delegated-Role"),
) -> dict[str, Any]:
    if tool_name != "query_database":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Unknown tool.",
        )
    if delegated_role not in {"intern", "manager"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unsupported delegated role.",
        )

    sql = request.arguments.get("sql")
    if not isinstance(sql, str) or not sql.strip() or len(sql) > 10_000:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="A non-empty SQL string of at most 10,000 characters is required.",
        )

    try:
        return await asyncio.to_thread(execute_tool, sql, delegated_role)
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Database query failed: {exc}",
        ) from exc


if __name__ == "__main__":
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=8001,
        reload=False,
    )
