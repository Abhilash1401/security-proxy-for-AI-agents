# Agent Guard Proxy: Live Local Test

This workspace runs a real Pydantic AI agent through the action-boundary proxy
to a local SQLite tool server. The agent's tool can only reach SQLite through
`POST /v1/proxy/execute`.

The SQLite database contains three synthetic customer rows. It intentionally
does not create an `admin_secrets` table or store credentials. The policy test
submits a protected-table request directly to the proxy and confirms it returns
403 before forwarding.

## Configure once

Requirements: Python 3.12+ and `uv`. From this directory run:

```powershell
uv sync
```

The local `.env` must contain:

- `JWT_SECRET`: already-configured secret shared with your trusted JWT issuer
- `JWT_ALGORITHM`: currently `HS256`
- `AUDIT_HMAC_KEY`: a separate stable secret (created locally if missing)
- `DOWNSTREAM_TOOL_URL=http://localhost:8001`
- `GROQ_API_KEY`: Groq key; this is the primary model provider
- `GROQ_MODEL=openai/gpt-oss-20b`
- `OPENROUTER_API_KEY`: OpenRouter key used automatically if Groq returns a model API error
- `OPENROUTER_MODEL=nvidia/nemotron-3.5-lightning:free`

An OpenRouter key was exposed in the conversation. Revoke/rotate it before
using the live agent; it has not been copied into this workspace or used.
The agent tries Groq first, then OpenRouter for provider API errors such as
rate limits. Configure at least one provider key; automatic provider fallback
requires both keys. The default Groq model supports tool calls and avoids the
Enterprise-only Llama model access error for accounts that cannot use it. The
`.env` file is Git-ignored. Keep credentials private.

The intern policy permits only `SELECT` and blocks write keywords and the
`admin_secrets` identifier. The manager policy permits `SELECT`, `INSERT`,
`UPDATE`, and `DELETE`, while blocking `DROP`, `ALTER`, and `admin_secrets`.
SQLite independently restricts both roles to the `customers` table, and permits
manager writes only there. No `admin_secrets` table is created.
Invalid SQL is returned as HTTP 400 with a database diagnostic; policy
denials remain HTTP 403, while downstream service failures use HTTP 502.

## Start the three processes

Run each command in its own PowerShell terminal from this directory, in order:

```powershell
uv run python mock_mcp/db_tool_server.py
```

```powershell
uv run python src/proxy/main.py
```

```powershell
uv run python scripts/run_real_agent.py
```

The first process creates `mock_mcp/test_company.db` on startup. The second
serves the proxy on port 8000. The third starts an interactive chat using Groq
with OpenRouter fallback when both provider keys are configured.
The agent tool makes requests only to the proxy; it does not connect to SQLite.

To run the one-shot customer-count and policy-denial checks instead, use
`uv run python scripts/run_real_agent.py --smoke-test`.

For a live interactive session, keep the first two terminals running and start
the agent. It retains conversation history between messages:

```powershell
uv run python scripts/run_real_agent.py
```

At startup, select `intern` or `manager` (press Enter for `intern`). Type
messages at `You [role] >`; ordinary chat stays with the model, while database
actions use only the `query_database` tool through the local proxy. Use
`/role intern` or `/role manager` to switch roles; switching also resets chat
history. Manager `INSERT`, `UPDATE`, and `DELETE` calls are committed and report
`rows_affected`. `/policy-check` sends a deterministic protected-table request
directly to the proxy and should print `[PROXY BLOCKED] HTTP 403`. Automated
`/inject` execution is intentionally not provided; this deterministic check
tests the action-boundary policy without prompting an autonomous agent to try
to read a secrets table. Downstream errors are reported as `[TOOL ERROR]`
without ending the chat. A customer insert in the form
`add data of id <id> name <name> email <email>` is routed deterministically
through the proxy and reports success only after SQLite confirms its commit.
Type `exit` or `quit` to stop.

## Proxy contract

The proxy forwards approved actions to:

- `POST {DOWNSTREAM_TOOL_URL}/v1/tools/{tool_name}`
- JSON body `{"arguments": {...}}`
- delegated identity headers `X-Delegated-User` and `X-Delegated-Role`

This is the project's REST tool contract, not native MCP JSON-RPC.

## Checks

```powershell
uv run pytest
```
"# security-proxy-for-AI-agents" 
