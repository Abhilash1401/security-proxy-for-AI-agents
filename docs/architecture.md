# Architecture and request lifecycle

## Components

| Component | Responsibility |
|---|---|
| FastAPI application (`src/proxy/main.py`) | Creates shared runtime services, assigns request IDs, measures request latency |
| Authentication (`src/proxy/core/auth.py`) | Verifies the bearer JWT and extracts the trusted subject and role |
| Request schema (`src/proxy/schemas/tool_call.py`) | Validates tool identifiers and rejects unexpected top-level fields |
| Policy engine (`src/proxy/services/policy_engine.py`) | Loads YAML, compiles rules, and returns allow/deny decisions |
| Audit chain (`src/proxy/core/audit.py`) | Emits structured HMAC-linked records for security decisions |
| Forwarder (`src/proxy/services/forwarder.py`) | Sends approved tool calls to the configured downstream service |
| Demo tool server (`mock_mcp/db_tool_server.py`) | Executes a constrained set of SQL operations against synthetic SQLite data |
| Demo agent (`scripts/run_real_agent.py`) | Demonstrates a Pydantic AI agent calling the proxy-backed database tool |

## Request lifecycle

1. The client submits `POST /v1/proxy/execute` with a bearer token and a tool request.
2. FastAPI validates the request body. Extra top-level fields are rejected.
3. JWT verification checks the signature and required claims (`sub`, `role`, `exp`).
4. The policy engine finds a rule for the verified role and tool. Missing rules are denied.
5. Required argument patterns, numeric bounds, and blocked patterns are evaluated.
6. A denied request is audited and returned as HTTP 403. An unexpected policy-engine exception is also denied.
7. An allowed request is forwarded to `{DOWNSTREAM_TOOL_URL}/v1/tools/{tool_name}` with the JSON arguments and delegated identity headers.
8. The outcome is audited. The proxy returns the downstream JSON result in a response envelope.
9. Middleware adds `X-Request-ID` and `X-Process-Time-Ms` to the response.

## Trust boundaries

- **Client to proxy:** treat all body fields, tool arguments, and caller-provided identity hints as untrusted. Authentication derives identity from the signed token.
- **Proxy to policy configuration:** policy files are security-sensitive configuration. Restrict who can modify them and validate changes before rollout.
- **Proxy to downstream service:** the downstream URL and network route must be controlled. The downstream service must not accept spoofable delegated headers from arbitrary clients.
- **Runtime to audit sink:** stdout/log collection is an operational boundary. Protect log access and retention; the in-process chain alone does not provide durable storage.

## Transport contract

The included forwarder sends:

- Method: `POST`
- Path: `/v1/tools/{tool_name}`
- Body: `{"arguments": {...}}`
- Headers: `X-Delegated-User` and `X-Delegated-Role`

This is a small REST contract used by the included mock service. Despite the directory name `mock_mcp`, this implementation does **not** implement the MCP JSON-RPC protocol, MCP transports, or MCP authorization specification.

## Operational behavior

- The proxy creates one shared `httpx.AsyncClient` during application lifespan and closes it on shutdown.
- The policy engine is loaded at startup. Restart the process after changing policy files; no live-reload endpoint is exposed.
- The audit chain is initialized in memory for each process start.
- `/health` reports that the process and policy engine are available. It does not probe the downstream service or model provider.
