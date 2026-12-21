# Agent Guard Proxy

> [!WARNING]
> **UNDER ACTIVE DEVELOPMENT — NOT READY FOR USE**
>
> This repository is a work in progress and is currently under development and maintenance. It is published for transparency and to document ongoing engineering work. It is **not a stable release**, **not production-ready**, and **not recommended for deployment, integration, or use with real data or credentials**. Features, APIs, configuration, and security controls may change or be incomplete. Use only isolated local test environments with synthetic data.

**A policy-enforcement boundary for tool-using AI agents.**

Agent Guard Proxy is a Python/FastAPI service that authenticates an agent's delegated identity, evaluates each tool invocation against deterministic YAML policies, records the decision in an HMAC-linked audit stream, and forwards only approved calls to a downstream tool server.

The repository includes a local SQLite tool server and a Pydantic AI example so the request path can be explored end to end without connecting to a real customer system.

> **Project status:** Experimental reference implementation. It is intended for learning, prototyping, and security testing. It has not been independently audited and is not production-ready. Read the [security notes](docs/threat-model.md) before adapting it to a real environment.

## Why this exists

AI agents can invoke tools that read or change external data. Model instructions alone are not an authorization boundary. A separate enforcement point can apply identity-aware rules before a tool call reaches the system that performs the action.

Agent Guard Proxy demonstrates that pattern:

- **Authenticate** requests with a signed JWT and derive the user and role from verified claims.
- **Authorize** tool names and arguments using compiled YAML rules with default-deny behavior.
- **Fail closed** when policy evaluation raises an exception.
- **Forward** approved calls with delegated identity headers.
- **Audit** allow, deny, and downstream-error decisions using an HMAC-linked record chain.
- **Measure** request processing time and return a request ID.

## Architecture

```mermaid
flowchart LR
    A["AI agent / client"] -->|"Bearer JWT + tool request"| P["Agent Guard Proxy"]
    P --> AUTH["JWT verification"]
    AUTH --> POLICY["YAML policy engine"]
    POLICY -->|"DENY"| D["HTTP 401 / 403"]
    POLICY -->|"ALLOW"| F["Downstream forwarder"]
    F --> T["Tool server"]
    P --> AUDIT["HMAC-linked audit stream"]
    F --> AUDIT
    T --> F
    F --> P
    P --> A
```

The included demo uses a local REST tool contract. **It is not a native MCP JSON-RPC server or transport.** See [architecture and request flow](docs/architecture.md).

## Capabilities

| Area | Current implementation |
|---|---|
| Identity | HS256/HS384/HS512 JWT verification; requires `iss`, `aud`, `sub`, `role`, `iat`, and `exp` |
| Policy | YAML role/tool allow-rules, required regex patterns, numeric bounds, blocked patterns, default deny |
| Failure behavior | Policy evaluation exceptions are denied; downstream timeouts and failures are mapped to gateway errors |
| Forwarding | HTTP POST to a configured downstream REST tool endpoint |
| Audit | SQLite-persisted JSON records with sequence linkage, HMAC integrity, and a durable head checkpoint |
| API | FastAPI `/health` and `POST /v1/proxy/execute` endpoints |
| Demo | Pydantic AI agent plus role-bounded SQLite customer tool server |
| Request controls | Bounded request bodies, UUID request IDs, and per-process per-IP execution rate limiting |
| Tests | Authentication, policy decisions, forwarding, audit integrity, and demo helper tests |

## Local development (experimental only)

### Requirements

- Python **3.12 or newer**
- [uv](https://docs.astral.sh/uv/)
- API key for at least one supported model provider only if you want to run the live agent (Groq and/or OpenRouter)

The steps below are for contributors experimenting locally. They are not deployment instructions or an indication that the project is ready for use.

### 1. Clone and install

```bash
git clone https://github.com/Abhilash1401/security-proxy-for-AI-agents.git
cd security-proxy-for-AI-agents
uv sync --all-groups
```

### 2. Configure environment

Copy the example file and generate two independent secrets:

```bash
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Use one generated value for `JWT_SECRET` and a separately generated value for `AUDIT_HMAC_KEY`. Edit `.env` locally; never commit it.

Set at least one model provider key only if you plan to run the agent example. The proxy and SQLite demo services do not need model-provider credentials.

### 3. Start the local tool server

In terminal 1:

```bash
uv run python mock_mcp/db_tool_server.py
```

The server initializes a local SQLite database with synthetic customer records and listens on `127.0.0.1:8001`.

### 4. Start the proxy

In terminal 2:

```bash
uv run python src/proxy/main.py
```

The proxy listens on `127.0.0.1:8000`.

### 5. Run the example agent

In terminal 3:

```bash
uv run python scripts/run_real_agent.py
```

Choose `intern` or `manager` when prompted. The example agent sends database tool calls to the proxy; it does not connect directly to SQLite.

To run the scripted customer-count and policy-denial checks:

```bash
uv run python scripts/run_real_agent.py --smoke-test
```

The smoke test requires both local services to be running and a configured model provider.

## API overview

### Health

```http
GET /health
```

Returns basic process and loaded-policy metadata. This endpoint is intentionally minimal and does not establish downstream readiness.

### Execute a tool

```http
POST /v1/proxy/execute
Authorization: Bearer <signed-jwt>
Content-Type: application/json
```

Example request:

```json
{
  "tool_name": "query_database",
  "agent_id": "demo-agent",
  "arguments": {
    "sql": "SELECT COUNT(*) FROM customers"
  }
}
```

The authenticated identity comes from JWT claims, not from caller-supplied JSON fields. The request schema rejects unexpected top-level fields.

Typical responses:

| Status | Meaning |
|---|---|
| `200` | Policy allowed the call and the downstream tool returned successfully |
| `401` | Missing, invalid, or expired bearer token |
| `403` | Policy denied the call or policy evaluation failed closed |
| `4xx` | Downstream tool rejected the request |
| `502` | Downstream connection, response, or service failure |
| `504` | Downstream timeout |

Interactive API documentation is available at `http://127.0.0.1:8000/docs` while the proxy is running.

## Example policy

The default policy in `policies/default_policies.yaml` grants the `intern` role read-only access to `query_database`. The `manager` role can issue selected data mutations. Both roles are blocked from the `admin_secrets` identifier; schema-destructive operations are blocked.

```yaml
version: "1.0"
default_effect: deny
roles:
  analyst:
    allowed_tools:
      search_records:
        max_numeric_limits:
          limit: 100
        blocked_patterns:
          - '(?i)ignore\\s+policy'
```

This is a demonstration of the policy format, not a universal policy template. Review the [configuration guide](docs/configuration.md) before defining rules for your own tools.

## Run tests (development validation only)

```bash
uv run pytest
```

The automated suite uses local test fixtures and mocked downstream HTTP responses; it does not require live model-provider credentials.

## Documentation

- [Architecture and request lifecycle](docs/architecture.md)
- [Configuration reference](docs/configuration.md)
- [Threat model, assumptions, and limitations](docs/threat-model.md)
- [Contributing](CONTRIBUTING.md)
- [Security vulnerability reporting](SECURITY.md)

## Security boundaries and limitations

Passing automated tests does not establish production readiness or security assurance. The test suite is a development aid, not a security certification.

This project is a reference implementation, not a complete agent-security platform.

- Regex-based policy checks are not a semantic parser for SQL or arbitrary tool languages. Policy regex execution has a timeout and size limits, but policies must still be treated as trusted configuration. Enforce permissions again in the downstream service and database.
- JWT verification checks configured issuer and audience claims as well as signature and time claims. The shared HMAC secret still requires controlled issuance, short token lifetimes, key rotation, and managed secret storage.
- The demo forwards identity using headers. The downstream service must be reachable only through trusted network paths and must independently validate or trust those headers only from the proxy.
- Request rate limiting is in-memory and per process; multi-worker or multi-replica deployments need a shared gateway or distributed limiter.
- The audit chain is persisted in a local SQLite database. Startup verifies record signatures, sequence continuity, and the durable head checkpoint; detected corruption or deletion fails closed. This is not an externally anchored or tamper-proof log service: an attacker able to replace both the database and signing key, or restore an older consistent snapshot, can defeat local-only checks. Use independent key management and external signed checkpoints for stronger assurance. The authorization decision is written before forwarding so an audit-store failure prevents the downstream action.
- The SQLite service is deliberately narrow and uses synthetic data. Do not expose it to untrusted networks or use it as a production database.
- The demo's role tokens are generated locally for demonstration. Replace this flow with your organization's identity provider before deployment.

See [the threat model](docs/threat-model.md) for explicit in-scope and out-of-scope risks.

## License

No open-source license has been added yet. Until the repository owner selects and adds a license, standard copyright applies and reuse should not be assumed.

---

Built as an educational security engineering project by [Abhilash1401](https://github.com/Abhilash1401).
