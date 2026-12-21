# Configuration reference

Configuration is loaded by Pydantic Settings from environment variables and the local `.env` file. Environment variables take precedence over values in the file.

## Required settings

| Variable | Purpose | Guidance |
|---|---|---|
| `JWT_SECRET` | Verifies signed bearer tokens | At least 32 characters; use a high-entropy secret from a secret manager |
| `AUDIT_HMAC_KEY` | Signs audit records | Use a separate high-entropy secret; never reuse the JWT secret |
| `DOWNSTREAM_TOOL_URL` | Base URL of the tool service | Absolute HTTP(S) URL without embedded credentials, query, or fragment |

## Optional settings

| Variable | Default | Purpose |
|---|---|---|
| `AUDIT_DATABASE_PATH` | `data/audit.sqlite3` | SQLite file used for durable audit records and the chain-head checkpoint |
| `JWT_ALGORITHM` | `HS256` | Allowed values: `HS256`, `HS384`, `HS512` |
| `JWT_ISSUER` | `agent-guard-proxy` | Required issuer claim; other issuers are rejected |
| `JWT_AUDIENCE` | `agent-guard-clients` | Required audience claim; other audiences are rejected |
| `MAX_REQUEST_BODY_BYTES` | `1048576` | Maximum complete HTTP request body (1 MiB); allowed range 1 KiB–10 MiB |
| `RATE_LIMIT_REQUESTS` | `120` | Maximum proxy execution requests per client IP per window |
| `RATE_LIMIT_WINDOW_SECONDS` | `60` | Sliding-window duration; allowed range 1–3600 seconds |
| `POLICY_PATH` | `policies/default_policies.yaml` | YAML policy file path |
| `FORWARD_TIMEOUT_SECONDS` | `10.0` | Downstream HTTP timeout; allowed range 0.1–60 seconds |
| `LOG_LEVEL` | `INFO` | Application log-level setting |
| `GROQ_API_KEY` | unset | Optional credential for the example agent |
| `GROQ_MODEL` | `openai/gpt-oss-20b` | Model used by the example agent |
| `OPENROUTER_API_KEY` | unset | Optional fallback/provider credential |
| `OPENROUTER_MODEL` | `nvidia/nemotron-3.5-lightning:free` | Fallback model used by the example agent |

At least one model provider key is required only for `scripts/run_real_agent.py`. The proxy and local SQLite service do not call a model provider.

## Local setup

```bash
cp .env.example .env
```

Generate independent secrets:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Paste the first value into `JWT_SECRET` and the second into `AUDIT_HMAC_KEY`. Keep `.env` out of version control.

## Policy format

The policy engine supports:

- `default_effect: deny` as the intended baseline.
- `roles.<role>.allowed_tools.<tool>` to declare an allowed role/tool pair.
- `required_patterns` to validate named string arguments with regular expressions.
- `min_numeric_limits` and `max_numeric_limits` to constrain named numeric arguments.
- `blocked_patterns` at the global or per-tool rule level. Pattern matching recursively inspects string values and dictionary keys in the arguments.

Example:

```yaml
version: "1.0"
default_effect: deny
global_blocked_patterns: []
roles:
  analyst:
    allowed_tools:
      search_records:
        required_patterns:
          query: '^.{1,200}$'
        max_numeric_limits:
          limit: 100
        blocked_patterns:
          - '(?i)restricted_field'
```

A required pattern must match its argument. A configured numeric bound also makes that argument mandatory. Unknown roles and tools are denied.

**Important:** the engine evaluates configured patterns and numeric bounds; it does not understand the semantics of arbitrary tool arguments. Do not treat regular expressions as a substitute for parameterized queries, downstream authorization, or domain-specific validation.


## Tool argument request limits

The proxy validates the complete `arguments` tree before policy evaluation and forwarding:

| Limit | Maximum |
|---|---:|
| Top-level argument keys | 128 |
| Total argument values visited | 512 |
| Nested object/list depth | 12 |
| String value length | 4,096 characters |
| Object key length | 128 characters |
| Integer magnitude | 256 bits |

Non-finite floating-point values and non-JSON-compatible values are rejected. These bounds reduce avoidable memory, CPU, and regex-processing exposure; they are not a substitute for an ingress request-body limit at the reverse proxy or ASGI server.


## Runtime request protections

The ASGI middleware buffers each request only up to `MAX_REQUEST_BODY_BYTES`, rejects larger bodies with HTTP 413, validates or replaces caller-supplied request IDs with UUIDs, and applies a per-client-IP sliding-window limit to `POST /v1/proxy/execute` (HTTP 429 with `Retry-After`). The limiter is in-memory and per process: it is not shared across workers or replicas and is not a substitute for an API gateway/WAF limit. Do not trust forwarded client-IP headers unless a separately configured trusted-proxy layer validates them.

JWT verification requires `iss`, `aud`, `sub`, `role`, `iat`, and `exp`. Configure the issuer and audience to match the token issuer and this proxy's intended client population. The local example agent mints matching development tokens; replace that mechanism with a real identity provider before any deployment assessment.

Policy regular expressions use the `regex` engine with a 20 ms per-match timeout, a 256-character pattern limit, and a 64-pattern per-rule limit. A timeout fails closed. This reduces, but does not eliminate, policy-authoring risk; only trusted maintainers should be able to modify policy files.
