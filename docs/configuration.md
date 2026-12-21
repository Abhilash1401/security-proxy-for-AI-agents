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
| `JWT_ALGORITHM` | `HS256` | Allowed values: `HS256`, `HS384`, `HS512` |
| `POLICY_PATH` | `policies/default_policies.yaml` | YAML policy file path |
| `FORWARD_TIMEOUT_SECONDS` | `10.0` | Downstream HTTP timeout |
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
