# Threat model and security limitations

## Purpose

This document describes the intended security boundary of the current reference implementation. It is not a certification, penetration-test report, or guarantee that all attacks are prevented.

## Assets to protect

- Data and operations exposed by downstream tools.
- User identity and delegated role claims.
- JWT signing and audit HMAC keys.
- Policy configuration and deployment settings.
- Audit records used for investigation.

## Trust assumptions

- The JWT signing key is controlled by a trusted issuer and is not available to agents or end users.
- Only trusted operators can modify the policy file and runtime configuration.
- The proxy-to-tool-server network path is controlled.
- The downstream tool server does not trust delegated identity headers from arbitrary network clients.
- Host, dependency, and log infrastructure are maintained by the deployer.

## In-scope controls demonstrated

| Threat | Demonstrated control | Important caveat |
|---|---|---|
| Forged or expired bearer token | JWT signature and expiry validation | Shared-secret key management and issuer governance remain external |
| Caller attempts to set their own role in JSON | Strict request schema rejects unexpected top-level fields | Downstream services still need their own authorization model |
| Unknown role or tool | Default-deny policy lookup | Policy quality depends on operator review |
| Argument violates configured rule | Required regex, numeric bounds, blocked patterns | Regex rules are not a semantic parser |
| Policy engine throws an exception | Request is denied | Alerting and incident response are external |
| Downstream service is unavailable | Timeout and gateway error mapping | Availability and retries are not fully managed |
| Audit record is altered or deleted | SQLite-backed HMAC chain, sequence checks, and durable head checkpoint verified at startup | Local database and key remain within one trust boundary; coordinated replacement or rollback to an older consistent snapshot is not detected without an external checkpoint |

## Out of scope / not yet implemented

- Native MCP protocol support, MCP tool discovery, or MCP transport security.
- OAuth/OIDC issuer discovery, JWKS rotation, asymmetric JWT verification, token revocation, or tenant isolation.
- Fine-grained resource-level authorization beyond configured argument rules.
- Semantic SQL parsing, query planning, or universal prompt-injection detection.
- Independent external checkpointing, remote log signing, retention controls, alerting, or SIEM integration.
- Rate limiting, quotas, concurrency controls, circuit breakers, and distributed deployment coordination.
- TLS termination, service-to-service mTLS, network segmentation, and production secret management.
- A full sandbox for arbitrary tools or untrusted code.

## Deployment guidance

Before using this pattern with a real system:

1. Put the proxy and downstream service on a private network; expose only the intended ingress.
2. Use HTTPS at the ingress and authenticate the proxy to downstream services, preferably with mTLS or a workload identity.
3. Use a trusted identity provider, short-lived tokens, key rotation, and least-privilege roles.
4. Enforce authorization again inside each downstream tool and at the data store. Never rely on the proxy as the only control.
5. Replace regex-only checks with schema-aware, tool-specific validation and parameterized database operations.
6. Ship audit events to a protected external log platform; restrict access and configure retention and alerting.
7. Add abuse controls, monitoring, operational health checks, and recovery procedures.
8. Run security testing against the complete deployment, including downstream services and identity infrastructure.

## Reporting a vulnerability

Please follow the private reporting guidance in [SECURITY.md](../SECURITY.md). Do not publish credentials, customer data, or exploit details in a public issue.
