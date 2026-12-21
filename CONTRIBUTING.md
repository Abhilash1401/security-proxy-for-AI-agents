# Contributing

Thank you for considering a contribution to Agent Guard Proxy.

## Before opening a change

- Check existing issues and pull requests for related work.
- For security vulnerabilities, follow [SECURITY.md](SECURITY.md) rather than opening a public issue.
- Keep changes focused and explain the security impact when modifying authentication, policy evaluation, forwarding, or audit behavior.

## Development setup

Requirements: Python 3.12+ and uv.

```bash
git clone https://github.com/Abhilash1401/security-proxy-for-AI-agents.git
cd security-proxy-for-AI-agents
uv sync --all-groups
```

## Validation

Run the automated tests before submitting:

```bash
uv run pytest
```

If a change affects policy behavior, include tests for both allowed and denied cases. If it affects forwarding, test downstream success and failure paths. Never use live credentials in tests.

## Pull request expectations

- Describe the problem, solution, and behavior change.
- Link related issues where applicable.
- Include tests and documentation for user-visible changes.
- Keep secrets, tokens, real customer data, and local database files out of commits.
- Avoid claiming a security guarantee that is not directly tested.
- Call out compatibility or configuration changes.

By submitting a contribution, you agree that the maintainer may review and decide whether to include it. No contributor license agreement is currently defined.
