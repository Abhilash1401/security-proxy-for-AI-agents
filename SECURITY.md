# Security policy

## Supported status

This repository is an experimental reference implementation. Security fixes are considered for the current default branch; no formal release support or response-time SLA is provided.

## Reporting a vulnerability

Please do **not** publish credentials, exploit instructions, or sensitive findings in a public issue.

Use GitHub's **Private vulnerability reporting** feature for this repository if it is enabled. If it is unavailable, contact the repository maintainer through the GitHub profile and request a private disclosure channel.

Include, where possible:

- A concise description of the affected component and version/commit.
- Impact and prerequisites.
- Reproduction steps using synthetic or non-sensitive data.
- Any suggested mitigation.

Please allow the maintainer reasonable time to investigate and prepare a fix before public disclosure.

## Secret exposure

If a token, API key, password, or signing key is committed or shared accidentally, revoke or rotate it immediately. Removing it from a later commit does not invalidate the exposed credential; history may retain it.
