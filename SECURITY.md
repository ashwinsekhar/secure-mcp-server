# Security policy

This is a showcase project, not a hosted service, but its authorization code is meant to be
correct. Reports are welcome.

## Reporting a vulnerability

Please report privately, not in a public issue or pull request:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability** (GitHub private vulnerability reporting).

Include what you found, the steps or a request that shows it, and what an attacker gains.
A failing test is ideal.

You can expect an acknowledgement within 7 days. Fixes are made on `main`, and the report is
credited in the release notes unless you prefer otherwise.

## Scope

- In scope: mcp-server, auth-server, the Dockerfile and compose setup, the scripts in
  `scripts/`, and the documented behaviour in `docs/`.
- Known and accepted: the items under "Not done, and why" in the README and "Accepted
  risks" in `docs/threat-model.md`. A new way to exploit one of them is still worth
  reporting.
- Out of scope: the demo users and the fake values in `.env.example`, which exist only for
  the local stack. The demo profile refuses to start with a non-local issuer.

## Supported versions

Only the latest release and `main` get fixes.
