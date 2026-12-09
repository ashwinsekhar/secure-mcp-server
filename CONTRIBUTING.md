# Contributing

Issues and pull requests are welcome. A few rules keep the project what it is meant to be:

- **Build and test:** `./mvnw verify` (Docker is needed for Testcontainers). For anything
  touching the stack or auth, also run `scripts/smoke-test.sh` (or `.ps1`) and
  `scripts/inspector-e2e.sh`.
- **Small commits.** One logical change each, with an imperative message that says why,
  e.g. "Reject tokens with wrong audience (RFC 8707)". Tests go in the same commit as the
  code they test.
- **Dependencies.** Say in the commit message why a new one is needed.
- **Design decisions.** Record each one as a short ADR in `docs/adr/`.
- **Numbers.** Every number in the README comes from a run in this repo, with its date and
  the command that reproduces it.
- **Clean room.** Contribute only code and data you have the right to share. Nothing from
  an employer's or client's systems.
- **Security issues:** do not open a public issue; see [SECURITY.md](SECURITY.md).

By contributing, you agree that your contributions are licensed under the Apache License 2.0
(see [LICENSE](LICENSE)).
