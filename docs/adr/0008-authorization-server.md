# 8. auth-server: an OAuth 2.1 authorization server for MCP clients

Date: 2026-12-09
Status: Draft (completed when the auth-server milestone lands)

This record is being written alongside the code. The sections below hold decisions already
made. The full context, the decision list and the consequences come with the last phase of
the milestone.

## Decisions so far

### Password hashing is capped

Passwords are hashed with Argon2id at OWASP's minimum parameters (m=19 MiB, t=2, p=1). Every
check holds 19 MiB while it runs. The per-address sign-in throttle does not stop a burst
spread across many addresses, so a few dozen sign-ins at once could exhaust a 768 MB
container.

A semaphore caps how many hashes run at once (`securemcp.password-hashing.max-concurrent`,
default 4, which is 76 MiB). It covers every path that computes a hash: checking a password,
the dummy check Spring Security runs for unknown usernames, and re-hashing an outdated hash.
A sign-in that finds no free slot within `max-wait` (default 200 ms) gets `503` with
`Retry-After: 1`. Its password is not evaluated, and it is not counted as a failed attempt.
A known and an unknown username get the same 503, so the cap reveals nothing about which
accounts exist.

## TODO before deployment behind the ALB

- **Client address for the sign-in throttle.** `LoginThrottle` keys on
  `request.getRemoteAddr()`. Behind the ALB, that is the ALB's own address for every user, so
  everyone would share one throttle bucket, and one attacker could lock everyone out of
  signing in for a window. The fix is to trust `X-Forwarded-For` only when the connection
  comes from the ALB's subnets: Tomcat's `RemoteIpValve` with `internal-proxies` set to those
  subnets (`server.tomcat.remoteip.*`), never a blanket `forward-headers-strategy`. Trusting
  the header from anyone else would let an attacker pick a new address per request and evade
  the throttle. This belongs to the infrastructure milestone, where the subnets are known.
  Test it with a forged `X-Forwarded-For` from outside the trusted range.
