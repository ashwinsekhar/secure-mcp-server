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

### Signing keys are persisted, encrypted and rotated

Access tokens are signed with RS256 keys kept in the `signing_keys` table. Each key moves
through four states: next, then current, then previous, then retired.

- **next** is published in the JWKS for at least `publish-ahead` (1 day) before it signs.
  Resource servers therefore already hold it when the first token it signed arrives.
- **current** signs every token. Its private half is the only one in memory.
- **previous** stays published for one more `rotation-interval` (30 days) after it stops
  signing. That is far longer than the 10-minute token lifetime. Startup fails unless
  `rotation-interval` is longer than `access-token-ttl` plus `refresh-interval`.
- **retired** is unpublished, and its private half is erased from the row.

The private halves are stored as AES-256-GCM ciphertext under a key encryption key (KEK). The
KEK comes from the environment, has no default and never goes to the database. The
authenticated data covers the kid and the exact public JWK. Every published key is decrypted
when it is loaded, so a row edited or added by someone with database access but without the
KEK is refused, never published. Each row records the KEK's fingerprint, so a wrong KEK
fails startup with a message naming the setting. KEK rotation is not built: `kek_id` leaves
room for it.

Every instance reloads the keys and checks for rotation every `refresh-interval` (5 minutes).
A Postgres advisory lock (`pg_advisory_xact_lock`) makes exactly one instance carry out a
given rotation. A unique index allows at most one next, one current and one previous key.
Until an instance reloads, it keeps signing with the old current key, which is still
published as previous, so its tokens verify everywhere.

The signer picks the one key with a private half loaded. This is our own `JwtEncoder`;
Spring's default refuses to choose when the JWK source holds more than one RSA key.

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
