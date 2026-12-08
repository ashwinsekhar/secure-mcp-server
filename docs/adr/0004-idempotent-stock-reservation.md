# 4. Idempotent stock reservation

Date: 2026-12-07
Status: Accepted

## Context

`reserve_stock` is called by LLM clients over HTTP. Calls time out, clients retry, and a
model may repeat a call it is unsure about. Without protection, each retry reserves stock
again. The caller supplies an `idempotency_key`; the server must make a repeated call with
the same key safe.

Requirements: the same key with the same request returns the original result without
reserving again; the same key with a different request is refused; concurrent requests with
one key reserve exactly once; key and stock change are committed together.

## Decision

**Key scope: per client and per user.** A `reservations` table (V5) has
`UNIQUE NULLS NOT DISTINCT (client_id, actor, idempotency_key)`. The first draft scoped keys
per client only. That lets one user of a client claim another user's key first, if keys are
predictable (`order-1234-line-1`), and so block the owner's first attempt with a conflict,
or, for an identical request, hand back a reservation the owner never made. Adding the actor
(the token subject) to the scope makes every user's keys their own. Two users of one client
who pick the same key get two independent reservations.

`NULLS NOT DISTINCT` (Postgres 15+) matters while `client_id` is NULL for anonymous callers:
a plain `UNIQUE` treats NULLs as distinct, and anonymous callers would get no idempotency.

**Stored per key:** the request (SKU, warehouse, quantity), a SHA-256 fingerprint of it, the
result (`RESERVED` or `INSUFFICIENT_STOCK`) and `created_at`.

**Fingerprint.** SHA-256 over a versioned, length-prefixed encoding of SKU, warehouse and
quantity (`v1|7:TL-2001|5:NORTH|1:3|`). Length prefixes make the encoding unambiguous; the
version prefix lets it change later. The fingerprint is what decides "same request"; the
plain columns are kept so a human can read the row.

**One transaction** (`ReservationService.reserve`, READ COMMITTED):

1. Look up the key for this client and actor. If found, replay or refuse (below).
2. Lock the stock row (`SELECT ... FOR UPDATE`) and read `available`. No row: not stocked.
3. Decide the result and `INSERT ... ON CONFLICT ON CONSTRAINT ... DO NOTHING`.
4. If the insert did nothing, a concurrent request with the same key committed first:
   re-read its row and replay or refuse.
5. If the result is `RESERVED`, increase `reserved` (conditional update, under the lock).
6. Write the audit event.

**Replay or refuse.** Same fingerprint: return the stored result with `replayed: true` and
change nothing. Different fingerprint: refuse, without revealing the original request. The
service also checks that the stored actor is the caller before replaying. The lookup is
already scoped to the actor, so this cannot fail today; it is a second safeguard so that a
future change to the lookup cannot hand one user's reservation to another.

**Results are final per key.** `INSUFFICIENT_STOCK` is recorded and replayed too, even if
stock arrives later. A retry with the same key means "the same attempt"; a new attempt needs
a new key. This keeps the rule simple and makes the outcome of a key fixed once known.

**Not stocked is not recorded.** When the SKU or warehouse is unknown, or the item is not
stocked in that warehouse, nothing is stored under the key (step 2 returns before step 3).
The same key can therefore succeed later: after a typo is fixed, or after the item starts
being stocked there. This is deliberate: there was no reservation attempt against real stock
to make final, and recording it would turn a typo into a key that can never be used.

**Concurrency.** The unique index is the lock on the key: Postgres makes a second insert of
the same key wait for the first transaction to commit or roll back. With the same request
both transactions also lock the same stock row, so the second waits there and then finds
the key taken. Each transaction locks one stock row, then one key, and never waits while
holding a key, so these transactions cannot deadlock each other. READ COMMITTED is required:
step 4 must see the row the other transaction just committed, which REPEATABLE READ would
hide. `ReservationConcurrencyTest` races 10 identical requests and 2 conflicting ones
against a real Postgres, five times each.

**Audit.** Every outcome the service produces is audited inside the same transaction, so a
reservation never exists without its audit event. Calls that fail before the service
(invalid arguments) or with an unexpected error are audited by the tool afterwards, outside
the rolled-back transaction.

## Alternatives considered

- **Keys unique per client only.** Simpler, but open to key squatting between users of the
  same client (see above).
- **Reserve first, then insert the key, roll back on conflict.** Does the stock update
  before knowing whether the request is a duplicate; correct only by rolling back, and every
  lost race does extra work.
- **Advisory lock on a hash of the key.** Works, but adds a second locking mechanism next to
  the unique constraint that has to exist anyway.
- **Key store in Redis.** Not atomic with the stock update in Postgres: a crash between the
  two writes either loses the key (double reservation on retry) or loses the reservation.
- **Insert the key first with a placeholder result.** Needs a nullable or "pending" result
  column that must never be committed in that state.

## Consequences

- Keys are kept forever for now. A retention job will expire them after a window (for
  example 24 hours). After expiry the key is free again: a very late retry with it reserves
  again instead of replaying. The window must be longer than any client's retry horizon.
- Calls that the MCP SDK rejects for not matching the input schema never reach the tool, so
  they are not audited. The SDK offers no hook before that validation. Accepted.
- When authorization lands, `client_id` will be set and actors will be real token subjects.
  Rows written by anonymous callers keep `client_id` NULL and actor `anonymous`.
