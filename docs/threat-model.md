# Threat model

Scope: mcp-server and auth-server as they run today, locally and in CI. The AWS deployment
(ALB, WAF, ECS) is not built yet. Items that depend on it are marked **deployment**.

Every mitigation below names the test or script that checks it. ADR numbers refer to
`docs/adr/`.

## What is worth protecting

| Asset | Where it lives | Why it matters |
|---|---|---|
| Stock levels and reservations | Postgres, schema `public` | Writes change real stock; reads may be business-sensitive |
| Audit log | Postgres, `audit_events` | Records who did what, so it must not be forgeable |
| User passwords | Postgres, schema `auth`, Argon2id hashes | Account takeover |
| Signing keys | Postgres, `auth.signing_keys`, private halves encrypted | Whoever has one can mint any token |
| Key encryption key (KEK) | Environment of auth-server only | Decrypts the signing keys |
| Refresh tokens and codes | Postgres, `auth.oauth2_authorization`, **plain text** | Live access for up to 30 days |
| Access tokens | Held by clients, 10 minutes | Direct access to tools |

## Trust boundaries

1. **Client to mcp-server.** Everything in a request is untrusted: the JSON-RPC body,
   headers (`Mcp-Name`, `Origin`, `Host`) and the token.
2. **Browser to auth-server.** Sign-in, consent and the account page. The user is
   authenticated by a session cookie. Every other site in the browser is hostile.
3. **Client to auth-server.** The token, registration and revocation endpoints. All clients
   are public, so a `client_id` proves nothing on its own.
4. **auth-server to the internet.** Fetching Client ID Metadata Documents. This is the only
   outbound request either service makes to an address chosen by someone else.
5. **Services to Postgres.** Trusted, but a database leak is considered below.

## Threats and mitigations

### Token misuse at mcp-server

| Threat | Mitigation | Checked by |
|---|---|---|
| A token issued for another server is replayed here | `aud` must contain this server's canonical URI (RFC 8707) | `McpAuthorizationTest.tokenForAnotherResourceIsInvalid` |
| A token from another issuer, or an `iss` that merely looks the same | Exact `iss` match | `tokenFromAnotherIssuerIsInvalid`, `issuerMustMatchExactlyNotJustByPrefixOrSlash` |
| `alg: none`, HS256 signed with the public key, or an unknown key | RS256 only, keys from the JWKS | `unsignedTokenWithAlgNoneIsInvalid`, `hs256TokenSignedWithThePublicKeyIsInvalid`, `tokenSignedByAKeyNotInTheJwksIsInvalid` |
| Floods of unknown `kid`s make the server hammer the JWKS | Refetch budget | `manyUnknownKidsAreEach401AndCannotMakeTheServerHammerTheJwksEndpoint` |
| A token in a URL ends up in logs | Query-string tokens get 400 | `tokenInTheQueryStringIsRefused` |
| A read token calls a write tool | Scope decided from the JSON-RPC body; one 403 lists every needed scope | `McpAuthorizationTest` scope tests, `ScopePolicyTest` |
| `Mcp-Name` says a read tool, the body calls `reserve_stock` | A mismatch is rejected with 400 | `McpAuthorizationTest.mcpNameClaimingAReadToolCannotSmuggleAWriteCall`, `McpToolsIntegrationTest.toolNameHeaderMustMatchTheBody` |
| DNS rebinding from a web page to a local server | `Origin` allowlist (localhost only by default) | `OriginValidationTest`, conformance `dns-rebinding-protection` |
| A retried reservation reserves twice | Idempotency key; a reused key with a different request is refused | `McpToolsIntegrationTest.reserveIsIdempotentPerKeyAndRefusesAKeyReusedForADifferentRequest` |
| Someone writes audit events in another user's name | Only a verified token's `sub` and `client_id` are recorded | ADR 0007, smoke tests check the actors |

### Sign-in and consent (browser)

| Threat | Mitigation | Checked by |
|---|---|---|
| Password guessing | Throttle per address and per username; never a lockout, so nobody can lock a user out | `LoginThrottleTest`, `SignInTest`, `SignInAddressThrottleTest` |
| Many sign-ins at once exhaust memory (19 MiB per Argon2id hash) | At most 4 hashes at once; others get 503 without evaluating the password | `SignInCapacityTest`, `BoundedPasswordEncoderTest` |
| Account enumeration | A wrong password and an unknown user get the same answer, and so do a known and an unknown user when the server is busy | `SignInTest`, `SignInCapacityTest` |
| Cross-site sign-in or consent | CSRF token on both forms (Spring exempts its consent POST; we add it back) | `SignInTest.signInNeedsTheCsrfToken`, `ConsentTest.consentCannotBeSubmittedWithoutTheCsrfToken` |
| Clickjacking the consent page | CSP `frame-ancestors 'none'` and `X-Frame-Options: DENY` | `ConsentTest`, `SignInTest` (response headers) |
| A forged consent form grants `audit:read` to a clerk | Role rule enforced again at token time | `ConsentTest.aForgedConsentFormStillCannotGrantAuditRead` |
| A demoted user keeps `audit:read` | Narrowed on every refresh | `ConsentTest.anAuditorMayGrantAuditReadAndLosesItWithTheRole` |
| A misleading client name | Consent shows the `client_id` (URL for CIMD) next to the claimed name | `ConsentTest.theFirstRequestShowsWhoIsAskingAndForWhat`, `ClientMetadataDocumentTest` |

### The OAuth flow (clients)

| Threat | Mitigation | Checked by |
|---|---|---|
| A stolen authorization code | PKCE S256 required; codes live 60 s and work once, and reuse revokes what was issued | `AuthorizationCodeFlowTest.aCodeWorksOnceAndReusingItRevokesWhatItIssued` |
| Mix-up between authorization servers | `iss` on every redirect (RFC 9207) | `AuthorizationCodeFlowTest`, `scripts/inspector-e2e.sh` |
| A code sent to an attacker's redirect | Exact redirect match; custom schemes refused; errors about the client never redirect | `ClientUrisTest`, `AuthorizationCodeFlowTest` |
| A stolen refresh token | Rotation; reuse of a spent token revokes the family; 7-day idle and 30-day absolute limits | `RefreshTokenTest` |
| One client uses or revokes another's token | The grant and revocation check the token's client | `RefreshTokenTest.anotherClientCannotUseTheRefreshToken`, `aClientCannotRevokeAnotherClientsToken` |
| A token for one resource used to get one for another | Refresh must repeat the bound resource | `RefreshTokenTest.theResourceMustBeTheOneBoundAtSignInAndARefusalSpendsNothing` |
| A client registers as confidential, or with other grants | DCR and CIMD force the public-client shape | `DynamicRegistrationTest`, `MetadataDocumentParsingTest` |
| Registration spam fills the clients table | 10 per address and 200 in total per hour; unused clients deleted after 24 h; DCR can be turned off | `RegistrationRateLimitFilterTest`, `DynamicRegistrationTest` |

### Server-side request forgery through metadata documents

The `client_id` is a URL that auth-server fetches. Mitigations (ADR 0008):

- only signed-in users trigger a fetch, and only at `/authorize`;
- https on port 443 and a host name, no IP literals, user info or query;
- every resolved address must be public, and the connection uses exactly the checked
  addresses, so DNS rebinding cannot swap in an internal one;
- no redirects, 3 s in total, 5 KiB, JSON, status 200 only, 8 fetches at once.

Checked by `PublicAddressesTest`, `ClientUrisTest`, `MetadataDocumentFetcherTest`
(`redirectsAreNotFollowed`, `aServerThatTricklesIsCutOffAtTheTotalDeadline`,
`oneInternalAddressAmongPublicOnesRefusesTheHost`, ...), and `ClientMetadataDocumentTest`.
**Deployment:** an egress security group limited to port 443, as a second layer.

### Keys and configuration

| Threat | Mitigation | Checked by |
|---|---|---|
| A database leak exposes the signing keys | Private halves encrypted with AES-256-GCM under the KEK, which never reaches the database | `KeyEncryptionTest`, `SigningKeyRotationTest.privateKeysAreStoredEncryptedUnderTheConfiguredKey` |
| A row is planted in `signing_keys` to publish an attacker's key | The authenticated data covers the kid and public JWK; rows that fail to decrypt are refused | `KeyEncryptionTest.aCiphertextMovedToAnotherRowCannotBeDecrypted`, `SigningKeyRotationTest.aPublicKeySwappedInTheDatabaseIsNeverPublished` |
| Key rotation breaks tokens in flight | Next key published a day ahead; previous key kept for 30 days | `SigningKeyRotationTest`, `JwksKeyRotationTest` |
| Demo passwords and insecure cookies in a deployment | Demo profile off by default and refused unless the issuer is localhost | `DemoProfileGuardTest`, `scripts/check-demo-profile-guard.sh` in CI |
| A default issuer or audience nobody chose | `issuer`, `resources`, `resource` and the KEK have no defaults | `AuthPropertiesTest`, `SigningKeyPropertiesTest.theEncryptionKeyIsRequired` |

## Accepted risks

These are known and not mitigated here. The README lists them under "Not done, and why".

- **Plain-text tokens in the database.** Anyone who can read `auth.oauth2_authorization`
  can use the live refresh tokens there. Fixing it means replacing Spring's authorization
  service.
- **Access tokens outlive revocation** at mcp-server by up to 10 minutes, because it
  validates tokens locally.
- **Rate limits are per instance.** The sign-in throttle and the registration limits live
  in memory.
- **Deployment:** behind a load balancer, the throttles see the balancer's address until
  `X-Forwarded-For` is trusted from its subnets only (ADR 0008 TODO).
- **Deployment:** mcp-server accepts http issuer and resource URLs. Enforcing https is
  planned for the deployment milestone (ADR 0007).
- **No multi-factor sign-in.**
- **Bearer tokens are not sender-constrained** (no DPoP). A stolen access token works
  for its 10 minutes.
