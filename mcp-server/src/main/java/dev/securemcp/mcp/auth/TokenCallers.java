package dev.securemcp.mcp.auth;

import dev.securemcp.mcp.caller.Caller;
import org.springframework.security.oauth2.jwt.Jwt;

/** The caller a validated token speaks for: the user ("sub") and the OAuth client acting for them. */
public final class TokenCallers {

    private TokenCallers() {
    }

    /**
     * actor = "sub"; client = "client_id" (RFC 9068, what Spring Authorization Server issues),
     * else "azp" (OpenID Connect), else unknown. Lengths were checked by {@link TokenClaimsValidator}.
     */
    public static Caller from(Jwt jwt) {
        String clientId = jwt.getClaimAsString("client_id");
        if (clientId == null) {
            clientId = jwt.getClaimAsString("azp");
        }
        return new Caller(jwt.getSubject(), clientId);
    }
}
