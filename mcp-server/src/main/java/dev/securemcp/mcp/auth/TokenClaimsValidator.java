package dev.securemcp.mcp.auth;

import java.util.List;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Checks Spring's standard validators do not: the token is for this server (RFC 8707
 * audience), it expires, and it names a user the audit log can record.
 */
class TokenClaimsValidator implements OAuth2TokenValidator<Jwt> {

    // Same limits as the audit_events and reservations columns.
    static final int MAX_SUBJECT = 255;
    static final int MAX_CLIENT_ID = 2048;

    private final String resource;

    TokenClaimsValidator(String resource) {
        this.resource = resource;
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        List<String> audience = jwt.getAudience();
        if (audience == null || !audience.contains(resource)) {
            // RFC 8707 / MCP authorization: a token issued for another resource must not work
            // here, or any server the user ever authorized could replay its tokens to us.
            return invalid("The token was not issued for this resource");
        }
        if (jwt.getExpiresAt() == null) {
            return invalid("The token has no expiry");
        }
        String subject = jwt.getSubject();
        if (subject == null || subject.isBlank() || subject.length() > MAX_SUBJECT) {
            return invalid("The token has no usable subject");
        }
        String clientId = jwt.getClaimAsString("client_id");
        String azp = jwt.getClaimAsString("azp");
        if ((clientId != null && clientId.length() > MAX_CLIENT_ID) || (azp != null && azp.length() > MAX_CLIENT_ID)) {
            return invalid("The token's client identifier is too long");
        }
        return OAuth2TokenValidatorResult.success();
    }

    private static OAuth2TokenValidatorResult invalid(String description) {
        return OAuth2TokenValidatorResult.failure(new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, description, null));
    }
}
