package dev.securemcp.mcp.auth;

import java.util.Set;
import java.util.function.Supplier;

import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

/**
 * Authorizes a request to /mcp: it needs a valid token, plus the scopes {@link ScopePolicy}
 * requires for the call that {@link McpRequestInspectionFilter} read from the body.
 * A denial with a valid token becomes a 403 insufficient_scope challenge.
 */
class ToolScopeAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

    @Override
    public AuthorizationResult authorize(Supplier<? extends Authentication> authentication,
            RequestAuthorizationContext context) {
        Authentication current = authentication.get();
        if (current == null || !current.isAuthenticated() || current instanceof AnonymousAuthenticationToken) {
            return new AuthorizationDecision(false);
        }
        Set<String> required = ScopePolicy.requiredScopes(McpCall.of(context.getRequest()));
        return new AuthorizationDecision(
                ScopePolicy.isSatisfied(required, BearerChallengeHandler.grantedScopes(current)));
    }
}
