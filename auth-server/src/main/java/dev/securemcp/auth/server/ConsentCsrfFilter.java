package dev.securemcp.auth.server;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;
import org.springframework.security.web.csrf.XorCsrfTokenRequestAttributeHandler;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Requires the CSRF token on the consent form's POST to the authorization endpoint.
 *
 * <p>Spring Authorization Server exempts all of its endpoints from CSRF protection and relies
 * on the consent form's state, which is single use and bound to the signed-in user's pending
 * request; the session cookie is also SameSite=Lax. Consent hands a client access, so this
 * adds the same check every other form here has: the token the consent page was rendered
 * with, from the session (the browser-facing chain issues and stores it).
 */
final class ConsentCsrfFilter extends OncePerRequestFilter {

    private final CsrfTokenRepository tokens = new HttpSessionCsrfTokenRepository();
    private final XorCsrfTokenRequestAttributeHandler resolver = new XorCsrfTokenRequestAttributeHandler();

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !(HttpMethod.POST.matches(request.getMethod())
                && AuthorizationServerConfiguration.AUTHORIZATION_ENDPOINT.equals(request.getServletPath()));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        CsrfToken expected = tokens.loadToken(request);
        String presented = expected == null ? null : resolver.resolveCsrfTokenValue(request, expected);
        if (presented == null || !MessageDigest.isEqual(expected.getToken().getBytes(StandardCharsets.UTF_8),
                presented.getBytes(StandardCharsets.UTF_8))) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN, "Invalid CSRF token");
            return;
        }
        chain.doFilter(request, response);
    }
}
