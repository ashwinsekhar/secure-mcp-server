package dev.securemcp.auth.server;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;

/**
 * For the machine-facing endpoints (token and later registration): a request whose client
 * could not be authenticated, e.g. a public client without a code_verifier, gets the OAuth
 * error RFC 6749 5.2 defines, never a redirect to the sign-in page.
 */
final class InvalidClientEntryPoint implements AuthenticationEntryPoint {

    private static final byte[] BODY = "{\"error\":\"invalid_client\"}".getBytes(StandardCharsets.UTF_8);

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException exception)
            throws IOException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        response.getOutputStream().write(BODY);
    }
}
