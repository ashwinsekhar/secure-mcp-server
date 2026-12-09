package dev.securemcp.auth.clients;

import java.io.IOException;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * At the authorization endpoint, before Spring Authorization Server looks the client up:
 * if the client_id is a metadata document URL, makes sure the client is registered from a
 * fresh copy of its document. This is the only place documents are fetched.
 *
 * <p>If the document cannot be used, the request ends here with a plain 400: the redirect
 * URIs are not known to be trustworthy, so nothing is redirected anywhere.
 *
 * <p>Documents are fetched only for a signed-in user: anyone else is sent to sign in first,
 * as Spring would, and comes back here. Strangers cannot make this server fetch URLs.
 */
public final class MetadataDocumentResolutionFilter extends OncePerRequestFilter {

    private final String authorizationEndpoint;
    private final ClientMetadataDocuments documents;
    private final AuthenticationEntryPoint signIn;
    private final RequestCache requestCache = new HttpSessionRequestCache();

    public MetadataDocumentResolutionFilter(String authorizationEndpoint, ClientMetadataDocuments documents,
            AuthenticationEntryPoint signIn) {
        this.authorizationEndpoint = authorizationEndpoint;
        this.documents = documents;
        this.signIn = signIn;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        // Authorization requests only; the consent form posts to the same endpoint without response_type.
        return !authorizationEndpoint.equals(request.getServletPath())
                || request.getParameter(OAuth2ParameterNames.RESPONSE_TYPE) == null
                || !ClientUris.looksLikeDocumentUrl(request.getParameter(OAuth2ParameterNames.CLIENT_ID));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String[] clientIds = request.getParameterValues(OAuth2ParameterNames.CLIENT_ID);
        if (clientIds.length != 1) {
            plain(response, HttpServletResponse.SC_BAD_REQUEST, "Exactly one client_id is needed.");
            return;
        }
        Authentication user = SecurityContextHolder.getContext().getAuthentication();
        if (user == null || !user.isAuthenticated() || user instanceof AnonymousAuthenticationToken) {
            requestCache.saveRequest(request, response);
            signIn.commence(request, response, null);
            return;
        }
        switch (documents.resolve(clientIds[0])) {
            case READY -> chain.doFilter(request, response);
            case BUSY -> {
                response.setHeader(HttpHeaders.RETRY_AFTER, "1");
                plain(response, HttpServletResponse.SC_SERVICE_UNAVAILABLE,
                        "Too many client metadata documents are being fetched. Try again in a moment.");
            }
            case REFUSED -> plain(response, HttpServletResponse.SC_BAD_REQUEST,
                    "The application's metadata document could not be fetched or is not acceptable.");
        }
    }

    /** Never redirected: the client's redirect URIs are not trusted at this point. */
    private static void plain(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        response.setContentType("text/plain;charset=UTF-8");
        response.getWriter().write(message);
    }
}
