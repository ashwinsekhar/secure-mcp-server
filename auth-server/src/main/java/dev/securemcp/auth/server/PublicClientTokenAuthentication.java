package dev.securemcp.auth.server;

import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.util.StringUtils;

/**
 * Identifies a public client on a refresh or a revocation request. A public client has no
 * secret, and Spring Authorization Server only recognises one on a code exchange (where
 * PKCE proves it). Here the token itself is the proof: a refresh token is bound to the
 * client, single use and rotated ({@link RefreshTokenPolicy}), and both the grant and the
 * revocation check that the token belongs to this client. This only names the client.
 */
final class PublicClientTokenAuthentication {

    /** Which kind of request the client was named on. */
    private static final String PURPOSE = "public_client_purpose";
    private static final String REFRESH = "refresh";
    private static final String REVOCATION = "revocation";

    private PublicClientTokenAuthentication() {
    }

    /**
     * grant_type=refresh_token at the token endpoint, or any POST to the revocation endpoint,
     * with a client_id and no client credentials.
     */
    static final class Converter implements AuthenticationConverter {

        private final String revocationEndpoint;

        Converter(String revocationEndpoint) {
            this.revocationEndpoint = revocationEndpoint;
        }

        @Override
        public Authentication convert(HttpServletRequest request) {
            String purpose = purpose(request);
            if (purpose == null
                    || request.getHeader(HttpHeaders.AUTHORIZATION) != null
                    || request.getParameter(OAuth2ParameterNames.CLIENT_SECRET) != null) {
                return null;
            }
            String[] clientIds = request.getParameterValues(OAuth2ParameterNames.CLIENT_ID);
            if (clientIds == null) {
                return null;
            }
            if (clientIds.length != 1 || !StringUtils.hasText(clientIds[0])) {
                throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_REQUEST);
            }
            return new OAuth2ClientAuthenticationToken(clientIds[0], ClientAuthenticationMethod.NONE, null,
                    Map.of(PURPOSE, purpose));
        }

        private String purpose(HttpServletRequest request) {
            if (revocationEndpoint.equals(request.getServletPath()) && "POST".equals(request.getMethod())) {
                return REVOCATION;
            }
            if (AuthorizationGrantType.REFRESH_TOKEN.getValue().equals(request.getParameter(OAuth2ParameterNames.GRANT_TYPE))) {
                return REFRESH;
            }
            return null;
        }
    }

    /** Accepts a registered public client (that may use refresh tokens, if refreshing). */
    static final class Provider implements AuthenticationProvider {

        private final RegisteredClientRepository clients;

        Provider(RegisteredClientRepository clients) {
            this.clients = clients;
        }

        @Override
        public Authentication authenticate(Authentication authentication) {
            OAuth2ClientAuthenticationToken request = (OAuth2ClientAuthenticationToken) authentication;
            Object purpose = request.getAdditionalParameters().get(PURPOSE);
            if (!ClientAuthenticationMethod.NONE.equals(request.getClientAuthenticationMethod())
                    || !(REFRESH.equals(purpose) || REVOCATION.equals(purpose))) {
                return null;
            }
            RegisteredClient client = clients.findByClientId(request.getPrincipal().toString());
            if (client == null || !client.getClientAuthenticationMethods().contains(ClientAuthenticationMethod.NONE)
                    || (REFRESH.equals(purpose)
                            && !client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.REFRESH_TOKEN))) {
                throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_CLIENT);
            }
            return new OAuth2ClientAuthenticationToken(client, ClientAuthenticationMethod.NONE, null);
        }

        @Override
        public boolean supports(Class<?> authentication) {
            return OAuth2ClientAuthenticationToken.class.isAssignableFrom(authentication);
        }
    }
}
