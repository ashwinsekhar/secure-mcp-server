package dev.securemcp.auth;

import static dev.securemcp.auth.OAuthClient.authorize;
import static dev.securemcp.auth.OAuthClient.authorizeParameters;
import static dev.securemcp.auth.OAuthClient.authorizePath;
import static dev.securemcp.auth.OAuthClient.location;
import static dev.securemcp.auth.OAuthClient.query;
import static dev.securemcp.auth.OAuthClient.tokenParameters;
import static dev.securemcp.auth.OAuthClient.verifier;
import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpResponse;
import java.util.Date;
import java.util.List;
import java.util.Map;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;
import tools.jackson.databind.json.JsonMapper;

/**
 * The authorization code flow end to end, over HTTP, as an MCP client runs it: PKCE (S256
 * only), RFC 8707 resource indicators, RFC 9207 iss on every redirect, and the access token
 * mcp-server will receive. Nothing in the server is mocked.
 */
@AuthServerTest
class AuthorizationCodeFlowTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    @LocalServerPort
    int port;

    @Autowired
    JdbcClient jdbc;

    // --- the whole flow ----------------------------------------------------------------------

    @Test
    void aSignedOutUserSignsInAndTheClientGetsATokenForTheResource() throws Exception {
        Browser browser = new Browser(port);
        String verifier = verifier();
        Map<String, String> request = authorizeParameters(verifier);

        // Not signed in: sent to the sign-in page, then back to the authorization request.
        URI toLogin = location(authorize(browser, authorizePath(request)));
        assertThat(toLogin.getPath()).isEqualTo("/login");
        URI back = location(browser.signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD));
        assertThat(back.getPath()).isEqualTo("/oauth2/authorize");
        Map<String, String> callback = query(callbackOf(authorize(browser, back.toString())));

        assertThat(callback).containsKeys("code").containsEntry("state", request.get("state"))
                .containsEntry("iss", AuthServerTest.ISSUER);

        Map<String, Object> tokens = json(browser.post("/oauth2/token", tokenParameters(callback.get("code"), verifier)));
        assertThat(tokens).containsEntry("token_type", "Bearer").containsEntry("scope", "inventory:read")
                .containsKey("refresh_token");
        assertThat(((Number) tokens.get("expires_in")).intValue()).isBetween(599, 600);
        assertAccessToken((String) tokens.get("access_token"), "demo-clerk", AuthServerTest.RESOURCE, "inventory:read");
    }

    @Test
    void theTokenNamesTheOtherResourceWhenTheClientAsksForIt() throws Exception {
        Browser browser = signedIn();
        String verifier = verifier();
        Map<String, String> request = authorizeParameters(verifier);
        request.put("resource", AuthServerTest.OTHER_RESOURCE);
        String code = query(callbackOf(authorize(browser, authorizePath(request)))).get("code");

        Map<String, String> tokenRequest = tokenParameters(code, verifier);
        tokenRequest.put("resource", AuthServerTest.OTHER_RESOURCE);
        String token = (String) json(browser.post("/oauth2/token", tokenRequest)).get("access_token");

        assertThat(SignedJWT.parse(token).getJWTClaimsSet().getAudience()).containsExactly(AuthServerTest.OTHER_RESOURCE);
    }

    @Test
    void aLoopbackRedirectUriMayUseAnyPort() throws Exception {
        // RFC 8252 7.3: native clients listen on an ephemeral port.
        Map<String, String> request = authorizeParameters(verifier());
        request.put("redirect_uri", "http://127.0.0.1:53999/callback");

        URI callback = callbackOf(authorize(signedIn(), authorizePath(request)));

        assertThat(callback.getPort()).isEqualTo(53999);
        assertThat(query(callback)).containsKey("code");
    }

    // --- PKCE --------------------------------------------------------------------------------

    @Nested
    class Pkce {

        @Test
        void aRequestWithoutPkceIsRefused() throws Exception {
            Map<String, String> request = authorizeParameters(verifier());
            request.remove("code_challenge");
            request.remove("code_challenge_method");

            assertErrorRedirect(authorize(signedIn(), authorizePath(request)), "invalid_request", request.get("state"));
        }

        @Test
        void plainPkceIsRefused() throws Exception {
            String verifier = verifier();
            Map<String, String> request = authorizeParameters(verifier);
            request.put("code_challenge", verifier);
            request.put("code_challenge_method", "plain");

            assertErrorRedirect(authorize(signedIn(), authorizePath(request)), "invalid_request", request.get("state"));
        }

        @Test
        void aChallengeWithoutAMethodIsRefused() throws Exception {
            // RFC 7636 would default to "plain"; here every challenge must say S256.
            Map<String, String> request = authorizeParameters(verifier());
            request.remove("code_challenge_method");

            assertErrorRedirect(authorize(signedIn(), authorizePath(request)), "invalid_request", request.get("state"));
        }

        @Test
        void theWrongVerifierGetsNoToken() throws Exception {
            String code = code(signedIn(), verifier());

            HttpResponse<String> response = new Browser(port).post("/oauth2/token", tokenParameters(code, verifier()));

            assertThat(response.statusCode()).isEqualTo(400);
            assertThat(json(response)).containsEntry("error", "invalid_grant").doesNotContainKey("access_token");
        }

        @Test
        void noVerifierGetsNoToken() throws Exception {
            String verifier = verifier();
            Map<String, String> tokenRequest = tokenParameters(code(signedIn(), verifier), verifier);
            tokenRequest.remove("code_verifier");

            HttpResponse<String> response = new Browser(port).post("/oauth2/token", tokenRequest);

            // Without a verifier a public client cannot even authenticate.
            assertThat(response.statusCode()).isBetween(400, 401);
            assertThat(response.body()).doesNotContain("access_token");
        }
    }

    // --- authorization codes -------------------------------------------------------------------

    @Nested
    class Codes {

        @Test
        void aCodeWorksOnceAndReusingItRevokesWhatItIssued() throws Exception {
            String verifier = verifier();
            String code = code(signedIn(), verifier);
            Browser client = new Browser(port);

            String token = (String) json(client.post("/oauth2/token", tokenParameters(code, verifier))).get("access_token");
            HttpResponse<String> replay = client.post("/oauth2/token", tokenParameters(code, verifier));

            assertThat(replay.statusCode()).isEqualTo(400);
            assertThat(json(replay)).containsEntry("error", "invalid_grant");
            // The token issued from the code is revoked at the authorization server. (It stays
            // valid at mcp-server until it expires: JWTs are not looked up. docs/adr/0008.)
            String metadata = jdbc.sql("SELECT access_token_metadata FROM oauth2_authorization WHERE access_token_value = :token")
                    .param("token", token).query(String.class).single();
            assertThat(metadata).contains("\"metadata.token.invalidated\":true");
        }

        @Test
        void codesAreShortLived() throws Exception {
            String code = code(signedIn(), verifier());

            Long seconds = jdbc.sql("SELECT extract(epoch FROM authorization_code_expires_at - authorization_code_issued_at)::bigint"
                    + " FROM oauth2_authorization WHERE authorization_code_value = :code").param("code", code)
                    .query(Long.class).single();

            assertThat(seconds).isEqualTo(60);
        }
    }

    // --- redirect URIs and clients -----------------------------------------------------------

    @Nested
    class RedirectUris {

        @Test
        void anUnregisteredRedirectUriIsNeverRedirectedTo() throws Exception {
            Map<String, String> request = authorizeParameters(verifier());
            request.put("redirect_uri", "https://attacker.example/callback");

            HttpResponse<String> response = authorize(signedIn(), authorizePath(request));

            assertThat(response.statusCode()).isEqualTo(400);
            assertThat(response.headers().firstValue("Location")).isEmpty();
        }

        @Test
        void matchingIsExactNotByPrefix() throws Exception {
            Map<String, String> request = authorizeParameters(verifier());
            request.put("redirect_uri", AuthServerTest.REDIRECT_URI + "/../evil");

            assertThat(authorize(signedIn(), authorizePath(request)).statusCode()).isEqualTo(400);
        }

        @Test
        void anUnknownClientIsNeverRedirected() throws Exception {
            Map<String, String> request = authorizeParameters(verifier());
            request.put("client_id", "no-such-client");

            HttpResponse<String> response = authorize(signedIn(), authorizePath(request));

            assertThat(response.statusCode()).isEqualTo(400);
            assertThat(response.headers().firstValue("Location")).isEmpty();
        }

        @Test
        void theImplicitGrantDoesNotExist() throws Exception {
            Map<String, String> request = authorizeParameters(verifier());
            request.put("response_type", "token");

            HttpResponse<String> response = authorize(signedIn(), authorizePath(request));

            assertThat(response.statusCode()).isEqualTo(400);
            assertThat(response.headers().firstValue("Location")).isEmpty();
        }

        @Test
        void thePasswordGrantDoesNotExist() throws Exception {
            HttpResponse<String> response = new Browser(port).post("/oauth2/token", Map.of("grant_type", "password",
                    "username", "demo-clerk", "password", AuthServerTest.CLERK_PASSWORD, "client_id",
                    AuthServerTest.CLIENT_ID));

            assertThat(response.statusCode()).isBetween(400, 401);
            assertThat(response.body()).doesNotContain("access_token");
        }
    }

    // --- RFC 8707 resource indicators ------------------------------------------------------------

    @Nested
    class Resources {

        @Test
        void anAuthorizationRequestWithoutAResourceIsRefused() throws Exception {
            Map<String, String> request = authorizeParameters(verifier());
            request.remove("resource");

            assertErrorRedirect(authorize(signedIn(), authorizePath(request)), "invalid_target", request.get("state"));
        }

        @Test
        void anUnknownResourceIsRefused() throws Exception {
            Map<String, String> request = authorizeParameters(verifier());
            request.put("resource", "https://not-ours.example/mcp");

            assertErrorRedirect(authorize(signedIn(), authorizePath(request)), "invalid_target", request.get("state"));
        }

        @Test
        void aResourceMustMatchExactly() throws Exception {
            Map<String, String> request = authorizeParameters(verifier());
            request.put("resource", AuthServerTest.RESOURCE + "/");

            assertErrorRedirect(authorize(signedIn(), authorizePath(request)), "invalid_target", request.get("state"));
        }

        @Test
        void twoResourcesAreRefused() throws Exception {
            String path = authorizePath(authorizeParameters(verifier())) + "&resource="
                    + java.net.URLEncoder.encode(AuthServerTest.OTHER_RESOURCE, java.nio.charset.StandardCharsets.UTF_8);

            assertThat(query(callbackOf(authorize(signedIn(), path)))).containsEntry("error", "invalid_target")
                    .containsEntry("iss", AuthServerTest.ISSUER);
        }

        @Test
        void aTokenRequestWithoutTheResourceIsRefusedAndTheCodeStillWorks() throws Exception {
            String verifier = verifier();
            String code = code(signedIn(), verifier);
            Map<String, String> withoutResource = tokenParameters(code, verifier);
            withoutResource.remove("resource");

            HttpResponse<String> refused = new Browser(port).post("/oauth2/token", withoutResource);

            assertThat(refused.statusCode()).isEqualTo(400);
            assertThat(json(refused)).containsEntry("error", "invalid_target");
            assertThat(new Browser(port).post("/oauth2/token", tokenParameters(code, verifier)).statusCode())
                    .isEqualTo(200);
        }

        @Test
        void aTokenRequestCannotSwitchToAnotherResource() throws Exception {
            // Both resources are allowed, but the code was granted for the first one only.
            String verifier = verifier();
            Map<String, String> tokenRequest = tokenParameters(code(signedIn(), verifier), verifier);
            tokenRequest.put("resource", AuthServerTest.OTHER_RESOURCE);

            HttpResponse<String> response = new Browser(port).post("/oauth2/token", tokenRequest);

            assertThat(response.statusCode()).isEqualTo(400);
            assertThat(json(response)).containsEntry("error", "invalid_target");
        }
    }

    // --- RFC 9207 iss, and other errors ----------------------------------------------------------

    @Nested
    class IssuerInResponses {

        @Test
        void anUnknownScopeIsAnErrorRedirectWithIss() throws Exception {
            Map<String, String> request = authorizeParameters(verifier());
            request.put("scope", "inventory:read admin:everything");

            assertErrorRedirect(authorize(signedIn(), authorizePath(request)), "invalid_scope", request.get("state"));
        }

        @Test
        void issIsTheConfiguredIssuerNotTheAddressTheRequestUsed() throws Exception {
            // The test server listens on a random port; iss is the configured issuer.
            assertThat(query(callbackOf(authorize(signedIn(), authorizePath(authorizeParameters(verifier()))))))
                    .containsEntry("iss", AuthServerTest.ISSUER);
        }
    }

    // --- metadata (RFC 8414) -------------------------------------------------------------------

    @Test
    void metadataListsExactlyWhatThisServerSupports() throws Exception {
        HttpResponse<String> response = new Browser(port).get("/.well-known/oauth-authorization-server");
        Map<String, Object> metadata = json(response);

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(metadata)
                .containsEntry("issuer", AuthServerTest.ISSUER)
                .containsEntry("authorization_endpoint", AuthServerTest.ISSUER + "/oauth2/authorize")
                .containsEntry("token_endpoint", AuthServerTest.ISSUER + "/oauth2/token")
                .containsEntry("jwks_uri", AuthServerTest.ISSUER + "/oauth2/jwks")
                .containsEntry("authorization_response_iss_parameter_supported", true)
                .containsEntry("response_types_supported", List.of("code"))
                .containsEntry("grant_types_supported", List.of("authorization_code", "refresh_token"))
                .containsEntry("code_challenge_methods_supported", List.of("S256"))
                .containsEntry("token_endpoint_auth_methods_supported", List.of("none"))
                .containsEntry("scopes_supported", List.of("inventory:read", "inventory:write", "audit:read"))
                // RFC 7009, for public clients: they authenticate with their client_id alone.
                .containsEntry("revocation_endpoint", AuthServerTest.ISSUER + "/oauth2/revoke")
                .containsEntry("revocation_endpoint_auth_methods_supported", List.of("none"))
                .doesNotContainKeys("device_authorization_endpoint", "introspection_endpoint",
                        "pushed_authorization_request_endpoint");
    }

    // --- helpers -----------------------------------------------------------------------------

    private Browser signedIn() throws Exception {
        Browser browser = new Browser(port);
        browser.signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);
        return browser;
    }

    private String code(Browser browser, String verifier) throws Exception {
        return query(callbackOf(authorize(browser, authorizePath(authorizeParameters(verifier))))).get("code");
    }

    /** The redirect to the client's redirect URI (never to this server). */
    private static URI callbackOf(HttpResponse<String> response) {
        URI location = location(response);
        assertThat(location.getPath()).as("redirect to the client: %s", location).endsWith("/callback");
        return location;
    }

    private static void assertErrorRedirect(HttpResponse<String> response, String error, String state) {
        Map<String, String> callback = query(callbackOf(response));
        assertThat(callback).containsEntry("error", error).containsEntry("state", state)
                .containsEntry("iss", AuthServerTest.ISSUER).doesNotContainKey("code");
    }

    private void assertAccessToken(String token, String username, String audience, String scope) throws Exception {
        SignedJWT jwt = SignedJWT.parse(token);
        JWSHeader header = jwt.getHeader();
        assertThat(header.getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
        assertThat(header.getType().getType()).isEqualTo("at+jwt");
        assertThat(header.getKeyID()).isNotBlank();

        JWKSet keys = JWKSet.parse(new Browser(port).get("/oauth2/jwks").body());
        RSAKey key = (RSAKey) keys.getKeyByKeyId(header.getKeyID());
        assertThat(key).as("signing key %s in the JWKS", header.getKeyID()).isNotNull();
        assertThat(key.isPrivate()).isFalse();
        assertThat(jwt.verify(new RSASSAVerifier(key))).isTrue();

        String userId = jdbc.sql("SELECT id::text FROM users WHERE username = :username").param("username", username)
                .query(String.class).single();
        JWTClaimsSet claims = jwt.getJWTClaimsSet();
        assertThat(claims.getIssuer()).isEqualTo(AuthServerTest.ISSUER);
        assertThat(claims.getSubject()).isEqualTo(userId);
        assertThat(claims.getAudience()).containsExactly(audience);
        assertThat(claims.getStringClaim("client_id")).isEqualTo(AuthServerTest.CLIENT_ID);
        assertThat(claims.getStringClaim("scope")).isEqualTo(scope);
        assertThat(claims.getJWTID()).isNotBlank();
        Date issuedAt = claims.getIssueTime();
        assertThat(claims.getExpirationTime().getTime() - issuedAt.getTime()).isEqualTo(600_000);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> json(HttpResponse<String> response) {
        return JSON.readValue(response.body(), Map.class);
    }
}
