package dev.securemcp.auth;

import static dev.securemcp.auth.OAuthClient.authorize;
import static dev.securemcp.auth.OAuthClient.authorizeParameters;
import static dev.securemcp.auth.OAuthClient.authorizePath;
import static dev.securemcp.auth.OAuthClient.isConsentRedirect;
import static dev.securemcp.auth.OAuthClient.location;
import static dev.securemcp.auth.OAuthClient.offeredScopes;
import static dev.securemcp.auth.OAuthClient.query;
import static dev.securemcp.auth.OAuthClient.submitConsent;
import static dev.securemcp.auth.OAuthClient.tokenParameters;
import static dev.securemcp.auth.OAuthClient.verifier;
import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.TestPropertySource;
import tools.jackson.databind.json.JsonMapper;

/**
 * The consent page, remembered and revocable consent, and the role rule: only an auditor or
 * an admin may grant audit:read, and a token never carries a scope the user may not grant
 * today. Its own context, and every test starts with no consents.
 */
@AuthServerTest
@TestPropertySource(properties = {
        "securemcp.authorization.clients[0].client-id=" + AuthServerTest.CLIENT_ID,
        "securemcp.authorization.clients[0].redirect-uris[0]=" + AuthServerTest.REDIRECT_URI,
        "securemcp.authorization.clients[1].client-id=hostile",
        "securemcp.authorization.clients[1].client-name=Tool <img src=x onerror=alert(1)>",
        "securemcp.authorization.clients[1].redirect-uris[0]=" + AuthServerTest.REDIRECT_URI,
        "securemcp.authorization.clients[2].client-id=remembering",
        "securemcp.authorization.clients[2].client-name=Remembering Client",
        "securemcp.authorization.clients[2].redirect-uris[0]=" + AuthServerTest.REDIRECT_URI,
        "securemcp.authorization.clients[3].client-id=revocable",
        "securemcp.authorization.clients[3].client-name=Revocable Client",
        "securemcp.authorization.clients[3].redirect-uris[0]=" + AuthServerTest.REDIRECT_URI,
        "securemcp.authorization.clients[4].client-id=auditing",
        "securemcp.authorization.clients[4].client-name=Auditing Client",
        "securemcp.authorization.clients[4].redirect-uris[0]=" + AuthServerTest.REDIRECT_URI})
class ConsentTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    @LocalServerPort
    int port;

    @Autowired
    JdbcClient jdbc;

    /** The PKCE verifier of the last request built, for its token request. */
    private String lastVerifier;

    @BeforeEach
    void noConsentsYet() {
        jdbc.sql("DELETE FROM oauth2_authorization_consent").update();
    }

    // --- the page ------------------------------------------------------------------------------

    @Test
    void theFirstRequestShowsWhoIsAskingAndForWhat() throws Exception {
        Browser clerk = signedIn("demo-clerk");

        HttpResponse<String> response = clerk.get(authorizePath(request("hostile", "inventory:read inventory:write")));
        assertThat(isConsentRedirect(response)).isTrue();
        HttpResponse<String> page = clerk.get(location(response).toString());

        assertThat(page.statusCode()).isEqualTo(200);
        // The client's name is the client's choice: escaped, never markup.
        assertThat(page.body()).contains("Tool &lt;img src=x onerror=alert(1)&gt;").doesNotContain("<img")
                .contains("hostile").contains("Search items and see stock levels").contains("Reserve stock");
        assertThat(offeredScopes(page.body())).containsExactly("inventory:read", "inventory:write");
        assertThat(page.headers().firstValue("Content-Security-Policy")).hasValueSatisfying(
                csp -> assertThat(csp).contains("frame-ancestors 'none'"));
    }

    @Test
    void theConsentPageNeedsASignIn() throws Exception {
        HttpResponse<String> response = new Browser(port).get("/oauth2/consent?client_id=" + AuthServerTest.CLIENT_ID
                + "&scope=inventory:read&state=x");

        assertThat(location(response).getPath()).isEqualTo("/login");
    }

    @Test
    void consentCannotBeSubmittedWithoutTheCsrfToken() throws Exception {
        Browser clerk = signedIn("demo-clerk");
        String page = consentPage(clerk, request(AuthServerTest.CLIENT_ID, "inventory:read"));
        String forged = page.replaceAll("name=\"_csrf\" value=\"[^\"]*\"", "name=\"_csrf\" value=\"forged\"");

        HttpResponse<String> response = submitConsent(clerk, forged, List.of("inventory:read"));

        assertThat(response.statusCode()).isEqualTo(403);
    }

    // --- allowing, denying, remembering ------------------------------------------------------

    @Test
    void allowingIsRememberedAndOnlyNewScopesAreAskedFor() throws Exception {
        Browser clerk = signedIn("demo-clerk");
        authorize(clerk, authorizePath(request("remembering", "inventory:read")));

        // The same scopes again: straight back to the client.
        HttpResponse<String> again = clerk.get(authorizePath(request("remembering", "inventory:read")));
        assertThat(isConsentRedirect(again)).isFalse();
        assertThat(query(location(again))).containsKey("code").containsKey("iss");

        // One more scope: only that one is asked for.
        String page = consentPage(clerk, request("remembering", "inventory:read inventory:write"));
        assertThat(offeredScopes(page)).containsExactly("inventory:write");
        assertThat(page).contains("You allowed this before");
    }

    @Test
    void scopesLeftUncheckedAreNotGranted() throws Exception {
        Browser clerk = signedIn("demo-clerk");
        Map<String, String> request = request(AuthServerTest.CLIENT_ID, "inventory:read inventory:write");
        String page = consentPage(clerk, request);

        Map<String, String> callback = query(location(submitConsent(clerk, page, List.of("inventory:read"))));

        assertThat(callback).containsEntry("state", request.get("state")).containsEntry("iss", AuthServerTest.ISSUER);
        assertThat(scopeOfToken(clerk, callback.get("code"), request)).isEqualTo("inventory:read");
    }

    @Test
    void denyingSendsAccessDeniedWithIss() throws Exception {
        Browser clerk = signedIn("demo-clerk");
        Map<String, String> request = request(AuthServerTest.CLIENT_ID, "inventory:write");
        String page = consentPage(clerk, request);

        Map<String, String> callback = query(location(submitConsent(clerk, page, List.of())));

        assertThat(callback).containsEntry("error", "access_denied").containsEntry("state", request.get("state"))
                .containsEntry("iss", AuthServerTest.ISSUER).doesNotContainKey("code");
    }

    // --- the role rule -------------------------------------------------------------------------

    @Test
    void aClerkIsNotOfferedAuditReadAndTheTokenDoesNotHaveIt() throws Exception {
        Browser clerk = signedIn("demo-clerk");
        Map<String, String> request = request(AuthServerTest.CLIENT_ID, "inventory:read audit:read");
        String page = consentPage(clerk, request);

        assertThat(offeredScopes(page)).containsExactly("inventory:read");
        assertThat(page).contains("Your role cannot allow").contains("audit:read");
        String code = query(location(submitConsent(clerk, page, offeredScopes(page)))).get("code");
        assertThat(scopeOfToken(clerk, code, request)).isEqualTo("inventory:read");
    }

    @Test
    void aForgedConsentFormStillCannotGrantAuditRead() throws Exception {
        Browser clerk = signedIn("demo-clerk");
        Map<String, String> request = request(AuthServerTest.CLIENT_ID, "inventory:read audit:read");
        String page = consentPage(clerk, request);

        // The form is edited to send audit:read anyway.
        String code = query(location(submitConsent(clerk, page, List.of("inventory:read", "audit:read")))).get("code");

        Map<String, Object> tokens = tokenResponse(clerk, code, request);
        assertThat(tokens).containsEntry("scope", "inventory:read");
        assertThat(SignedJWT.parse((String) tokens.get("access_token")).getJWTClaimsSet().getStringClaim("scope"))
                .isEqualTo("inventory:read");
        assertThat(jdbc.sql("""
                        SELECT c.authorities FROM oauth2_authorization_consent c
                        JOIN oauth2_registered_client r ON r.id = c.registered_client_id
                        WHERE r.client_id = :client AND c.principal_name = 'demo-clerk'""")
                .param("client", AuthServerTest.CLIENT_ID).query(String.class).single()).doesNotContain("audit:read");
    }

    @Test
    void aClerkAskedOnlyForAuditReadCanOnlyDeny() throws Exception {
        Browser clerk = signedIn("demo-clerk");
        String page = consentPage(clerk, request(AuthServerTest.CLIENT_ID, "audit:read"));

        assertThat(offeredScopes(page)).isEmpty();
        assertThat(page).doesNotContain(">Allow<").contains(">Deny<");
    }

    @Test
    void anAuditorMayGrantAuditReadAndLosesItWithTheRole() throws Exception {
        Browser auditor = signedIn("demo-auditor");
        Map<String, String> request = request("auditing", "inventory:read audit:read");
        String code = query(location(authorize(auditor, authorizePath(request)))).get("code");
        Map<String, Object> tokens = tokenResponse(auditor, code, request);
        assertThat(tokens).containsEntry("scope", "audit:read inventory:read");

        jdbc.sql("UPDATE users SET role = 'user' WHERE username = 'demo-auditor'").update();
        try {
            Map<String, Object> refreshed = json(refresh(auditor, (String) tokens.get("refresh_token"), "auditing"));

            assertThat(refreshed).containsEntry("scope", "inventory:read");
            assertThat(SignedJWT.parse((String) refreshed.get("access_token")).getJWTClaimsSet().getStringClaim("scope"))
                    .isEqualTo("inventory:read");
        }
        finally {
            jdbc.sql("UPDATE users SET role = 'auditor' WHERE username = 'demo-auditor'").update();
        }
    }

    @Test
    void whenTheRoleLeavesNothingGrantableTheRefreshIsRefused() throws Exception {
        Browser auditor = signedIn("demo-auditor");
        Map<String, String> request = request("auditing", "audit:read");
        String code = query(location(authorize(auditor, authorizePath(request)))).get("code");
        String refreshToken = (String) tokenResponse(auditor, code, request).get("refresh_token");

        jdbc.sql("UPDATE users SET role = 'user' WHERE username = 'demo-auditor'").update();
        try {
            assertThat(json(refresh(auditor, refreshToken, "auditing"))).containsEntry("error", "invalid_scope");
        }
        finally {
            jdbc.sql("UPDATE users SET role = 'auditor' WHERE username = 'demo-auditor'").update();
        }
    }

    // --- revocation ----------------------------------------------------------------------------

    @Test
    void revokingOnTheAccountPageEndsRefreshAndAsksAgain() throws Exception {
        Browser clerk = signedIn("demo-clerk");
        Map<String, String> request = request("revocable", "inventory:read");
        String code = query(location(authorize(clerk, authorizePath(request)))).get("code");
        String refreshToken = (String) tokenResponse(clerk, code, request).get("refresh_token");
        String account = clerk.get("/account").body();
        assertThat(account).contains("Revocable Client");
        String registeredClientId = jdbc.sql("SELECT id FROM oauth2_registered_client WHERE client_id = 'revocable'")
                .query(String.class).single();

        HttpResponse<String> revoked = clerk.post("/account/consents/revoke",
                Map.of("client", registeredClientId, "_csrf", Browser.csrfFrom(account)));

        assertThat(location(revoked).toString()).endsWith("/account?revoked");
        assertThat(clerk.get("/account").body()).doesNotContain("Revocable Client");
        assertThat(json(refresh(clerk, refreshToken, "revocable"))).containsEntry("error", "invalid_grant");
        assertThat(isConsentRedirect(clerk.get(authorizePath(request("revocable", "inventory:read"))))).isTrue();
    }

    @Test
    void revokingOnlyAffectsTheSignedInUser() throws Exception {
        Browser auditor = signedIn("demo-auditor");
        authorize(auditor, authorizePath(request("revocable", "inventory:read")));
        Browser clerk = signedIn("demo-clerk");
        String registeredClientId = jdbc.sql("SELECT id FROM oauth2_registered_client WHERE client_id = 'revocable'")
                .query(String.class).single();

        clerk.post("/account/consents/revoke",
                Map.of("client", registeredClientId, "_csrf", Browser.csrfFrom(clerk.get("/account").body())));

        assertThat(auditor.get("/account").body()).contains("Revocable Client");
    }

    // --- helpers -------------------------------------------------------------------------------

    private Browser signedIn(String username) throws Exception {
        Browser browser = new Browser(port);
        String password = username.equals("demo-clerk") ? AuthServerTest.CLERK_PASSWORD : AuthServerTest.AUDITOR_PASSWORD;
        assertThat(browser.signIn(username, password).statusCode()).isEqualTo(302);
        return browser;
    }

    private Map<String, String> request(String clientId, String scope) {
        lastVerifier = verifier();
        Map<String, String> request = authorizeParameters(lastVerifier);
        request.put("client_id", clientId);
        request.put("scope", scope);
        return request;
    }

    private String consentPage(Browser browser, Map<String, String> request) throws Exception {
        HttpResponse<String> response = browser.get(authorizePath(request));
        assertThat(isConsentRedirect(response)).as("consent asked for: %s", response.headers().map()).isTrue();
        URI page = location(response);
        return browser.get(page.toString()).body();
    }

    private Map<String, Object> tokenResponse(Browser browser, String code, Map<String, String> request) throws Exception {
        Map<String, String> form = tokenParameters(code, lastVerifier);
        form.put("client_id", request.get("client_id"));
        HttpResponse<String> response = browser.post("/oauth2/token", form);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        return json(response);
    }

    private String scopeOfToken(Browser browser, String code, Map<String, String> request) throws Exception {
        return (String) tokenResponse(browser, code, request).get("scope");
    }

    private HttpResponse<String> refresh(Browser browser, String refreshToken, String clientId) throws Exception {
        return browser.post("/oauth2/token", Map.of("grant_type", "refresh_token", "refresh_token", refreshToken,
                "client_id", clientId, "resource", AuthServerTest.RESOURCE));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> json(HttpResponse<String> response) {
        return JSON.readValue(response.body(), Map.class);
    }
}
