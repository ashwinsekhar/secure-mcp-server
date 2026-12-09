package dev.securemcp.auth;

import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What an MCP client does, step by step: a PKCE pair, the authorization URL, reading the
 * callback, and the token request. Each step is separate so tests can break any of them.
 */
public final class OAuthClient {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Pattern CHECKBOX = Pattern.compile("type=\"checkbox\" name=\"scope\" value=\"([^\"]*)\"");

    private OAuthClient() {
    }

    /** A PKCE code verifier: 32 random bytes, base64url (RFC 7636 4.1). */
    public static String verifier() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** The S256 code challenge for a verifier. */
    public static String challenge(String verifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        }
        catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** The usual authorization request parameters; tests change or remove what they need. */
    public static Map<String, String> authorizeParameters(String verifier) {
        Map<String, String> parameters = new LinkedHashMap<>();
        parameters.put("response_type", "code");
        parameters.put("client_id", AuthServerTest.CLIENT_ID);
        parameters.put("redirect_uri", AuthServerTest.REDIRECT_URI);
        parameters.put("scope", "inventory:read");
        parameters.put("state", "state-" + RANDOM.nextInt(1_000_000));
        parameters.put("code_challenge", challenge(verifier));
        parameters.put("code_challenge_method", "S256");
        parameters.put("resource", AuthServerTest.RESOURCE);
        return parameters;
    }

    public static String authorizePath(Map<String, String> parameters) {
        return "/oauth2/authorize?" + Browser.encode(parameters);
    }

    /** The token request for a code; tests change or remove what they need. */
    public static Map<String, String> tokenParameters(String code, String verifier) {
        Map<String, String> parameters = new LinkedHashMap<>();
        parameters.put("grant_type", "authorization_code");
        parameters.put("code", code);
        parameters.put("redirect_uri", AuthServerTest.REDIRECT_URI);
        parameters.put("client_id", AuthServerTest.CLIENT_ID);
        parameters.put("code_verifier", verifier);
        parameters.put("resource", AuthServerTest.RESOURCE);
        return parameters;
    }

    /**
     * Sends the authorization request; if the consent page appears, allows everything it
     * offers, as a user clicking "Allow" would. Returns the final answer: normally the
     * redirect back to the client.
     */
    public static HttpResponse<String> authorize(Browser browser, String path) throws Exception {
        HttpResponse<String> response = browser.get(path);
        if (!isConsentRedirect(response)) {
            return response;
        }
        String page = browser.get(location(response).toString()).body();
        return submitConsent(browser, page, offeredScopes(page));
    }

    public static boolean isConsentRedirect(HttpResponse<?> response) {
        return response.statusCode() == 302 && response.headers().firstValue("Location")
                .map(location -> URI.create(location).getPath().equals("/oauth2/consent")).orElse(false);
    }

    /** The scopes the consent page offers to allow (its checkboxes). */
    public static List<String> offeredScopes(String consentPage) {
        List<String> scopes = new ArrayList<>();
        Matcher matcher = CHECKBOX.matcher(consentPage);
        while (matcher.find()) {
            scopes.add(matcher.group(1));
        }
        return scopes;
    }

    /** Submits the consent page's form with the given scopes (none: deny). */
    public static HttpResponse<String> submitConsent(Browser browser, String consentPage, List<String> scopes)
            throws Exception {
        List<Map.Entry<String, String>> form = new ArrayList<>();
        form.add(Map.entry("client_id", hidden(consentPage, "client_id")));
        form.add(Map.entry("state", hidden(consentPage, "state")));
        scopes.forEach(scope -> form.add(Map.entry("scope", scope)));
        form.add(Map.entry("_csrf", Browser.csrfFrom(consentPage)));
        return browser.post("/oauth2/authorize", form);
    }

    private static String hidden(String page, String name) {
        Matcher matcher = Pattern.compile("name=\"" + name + "\" value=\"([^\"]*)\"").matcher(page);
        if (!matcher.find()) {
            throw new AssertionError("No " + name + " field in: " + page);
        }
        return matcher.group(1);
    }

    /** The redirect a response points to, or fails if it is not a redirect. */
    public static URI location(HttpResponse<?> response) {
        if (response.statusCode() != 302 && response.statusCode() != 303) {
            throw new AssertionError("Expected a redirect, got " + response.statusCode() + ": " + response.body());
        }
        return URI.create(response.headers().firstValue("Location").orElseThrow());
    }

    /** The decoded query parameters of a redirect URI. */
    public static Map<String, String> query(URI uri) {
        Map<String, String> parameters = new LinkedHashMap<>();
        if (uri.getRawQuery() == null) {
            return parameters;
        }
        for (String pair : uri.getRawQuery().split("&")) {
            int equals = pair.indexOf('=');
            String name = URLDecoder.decode(equals < 0 ? pair : pair.substring(0, equals), StandardCharsets.UTF_8);
            String value = equals < 0 ? "" : URLDecoder.decode(pair.substring(equals + 1), StandardCharsets.UTF_8);
            parameters.put(name, value);
        }
        return parameters;
    }
}
