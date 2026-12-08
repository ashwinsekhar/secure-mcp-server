import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

/**
 * DEVELOPMENT ONLY. A deliberately minimal token issuer for the local Docker Compose stack, so
 * mcp-server can run with real token validation and no "disable auth" switch (docs/adr/0007).
 * Replaced by the real authorization server (auth-server module) in the auth milestone's Part B.
 *
 * <p>It is insecure by design: anyone who can reach POST /token gets a token for any user and
 * any scope. That is why it refuses to start without DEV_ISSUER_I_UNDERSTAND_THIS_IS_INSECURE=true,
 * is published on 127.0.0.1 only, lives outside every Maven module, and is excluded from the
 * Docker build context; CI fails if it ever shows up in the mcp-server jar or image.
 *
 * <p>Run with the JDK's single-file source launcher, no build and no dependencies:
 * {@code java DevTokenIssuer.java}. Endpoints:
 * <ul>
 * <li>GET /jwks.json: the public signing key (RSA, RS256), regenerated at every start.
 * <li>POST /token, form fields sub (required), client_id, scope: a signed access token.
 * <li>GET /health: 200 once the server is up (Compose healthcheck).
 * </ul>
 *
 * <p>Configuration comes from the environment only. "iss" and "aud" are taken from
 * DEV_ISSUER_ISSUER and DEV_ISSUER_AUDIENCE and never from the request (Host header, URL), so a
 * token is identical whichever name the issuer was reached by.
 */
public final class DevTokenIssuer {

    private static final String CONSENT_VARIABLE = "DEV_ISSUER_I_UNDERSTAND_THIS_IS_INSECURE";

    private static final Pattern SUBJECT = Pattern.compile("[A-Za-z0-9._@:-]{1,255}");
    private static final Pattern CLIENT_ID = Pattern.compile("[A-Za-z0-9._:/-]{1,255}");
    private static final Pattern SCOPE_TOKEN = Pattern.compile("[A-Za-z0-9:._-]{1,64}");
    private static final int MAX_SCOPES = 10;
    private static final int MAX_FORM_BYTES = 4096;

    private static final Base64.Encoder BASE64URL = Base64.getUrlEncoder().withoutPadding();

    private final String issuer;
    private final String audience;
    private final long ttlSeconds;
    private final KeyPair keys;
    private final String kid;

    private DevTokenIssuer(String issuer, String audience, long ttlSeconds, KeyPair keys) {
        this.issuer = issuer;
        this.audience = audience;
        this.ttlSeconds = ttlSeconds;
        this.keys = keys;
        this.kid = "dev-" + UUID.randomUUID();
    }

    public static void main(String[] args) throws Exception {
        if (!"true".equals(System.getenv(CONSENT_VARIABLE))) {
            System.err.println("DevTokenIssuer refuses to start: it issues tokens for any user and scope to anyone "
                    + "who asks. It exists only for the local Docker Compose stack. Set " + CONSENT_VARIABLE
                    + "=true to confirm this is a local development environment.");
            System.exit(2);
        }
        String issuer = requiredUrl("DEV_ISSUER_ISSUER");
        String audience = requiredUrl("DEV_ISSUER_AUDIENCE");
        int port = Integer.parseInt(System.getenv().getOrDefault("DEV_ISSUER_PORT", "9000"));
        long ttl = Long.parseLong(System.getenv().getOrDefault("DEV_ISSUER_TOKEN_TTL_SECONDS", "300"));

        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        DevTokenIssuer devIssuer = new DevTokenIssuer(issuer, audience, ttl, generator.generateKeyPair());

        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);
        server.createContext("/jwks.json", exchange -> devIssuer.handle(exchange, "GET", devIssuer::jwks));
        server.createContext("/token", exchange -> devIssuer.handle(exchange, "POST", devIssuer::token));
        server.createContext("/health", exchange -> devIssuer.handle(exchange, "GET", ex -> "{\"status\":\"UP\"}"));
        server.setExecutor(Executors.newFixedThreadPool(4));
        server.start();
        banner(issuer, audience, port, ttl, devIssuer.kid);
    }

    // --- endpoints ------------------------------------------------------------------------------

    private interface Endpoint {
        String respond(HttpExchange exchange) throws IOException, BadRequest;
    }

    private static final class BadRequest extends Exception {
        BadRequest(String message) {
            super(message);
        }
    }

    private void handle(HttpExchange exchange, String method, Endpoint endpoint) throws IOException {
        try (exchange) {
            if (!exchange.getRequestURI().getPath().equals(exchange.getHttpContext().getPath())) {
                send(exchange, 404, "{\"error\":\"not_found\"}");
                return;
            }
            if (!method.equals(exchange.getRequestMethod())) {
                exchange.getResponseHeaders().set("Allow", method);
                send(exchange, 405, "{\"error\":\"method_not_allowed\"}");
                return;
            }
            try {
                send(exchange, 200, endpoint.respond(exchange));
            }
            catch (BadRequest e) {
                send(exchange, 400, "{\"error\":\"invalid_request\",\"error_description\":" + json(e.getMessage()) + "}");
            }
        }
        catch (RuntimeException e) {
            System.err.println("DevTokenIssuer: request failed: " + e);
        }
    }

    private String jwks(HttpExchange exchange) {
        RSAPublicKey key = (RSAPublicKey) keys.getPublic();
        return "{\"keys\":[{\"kty\":\"RSA\",\"use\":\"sig\",\"alg\":\"RS256\",\"kid\":" + json(kid)
                + ",\"n\":" + json(unsigned(key.getModulus())) + ",\"e\":" + json(unsigned(key.getPublicExponent()))
                + "}]}";
    }

    private String token(HttpExchange exchange) throws IOException, BadRequest {
        Map<String, String> form = form(exchange);
        String subject = form.get("sub");
        if (subject == null || !SUBJECT.matcher(subject).matches()) {
            throw new BadRequest("sub is required: 1-255 of A-Z a-z 0-9 . _ @ : -");
        }
        String clientId = form.getOrDefault("client_id", "dev-client");
        if (!CLIENT_ID.matcher(clientId).matches()) {
            throw new BadRequest("client_id: 1-255 of A-Z a-z 0-9 . _ : / -");
        }
        String scope = form.getOrDefault("scope", "").trim();
        String[] scopes = scope.isEmpty() ? new String[0] : scope.split(" +");
        if (scopes.length > MAX_SCOPES) {
            throw new BadRequest("at most " + MAX_SCOPES + " scopes");
        }
        for (String each : scopes) {
            if (!SCOPE_TOKEN.matcher(each).matches()) {
                throw new BadRequest("scope: space-separated tokens of A-Z a-z 0-9 : . _ -");
            }
        }
        scope = String.join(" ", scopes);

        long now = Instant.now().getEpochSecond();
        // iss and aud from configuration only: nothing here reads the request's Host or URL.
        String header = "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":" + json(kid) + "}";
        String claims = "{\"iss\":" + json(issuer) + ",\"sub\":" + json(subject) + ",\"aud\":" + json(audience)
                + ",\"client_id\":" + json(clientId) + ",\"scope\":" + json(scope) + ",\"iat\":" + now
                + ",\"nbf\":" + now + ",\"exp\":" + (now + ttlSeconds) + ",\"jti\":" + json(UUID.randomUUID().toString())
                + "}";
        String accessToken = sign(header, claims);
        return "{\"access_token\":" + json(accessToken) + ",\"token_type\":\"Bearer\",\"expires_in\":" + ttlSeconds
                + ",\"scope\":" + json(scope) + "}";
    }

    // --- JWT and JSON ---------------------------------------------------------------------------

    private String sign(String header, String claims) {
        try {
            String signingInput = encode(header) + "." + encode(claims);
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(keys.getPrivate());
            signature.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            return signingInput + "." + BASE64URL.encodeToString(signature.sign());
        }
        catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String encode(String json) {
        return BASE64URL.encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    /** Big-endian unsigned bytes, base64url, as JWK "n" and "e" require (RFC 7518 6.3.1). */
    private static String unsigned(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length > 1 && bytes[0] == 0) {
            bytes = java.util.Arrays.copyOfRange(bytes, 1, bytes.length);
        }
        return BASE64URL.encodeToString(bytes);
    }

    private static String json(String value) {
        StringBuilder out = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    }
                    else {
                        out.append(c);
                    }
                }
            }
        }
        return out.append('"').toString();
    }

    private static Map<String, String> form(HttpExchange exchange) throws IOException, BadRequest {
        byte[] body;
        try (InputStream in = exchange.getRequestBody()) {
            body = in.readNBytes(MAX_FORM_BYTES + 1);
        }
        if (body.length > MAX_FORM_BYTES) {
            throw new BadRequest("form too large");
        }
        Map<String, String> form = new LinkedHashMap<>();
        for (String pair : new String(body, StandardCharsets.UTF_8).split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            String[] nameValue = pair.split("=", 2);
            try {
                form.put(URLDecoder.decode(nameValue[0], StandardCharsets.UTF_8),
                        nameValue.length > 1 ? URLDecoder.decode(nameValue[1], StandardCharsets.UTF_8) : "");
            }
            catch (IllegalArgumentException e) {
                throw new BadRequest("malformed form encoding");
            }
        }
        return form;
    }

    private static void send(HttpExchange exchange, int status, String json) throws IOException {
        byte[] body = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, body.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(body);
        }
    }

    // --- startup --------------------------------------------------------------------------------

    private static String requiredUrl(String variable) {
        String value = System.getenv(variable);
        if (value == null || value.isBlank()) {
            System.err.println("DevTokenIssuer: " + variable + " is required");
            System.exit(2);
        }
        URI uri = URI.create(value);
        if (!uri.isAbsolute() || uri.getHost() == null) {
            System.err.println("DevTokenIssuer: " + variable + " must be an absolute URL: " + value);
            System.exit(2);
        }
        return value;
    }

    private static void banner(String issuer, String audience, int port, long ttl, String kid) {
        String line = "!".repeat(78);
        System.out.println(String.join(System.lineSeparator(),
                line,
                "!!  DEV TOKEN ISSUER - INSECURE - LOCAL DEVELOPMENT ONLY",
                "!!",
                "!!  Anyone who can reach POST /token gets a valid token for ANY user and ANY scope.",
                "!!  Never expose this port beyond 127.0.0.1, never deploy it, never point a real",
                "!!  server at it. Replaced by the real authorization server in Part B (docs/adr/0007).",
                "!!",
                "!!  iss=" + issuer + "  aud=" + audience,
                "!!  port=" + port + "  token lifetime=" + ttl + "s  signing key kid=" + kid,
                line));
    }
}
