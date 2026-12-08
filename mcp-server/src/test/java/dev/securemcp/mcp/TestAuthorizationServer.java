package dev.securemcp.mcp;

import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;

/**
 * Stands in for the authorization server in tests: real RSA keys, a real JWKS served over
 * HTTP (so the server fetches and caches keys exactly as in production), and real signed
 * JWTs. Nothing in the validator is mocked.
 */
public final class TestAuthorizationServer {

    public static final String ISSUER = "https://issuer.test";

    /** The canonical resource URI the tests configure; it need not match the random test port. */
    public static final String RESOURCE = "http://localhost:8080/mcp";

    public static final RSAKey SIGNING_KEY = generate("test-key-1");

    private static volatile JWKSet published = new JWKSet(SIGNING_KEY.toPublicJWK());

    private static final AtomicInteger jwksRequests = new AtomicInteger();

    private static final HttpServer SERVER = start();

    private TestAuthorizationServer() {
    }

    public static String jwksUri() {
        return "http://127.0.0.1:" + SERVER.getAddress().getPort() + "/jwks.json";
    }

    /** Replaces the published key set (public parts only), e.g. to simulate key rotation. */
    public static void publish(JWK... keys) {
        published = new JWKSet(List.of(keys).stream().map(JWK::toPublicJWK).toList());
    }

    public static int jwksRequests() {
        return jwksRequests.get();
    }

    public static RSAKey generate(String kid) {
        try {
            return new RSAKeyGenerator(2048).keyID(kid).generate();
        }
        catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A valid token for {@link #RESOURCE} from {@link #ISSUER}, to adjust before signing. */
    public static Token token(String subject, String scope) {
        return new Token(subject, scope);
    }

    private static HttpServer start() {
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            server.createContext("/jwks.json", exchange -> {
                jwksRequests.incrementAndGet();
                byte[] body = published.toString(true).getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/jwk-set+json");
                exchange.sendResponseHeaders(200, body.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(body);
                }
            });
            server.start();
            return server;
        }
        catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static final class Token {

        private final JWTClaimsSet.Builder claims;

        private Token(String subject, String scope) {
            Instant now = Instant.now();
            claims = new JWTClaimsSet.Builder()
                    .issuer(ISSUER)
                    .subject(subject)
                    .audience(RESOURCE)
                    .claim("client_id", "test-client")
                    .claim("scope", scope)
                    .issueTime(Date.from(now))
                    .notBeforeTime(Date.from(now))
                    .expirationTime(Date.from(now.plus(Duration.ofMinutes(5))))
                    .jwtID(UUID.randomUUID().toString());
        }

        public Token claim(String name, Object value) {
            claims.claim(name, value);
            return this;
        }

        public Token issuer(String issuer) {
            claims.issuer(issuer);
            return this;
        }

        public Token audience(String... audience) {
            claims.audience(List.of(audience));
            return this;
        }

        public Token expiresAt(Instant at) {
            claims.expirationTime(at == null ? null : Date.from(at));
            return this;
        }

        public Token notBefore(Instant at) {
            claims.notBeforeTime(Date.from(at));
            return this;
        }

        /** Signed RS256 with the published key. */
        public String sign() {
            return sign(SIGNING_KEY);
        }

        /** Signed RS256 with any key, named by that key's kid. */
        public String sign(RSAKey key) {
            try {
                SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID())
                        .type(JOSEObjectType.JWT).build(), claims.build());
                jwt.sign(new RSASSASigner(key));
                return jwt.serialize();
            }
            catch (JOSEException e) {
                throw new IllegalStateException(e);
            }
        }

        /** HS256 with the given bytes as the shared secret, naming the published key's kid. */
        public String signHs256(byte[] secret) {
            try {
                SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256)
                        .keyID(SIGNING_KEY.getKeyID()).type(JOSEObjectType.JWT).build(), claims.build());
                jwt.sign(new MACSigner(secret));
                return jwt.serialize();
            }
            catch (JOSEException e) {
                throw new IllegalStateException(e);
            }
        }

        /** alg "none": no signature at all. */
        public String unsigned() {
            return new PlainJWT(claims.build()).serialize();
        }
    }
}
