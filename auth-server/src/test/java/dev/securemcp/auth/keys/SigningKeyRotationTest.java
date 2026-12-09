package dev.securemcp.auth.keys;

import static dev.securemcp.auth.OAuthClient.authorize;
import static dev.securemcp.auth.OAuthClient.authorizeParameters;
import static dev.securemcp.auth.OAuthClient.authorizePath;
import static dev.securemcp.auth.OAuthClient.location;
import static dev.securemcp.auth.OAuthClient.query;
import static dev.securemcp.auth.OAuthClient.tokenParameters;
import static dev.securemcp.auth.OAuthClient.verifier;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.SignedJWT;
import dev.securemcp.auth.AuthServerTest;
import dev.securemcp.auth.Browser;
import dev.securemcp.auth.TestClock;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * The signing key lifecycle against real Postgres, one step after another: first keys,
 * rotation, retirement, a late next key, two instances rotating at once, a restart, a wrong
 * encryption key and a tampered row. Its own application context and database.
 */
@AuthServerTest
@TestPropertySource(properties = {
        "securemcp.signing-keys.rotation-interval=30d",
        "securemcp.signing-keys.publish-ahead=1d",
        "securemcp.signing-keys.refresh-interval=1h"})
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class SigningKeyRotationTest {

    private static final Duration ROTATION = Duration.ofDays(30);
    private static final Duration PUBLISH_AHEAD = Duration.ofDays(1);

    /** A token from before the first rotation, checked again after it. */
    private static String earlyToken;
    private static String firstKid;
    private static String firstNextKid;

    @LocalServerPort
    int port;

    @Autowired
    SigningKeys keys;

    @Autowired
    SigningKeyRepository repository;

    @Autowired
    SigningKeyProperties settings;

    @Autowired
    TestClock clock;

    @Autowired
    TransactionTemplate transactions;

    @Autowired
    JdbcClient jdbc;

    @Test
    @Order(1)
    void theFirstStartCreatesACurrentAndANextKeyAndPublishesOnlyTheirPublicHalves() throws Exception {
        assertThat(states()).containsExactlyInAnyOrder("current", "next");
        firstKid = kidIn("current");
        firstNextKid = kidIn("next");

        String jwks = new Browser(port).get("/oauth2/jwks", "application/json").body();
        assertThat(JWKSet.parse(jwks).getKeys()).extracting(key -> key.getKeyID())
                .containsExactlyInAnyOrder(firstKid, firstNextKid);
        assertThat(JWKSet.parse(jwks).getKeys()).allSatisfy(key -> assertThat(key.isPrivate()).isFalse());
        assertThat(jwks).doesNotContain("\"d\"").doesNotContain("\"p\"").doesNotContain("\"q\"");

        earlyToken = issueToken();
        assertThat(SignedJWT.parse(earlyToken).getHeader().getKeyID()).isEqualTo(firstKid);
        assertVerifiesAgainstJwks(earlyToken);
    }

    @Test
    @Order(2)
    void privateKeysAreStoredEncryptedUnderTheConfiguredKey() {
        Map<String, Object> row = jdbc.sql("SELECT private_key, kek_id FROM signing_keys WHERE kid = :kid")
                .param("kid", firstKid).query().singleRow();
        byte[] stored = (byte[]) row.get("private_key");
        KeyEncryption configured = new KeyEncryption(settings.kek());

        assertThat(row.get("kek_id")).isEqualTo(configured.kekId());
        // A PKCS#8 RSA key starts with a DER SEQUENCE (0x30 0x82); the stored bytes are a random nonce.
        assertThat(stored.length).isGreaterThan(1000);
        assertThat(new byte[] {stored[0], stored[1]}).isNotEqualTo(new byte[] {0x30, (byte) 0x82});
    }

    @Test
    @Order(3)
    void nothingRotatesBeforeTheIntervalIsUp() {
        clock.advance(ROTATION.minusDays(1));

        keys.rotateIfDue();

        assertThat(keys.currentKid()).isEqualTo(firstKid);
        assertThat(kidIn("next")).isEqualTo(firstNextKid);
    }

    @Test
    @Order(4)
    void atTheIntervalTheNextKeySignsAndTheOldOneStaysPublished() throws Exception {
        clock.advance(Duration.ofDays(1));

        keys.rotateIfDue();

        assertThat(keys.currentKid()).isEqualTo(firstNextKid);
        assertThat(kidIn("previous")).isEqualTo(firstKid);
        assertThat(states()).containsExactlyInAnyOrder("previous", "current", "next");
        assertThat(publishedKids()).containsExactlyInAnyOrder(firstKid, firstNextKid, kidIn("next"));

        // A token signed before the rotation still verifies; new tokens use the new key.
        assertVerifiesAgainstJwks(earlyToken);
        String token = issueToken();
        assertThat(SignedJWT.parse(token).getHeader().getKeyID()).isEqualTo(firstNextKid);
        assertVerifiesAgainstJwks(token);
    }

    @Test
    @Order(5)
    void theNextRotationRetiresThePreviousKeyAndErasesItsPrivateHalf() throws Exception {
        clock.advance(ROTATION);

        keys.rotateIfDue();

        assertThat(publishedKids()).doesNotContain(firstKid).hasSize(3);
        Map<String, Object> retired = jdbc.sql("SELECT state, private_key, retired_at FROM signing_keys WHERE kid = :kid")
                .param("kid", firstKid).query().singleRow();
        assertThat(retired.get("state")).isEqualTo("retired");
        assertThat(retired.get("private_key")).isNull();
        assertThat(retired.get("retired_at")).isNotNull();
        assertThat(states()).containsExactlyInAnyOrder("retired", "previous", "current", "next");
    }

    @Test
    @Order(6)
    void aNextKeyNeverSignsBeforeItHasBeenPublishedForPublishAhead() throws Exception {
        // Say the next key was lost: a new one is made, and the current key signs on, overdue,
        // until resource servers have had time to fetch the new one.
        jdbc.sql("DELETE FROM signing_keys WHERE state = 'next'").update();
        String current = keys.currentKid();
        clock.advance(ROTATION);

        keys.rotateIfDue();
        String lateNext = kidIn("next");
        keys.rotateIfDue();
        clock.advance(PUBLISH_AHEAD.minusMinutes(1));
        keys.rotateIfDue();

        assertThat(keys.currentKid()).isEqualTo(current);
        assertThat(publishedKids()).contains(lateNext);

        clock.advance(Duration.ofMinutes(1));
        keys.rotateIfDue();

        assertThat(keys.currentKid()).isEqualTo(lateNext);
    }

    @Test
    @Order(7)
    void twoInstancesRotatingAtOnceRotateOnce() throws Exception {
        SigningKeys otherInstance = new SigningKeys(repository, settings, clock, transactions);
        String current = keys.currentKid();
        String next = kidIn("next");
        clock.advance(ROTATION);
        CountDownLatch start = new CountDownLatch(1);

        try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
            List<Future<?>> runs = List.of(
                    pool.submit(() -> await(start, keys::rotateIfDue)),
                    pool.submit(() -> await(start, otherInstance::rotateIfDue)));
            start.countDown();
            for (Future<?> run : runs) {
                run.get(30, TimeUnit.SECONDS);
            }
        }

        // One step only: the old next signs, the old current is previous.
        assertThat(keys.currentKid()).isEqualTo(next).isEqualTo(otherInstance.currentKid());
        assertThat(kidIn("previous")).isEqualTo(current);
        assertThat(jdbc.sql("SELECT count(*) FROM signing_keys WHERE state <> 'retired'").query(Long.class).single())
                .isEqualTo(3);
    }

    @Test
    @Order(8)
    void aRestartedInstanceSignsWithTheSameKey() {
        SigningKeys restarted = new SigningKeys(repository, settings, clock, transactions);

        restarted.rotateIfDue();

        assertThat(restarted.currentKid()).isEqualTo(keys.currentKid());
    }

    @Test
    @Order(9)
    void theWrongEncryptionKeyStopsTheInstanceWithAClearMessage() {
        String otherKey = Base64.getEncoder().encodeToString(new byte[32]);
        SigningKeys misconfigured = new SigningKeys(repository, new SigningKeyProperties(otherKey,
                settings.rotationInterval(), settings.publishAhead(), settings.refreshInterval()), clock, transactions);

        assertThatThrownBy(misconfigured::reload).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("securemcp.signing-keys.encryption-key");
    }

    @Test
    @Order(10)
    void aPublicKeySwappedInTheDatabaseIsNeverPublished() throws Exception {
        // Someone who can write to the database but lacks the encryption key replaces the next
        // key's public half with their own, hoping resource servers will trust it.
        String next = kidIn("next");
        String original = jdbc.sql("SELECT public_jwk FROM signing_keys WHERE kid = :kid").param("kid", next)
                .query(String.class).single();
        String forged = new RSAKeyGenerator(2048).keyID(next).generate().toPublicJWK()
                .toJSONString();
        jdbc.sql("UPDATE signing_keys SET public_jwk = :jwk WHERE kid = :kid").param("jwk", forged).param("kid", next)
                .update();
        try {
            SigningKeys instance = new SigningKeys(repository, settings, clock, transactions);

            assertThatThrownBy(instance::reload).hasMessageContaining("could not be decrypted");
            // The running instance keeps serving the keys it loaded before.
            RSAKey published = (RSAKey) JWKSet.parse(publishedJwks()).getKeyByKeyId(next);
            assertThat(published.getModulus()).isEqualTo(RSAKey.parse(original).getModulus());
        }
        finally {
            jdbc.sql("UPDATE signing_keys SET public_jwk = :jwk WHERE kid = :kid").param("jwk", original)
                    .param("kid", next).update();
        }
    }

    // --- helpers -------------------------------------------------------------------------------

    private List<String> states() {
        return jdbc.sql("SELECT state FROM signing_keys").query(String.class).list();
    }

    private String kidIn(String state) {
        return jdbc.sql("SELECT kid FROM signing_keys WHERE state = :state").param("state", state)
                .query(String.class).single();
    }

    private String publishedJwks() throws Exception {
        return new Browser(port).get("/oauth2/jwks", "application/json").body();
    }

    private List<String> publishedKids() throws Exception {
        return JWKSet.parse(publishedJwks()).getKeys().stream().map(key -> key.getKeyID()).toList();
    }

    private void assertVerifiesAgainstJwks(String token) throws Exception {
        SignedJWT jwt = SignedJWT.parse(token);
        RSAKey key = (RSAKey) JWKSet.parse(publishedJwks()).getKeyByKeyId(jwt.getHeader().getKeyID());
        assertThat(key).as("key %s published", jwt.getHeader().getKeyID()).isNotNull();
        assertThat(jwt.verify(new RSASSAVerifier(key))).isTrue();
    }

    private String issueToken() throws Exception {
        Browser browser = new Browser(port);
        browser.signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);
        String verifier = verifier();
        String code = query(location(authorize(browser, authorizePath(authorizeParameters(verifier))))).get("code");
        String body = browser.post("/oauth2/token", tokenParameters(code, verifier)).body();
        int start = body.indexOf("\"access_token\":\"") + 16;
        return body.substring(start, body.indexOf('"', start));
    }

    private static Object await(CountDownLatch start, Runnable action) throws InterruptedException {
        start.await();
        action.run();
        return null;
    }
}
