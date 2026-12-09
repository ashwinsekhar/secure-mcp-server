package dev.securemcp.auth.keys;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import dev.securemcp.auth.keys.SigningKeyRepository.State;
import dev.securemcp.auth.keys.SigningKeyRepository.StoredKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * The access-token signing keys, stored encrypted in Postgres and rotated on a schedule
 * (docs/adr/0008).
 *
 * <ul>
 * <li><b>next</b>: published in the JWKS, not yet signing, so every resource server has it
 *     before the first token it signs arrives;
 * <li><b>current</b>: signs every token, the only key whose private half is in memory;
 * <li><b>previous</b>: published, no longer signing, so tokens it signed still verify;
 * <li><b>retired</b>: unpublished, private half erased.
 * </ul>
 *
 * Every instance runs {@link #rotateIfDue()} on a schedule. A Postgres advisory lock makes one
 * instance do a given rotation; the others see its result at their next {@link #reload()}.
 * An instance that has not reloaded yet keeps signing with the old current key, which is
 * still published as previous, so its tokens still verify.
 *
 * <p>Every published key is decrypted on load, and the associated data binds the private
 * half to the kid and public JWK: a row edited or added without the encryption key is
 * refused, never published.
 */
public final class SigningKeys implements JWKSource<SecurityContext> {

    private static final Logger log = LoggerFactory.getLogger(SigningKeys.class);
    private static final int RSA_BITS = 2048;

    private final SigningKeyRepository repository;
    private final KeyEncryption encryption;
    private final SigningKeyProperties settings;
    private final Clock clock;
    private final TransactionTemplate transactions;

    private volatile Published published;

    /** What is served right now: the current key with its private half, and the public keys. */
    private record Published(String currentKid, JWKSet keys) {
    }

    SigningKeys(SigningKeyRepository repository, SigningKeyProperties settings, Clock clock,
            TransactionTemplate transactions) {
        this.repository = repository;
        this.encryption = new KeyEncryption(settings.kek());
        this.settings = settings;
        this.clock = clock;
        this.transactions = transactions;
    }

    @Override
    public List<JWK> get(JWKSelector selector, SecurityContext context) {
        Published snapshot = published;
        if (snapshot == null) {
            throw new IllegalStateException("Signing keys have not been loaded yet");
        }
        return selector.select(snapshot.keys());
    }

    /** The kid of the key that signs tokens now. */
    public String currentKid() {
        return published.currentKid();
    }

    /**
     * Creates the first keys if there are none, and moves every key one state along once the
     * current key has signed for the rotation interval and the next key has been published for
     * at least publish-ahead. Then reloads.
     */
    public void rotateIfDue() {
        transactions.executeWithoutResult(status -> {
            repository.lockForRotation();
            // Postgres keeps microseconds: compare times at the precision they are stored with.
            Instant now = clock.instant().truncatedTo(ChronoUnit.MICROS);
            Map<State, StoredKey> live = repository.findLive();
            StoredKey current = live.get(State.CURRENT);
            StoredKey next = live.get(State.NEXT);
            StoredKey previous = live.get(State.PREVIOUS);

            if (current == null) {
                if (next != null) {
                    repository.activate(next.kid(), now);
                    log.warn("No current signing key: promoted next key {}", next.kid());
                }
                else {
                    repository.insert(generate(State.CURRENT, now));
                    log.info("Created the first signing key");
                }
                repository.insert(generate(State.NEXT, now));
                return;
            }
            if (next == null) {
                repository.insert(generate(State.NEXT, now));
                log.info("Created a next signing key; it signs no sooner than {}", now.plus(settings.publishAhead()));
                return;
            }
            boolean due = !now.isBefore(current.activatedAt().plus(settings.rotationInterval()));
            boolean announced = !now.isBefore(next.createdAt().plus(settings.publishAhead()));
            if (due && announced) {
                if (previous != null) {
                    repository.retire(previous.kid(), now);
                }
                repository.deactivate(current.kid(), now);
                repository.activate(next.kid(), now);
                repository.insert(generate(State.NEXT, now));
                log.info("Rotated signing keys: {} signs now, {} is previous{}", next.kid(), current.kid(),
                        previous == null ? "" : ", " + previous.kid() + " is retired");
            }
        });
        reload();
    }

    /**
     * Loads the published keys. A key that fails to decrypt stops the load: better to keep
     * serving the last good set (or fail to start) than to publish a key nobody can vouch for.
     */
    public void reload() {
        Map<State, StoredKey> live = repository.findLive();
        StoredKey current = live.get(State.CURRENT);
        if (current == null) {
            throw new IllegalStateException("There is no current signing key");
        }
        List<JWK> keys = new ArrayList<>();
        keys.add(decrypt(current));
        for (State state : List.of(State.NEXT, State.PREVIOUS)) {
            StoredKey key = live.get(state);
            if (key != null) {
                keys.add(decrypt(key).toPublicJWK());
            }
        }
        published = new Published(current.kid(), new JWKSet(keys));
    }

    private StoredKey generate(State state, Instant now) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(RSA_BITS);
            KeyPair pair = generator.generateKeyPair();
            String kid = UUID.randomUUID().toString();
            String publicJwk = new RSAKey.Builder((RSAPublicKey) pair.getPublic())
                    .keyID(kid)
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.RS256)
                    .build()
                    .toJSONString();
            byte[] pkcs8 = pair.getPrivate().getEncoded();
            try {
                byte[] encrypted = encryption.encrypt(pkcs8, associatedData(kid, publicJwk));
                return new StoredKey(kid, state, publicJwk, encrypted, encryption.kekId(), now,
                        state == State.CURRENT ? now : null);
            }
            finally {
                Arrays.fill(pkcs8, (byte) 0);
            }
        }
        catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not generate a signing key", e);
        }
    }

    private RSAKey decrypt(StoredKey key) {
        if (!encryption.kekId().equals(key.kekId())) {
            throw new IllegalStateException("Signing key " + key.kid() + " is encrypted under encryption key "
                    + key.kekId() + ", but the configured securemcp.signing-keys.encryption-key is "
                    + encryption.kekId() + ". Configure the key the signing keys were created with.");
        }
        byte[] pkcs8;
        try {
            pkcs8 = encryption.decrypt(key.privateKey(), associatedData(key.kid(), key.publicJwk()));
        }
        catch (KeyEncryption.KeyDecryptionException e) {
            throw new IllegalStateException("Signing key " + key.kid() + " could not be decrypted: " + e.getMessage());
        }
        try {
            RSAPrivateKey privateKey = (RSAPrivateKey) KeyFactory.getInstance("RSA")
                    .generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            return new RSAKey.Builder(RSAKey.parse(key.publicJwk())).privateKey(privateKey).build();
        }
        catch (Exception e) {
            throw new IllegalStateException("Signing key " + key.kid() + " is unreadable", e);
        }
        finally {
            Arrays.fill(pkcs8, (byte) 0);
        }
    }

    /** Binds a ciphertext to its row: the kid and the exact public JWK published for it. */
    private static String associatedData(String kid, String publicJwk) {
        return "securemcp-signing-key\n" + kid + "\n" + publicJwk;
    }
}
