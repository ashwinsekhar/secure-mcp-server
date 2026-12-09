package dev.securemcp.auth.keys;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * AES-256-GCM under the key encryption key (KEK). The associated data binds a ciphertext to
 * the row it belongs to, so ciphertexts cannot be swapped between keys and a key's public
 * half cannot be replaced without the KEK.
 */
final class KeyEncryption {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final SecretKey kek;
    private final String kekId;
    private final SecureRandom random = new SecureRandom();

    KeyEncryption(byte[] kek) {
        if (kek.length != SigningKeyProperties.KEK_BYTES) {
            throw new IllegalArgumentException("The key encryption key must be 32 bytes");
        }
        this.kek = new SecretKeySpec(kek, "AES");
        this.kekId = fingerprint(kek);
    }

    /** Identifies the KEK without revealing it: the first 12 bytes of its SHA-256, base64url. */
    String kekId() {
        return kekId;
    }

    /** nonce || ciphertext || tag. */
    byte[] encrypt(byte[] plaintext, String associatedData) {
        byte[] nonce = new byte[NONCE_BYTES];
        random.nextBytes(nonce);
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, kek, new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(associatedData.getBytes(StandardCharsets.UTF_8));
            byte[] ciphertext = cipher.doFinal(plaintext);
            return ByteBuffer.allocate(NONCE_BYTES + ciphertext.length).put(nonce).put(ciphertext).array();
        }
        catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not encrypt a signing key", e);
        }
    }

    /**
     * @throws KeyDecryptionException if the KEK is wrong or the ciphertext or associated data
     *                                has been changed
     */
    byte[] decrypt(byte[] stored, String associatedData) {
        if (stored == null || stored.length <= NONCE_BYTES) {
            throw new KeyDecryptionException("ciphertext is missing or truncated");
        }
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, kek,
                    new GCMParameterSpec(TAG_BITS, Arrays.copyOfRange(stored, 0, NONCE_BYTES)));
            cipher.updateAAD(associatedData.getBytes(StandardCharsets.UTF_8));
            return cipher.doFinal(stored, NONCE_BYTES, stored.length - NONCE_BYTES);
        }
        catch (AEADBadTagException e) {
            throw new KeyDecryptionException("authentication failed: wrong encryption key, or the row was altered");
        }
        catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not decrypt a signing key", e);
        }
    }

    private static String fingerprint(byte[] kek) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(kek);
            return Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOf(digest, 12));
        }
        catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static final class KeyDecryptionException extends RuntimeException {

        KeyDecryptionException(String message) {
            super(message);
        }
    }
}
