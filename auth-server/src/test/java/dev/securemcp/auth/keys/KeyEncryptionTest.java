package dev.securemcp.auth.keys;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

class KeyEncryptionTest {

    private static final byte[] KEK = key((byte) 1);
    private static final byte[] SECRET = "private key bytes".getBytes(StandardCharsets.UTF_8);

    private final KeyEncryption encryption = new KeyEncryption(KEK);

    @Test
    void roundTrips() {
        byte[] stored = encryption.encrypt(SECRET, "kid-1");

        assertThat(encryption.decrypt(stored, "kid-1")).isEqualTo(SECRET);
    }

    @Test
    void theCiphertextDoesNotContainThePlaintextAndUsesAFreshNonceEachTime() {
        byte[] first = encryption.encrypt(SECRET, "kid-1");
        byte[] second = encryption.encrypt(SECRET, "kid-1");

        assertThat(new String(first, StandardCharsets.ISO_8859_1)).doesNotContain("private key bytes");
        assertThat(first).isNotEqualTo(second);
        assertThat(Arrays.copyOf(first, 12)).isNotEqualTo(Arrays.copyOf(second, 12));
    }

    @Test
    void anotherKeyCannotDecrypt() {
        byte[] stored = encryption.encrypt(SECRET, "kid-1");

        assertThatThrownBy(() -> new KeyEncryption(key((byte) 2)).decrypt(stored, "kid-1"))
                .isInstanceOf(KeyEncryption.KeyDecryptionException.class);
    }

    @Test
    void aCiphertextMovedToAnotherRowCannotBeDecrypted() {
        // The associated data names the row (kid and public key) the ciphertext belongs to.
        byte[] stored = encryption.encrypt(SECRET, "kid-1");

        assertThatThrownBy(() -> encryption.decrypt(stored, "kid-2"))
                .isInstanceOf(KeyEncryption.KeyDecryptionException.class);
    }

    @Test
    void aChangedCiphertextIsRefused() {
        byte[] stored = encryption.encrypt(SECRET, "kid-1");
        stored[stored.length - 1] ^= 1;

        assertThatThrownBy(() -> encryption.decrypt(stored, "kid-1"))
                .isInstanceOf(KeyEncryption.KeyDecryptionException.class);
        assertThatThrownBy(() -> encryption.decrypt(new byte[5], "kid-1"))
                .isInstanceOf(KeyEncryption.KeyDecryptionException.class);
    }

    @Test
    void theKeyIdIsStableAndDiffersBetweenKeys() {
        assertThat(new KeyEncryption(KEK).kekId()).isEqualTo(encryption.kekId()).hasSize(16);
        assertThat(new KeyEncryption(key((byte) 2)).kekId()).isNotEqualTo(encryption.kekId());
    }

    private static byte[] key(byte fill) {
        byte[] key = new byte[32];
        Arrays.fill(key, fill);
        return key;
    }
}
