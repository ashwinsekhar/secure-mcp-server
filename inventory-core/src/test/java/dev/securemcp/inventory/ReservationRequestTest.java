package dev.securemcp.inventory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ReservationRequestTest {

    private static ReservationRequest request(String sku, String warehouse, int quantity) {
        return new ReservationRequest("user-1", null, "key-00000001", sku, warehouse, quantity);
    }

    @Test
    void fingerprintIsStableForTheSameRequest() {
        assertThat(request("TL-2001", "NORTH", 3).fingerprint())
                .isEqualTo(request("TL-2001", "NORTH", 3).fingerprint())
                .matches("[0-9a-f]{64}");
    }

    @Test
    void fingerprintChangesWithEachParameter() {
        String base = request("TL-2001", "NORTH", 3).fingerprint();
        assertThat(request("TL-2002", "NORTH", 3).fingerprint()).isNotEqualTo(base);
        assertThat(request("TL-2001", "SOUTH", 3).fingerprint()).isNotEqualTo(base);
        assertThat(request("TL-2001", "NORTH", 4).fingerprint()).isNotEqualTo(base);
    }

    @Test
    void fingerprintIsUnambiguousAcrossFieldBoundaries() {
        // Naive concatenation would make these two identical ("AB" + "C" vs "A" + "BC").
        assertThat(request("AB", "C", 1).fingerprint()).isNotEqualTo(request("A", "BC", 1).fingerprint());
    }

    @Test
    void fingerprintIgnoresActorAndClient() {
        ReservationRequest other = new ReservationRequest("user-2", "client-x", "key-99999999", "TL-2001", "NORTH", 3);
        assertThat(other.fingerprint()).isEqualTo(request("TL-2001", "NORTH", 3).fingerprint());
    }

    @ParameterizedTest
    @ValueSource(strings = {"short", "has space1", "under_score1", "semi;colon1", "ünïcode-key"})
    void rejectsMalformedIdempotencyKeys(String key) {
        assertThatThrownBy(() -> new ReservationRequest("user-1", null, key, "TL-2001", "NORTH", 1))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void acceptsKeysAtTheLengthLimits() {
        new ReservationRequest("user-1", null, "a".repeat(8), "TL-2001", "NORTH", 1);
        new ReservationRequest("user-1", null, "a".repeat(128), "TL-2001", "NORTH", 1);
        assertThatThrownBy(() -> new ReservationRequest("user-1", null, "a".repeat(129), "TL-2001", "NORTH", 1))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsNonPositiveQuantity() {
        assertThatThrownBy(() -> request("TL-2001", "NORTH", 0)).isInstanceOf(IllegalArgumentException.class);
    }
}
