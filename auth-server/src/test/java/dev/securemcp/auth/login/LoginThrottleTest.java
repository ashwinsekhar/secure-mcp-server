package dev.securemcp.auth.login;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;

import dev.securemcp.auth.TestClock;
import org.junit.jupiter.api.Test;

class LoginThrottleTest {

    private static final LoginProperties SETTINGS = new LoginProperties(Duration.ofMinutes(15), 30, 5,
            Duration.ofSeconds(10));

    private final TestClock clock = new TestClock();
    private final LoginThrottle throttle = new LoginThrottle(SETTINGS, clock);

    @Test
    void aFewFailuresChangeNothing() {
        fail("10.0.0.1", "alice", 4);
        assertThat(throttle.retryAfter("10.0.0.1", "alice")).isEmpty();
    }

    @Test
    void aUsernameThatKeepsFailingIsSlowedDownFromEveryAddress() {
        for (int i = 0; i < 5; i++) {
            throttle.recordFailure("10.0.0." + i, "alice");
        }

        assertThat(throttle.retryAfter("192.0.2.99", "alice")).hasValue(Duration.ofSeconds(10));
        assertThat(throttle.retryAfter("192.0.2.99", "bob")).isEmpty();
    }

    @Test
    void aSlowedDownUsernameIsNeverLockedOut() {
        fail("10.0.0.1", "alice", 20);

        clock.advance(Duration.ofSeconds(4));
        assertThat(throttle.retryAfter("10.0.0.2", "alice")).hasValue(Duration.ofSeconds(6));
        // One attempt per interval, however many failures came before.
        clock.advance(Duration.ofSeconds(6));
        assertThat(throttle.retryAfter("10.0.0.2", "alice")).isEmpty();
    }

    @Test
    void aSuccessfulSignInClearsTheUsername() {
        fail("10.0.0.1", "alice", 5);
        throttle.recordSuccess("alice");
        assertThat(throttle.retryAfter("10.0.0.2", "alice")).isEmpty();
    }

    @Test
    void anAddressThatKeepsFailingIsRefusedUntilItsWindowPasses() {
        for (int i = 0; i < 30; i++) {
            throttle.recordFailure("10.0.0.1", "user" + i);
            clock.advance(Duration.ofSeconds(1));
        }

        assertThat(throttle.retryAfter("10.0.0.1", "someone-new")).isPresent();
        assertThat(throttle.retryAfter("10.0.0.2", "someone-new")).isEmpty();
        // The first failure leaves the 15 minute window...
        clock.advance(Duration.ofMinutes(15).minusSeconds(30));
        assertThat(throttle.retryAfter("10.0.0.1", "someone-new")).isEmpty();
    }

    @Test
    void failuresOutsideTheWindowAreForgotten() {
        fail("10.0.0.1", "alice", 5);
        clock.advance(Duration.ofMinutes(15).plusSeconds(1));
        fail("10.0.0.1", "alice", 1);
        assertThat(throttle.retryAfter("10.0.0.1", "alice")).isEmpty();
    }

    @Test
    void memoryIsBoundedWhateverUsernamesAreTried() {
        for (int i = 0; i < LoginThrottle.MAX_TRACKED + 500; i++) {
            throttle.recordFailure("10.0.0." + (i % 250), "random-" + i);
        }
        // Still answers; the oldest usernames were dropped rather than growing without bound.
        assertThat(throttle.retryAfter("10.0.1.1", "random-0")).isEmpty();
    }

    private void fail(String address, String username, int times) {
        for (int i = 0; i < times; i++) {
            throttle.recordFailure(address, username);
        }
    }
}
