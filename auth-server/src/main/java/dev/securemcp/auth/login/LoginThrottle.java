package dev.securemcp.auth.login;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import org.springframework.stereotype.Component;

/**
 * Slows down password guessing without ever locking an account (docs/adr/0008). A lockout
 * would let anyone keep a user out by typing wrong passwords in their name.
 *
 * <ul>
 * <li><b>By address:</b> after {@code maxFailuresPerAddress} failures within the window, that
 *     address is refused until its oldest failure leaves the window. This stops one machine
 *     trying many usernames.
 * <li><b>By username:</b> after {@code failuresBeforeUsernameSlowdown} failures within the
 *     window, from any address, that username gets one attempt per {@code usernameInterval}.
 *     This stops many machines guessing one password, but a slowdown is not a lockout: the
 *     real user can still sign in, at worst after a short wait.
 * </ul>
 *
 * A successful sign-in clears the username's failures. Unknown usernames are counted exactly
 * like real ones, so the throttle does not reveal which usernames exist.
 *
 * <p>State is in memory and bounded (least recently used entries are dropped), which suits a
 * single instance. With several instances each keeps its own counts, so the effective limit
 * grows with the instance count; rate rules at the load balancer (infra milestone) cover that.
 */
@Component
public class LoginThrottle {

    /** Bound on tracked addresses and usernames, so random usernames cannot exhaust memory. */
    static final int MAX_TRACKED = 10_000;

    /** Bound per entry: more than this many failures change nothing. */
    private static final int MAX_FAILURES_KEPT = 100;

    private final LoginProperties settings;
    private final Clock clock;
    private final Map<String, Deque<Instant>> byAddress = lru();
    private final Map<String, Deque<Instant>> byUsername = lru();

    public LoginThrottle(LoginProperties settings, Clock clock) {
        this.settings = settings;
        this.clock = clock;
    }

    /** How long this attempt must wait, or empty if it may go ahead. */
    public synchronized Optional<Duration> retryAfter(String address, String username) {
        Instant now = clock.instant();
        Deque<Instant> addressFailures = recent(byAddress, address, now);
        if (addressFailures.size() >= settings.maxFailuresPerAddress()) {
            return Optional.of(Duration.between(now, addressFailures.peekFirst().plus(settings.window())));
        }
        Deque<Instant> usernameFailures = recent(byUsername, username, now);
        if (usernameFailures.size() >= settings.failuresBeforeUsernameSlowdown()) {
            Instant next = usernameFailures.peekLast().plus(settings.usernameInterval());
            if (now.isBefore(next)) {
                return Optional.of(Duration.between(now, next));
            }
        }
        return Optional.empty();
    }

    public synchronized void recordFailure(String address, String username) {
        Instant now = clock.instant();
        add(byAddress, address, now);
        add(byUsername, username, now);
    }

    public synchronized void recordSuccess(String username) {
        byUsername.remove(username);
    }

    private Deque<Instant> recent(Map<String, Deque<Instant>> failures, String key, Instant now) {
        Deque<Instant> times = failures.get(key);
        if (times == null) {
            return new ArrayDeque<>();
        }
        Instant cutoff = now.minus(settings.window());
        while (!times.isEmpty() && !times.peekFirst().isAfter(cutoff)) {
            times.pollFirst();
        }
        if (times.isEmpty()) {
            failures.remove(key);
        }
        return times;
    }

    private static void add(Map<String, Deque<Instant>> failures, String key, Instant now) {
        Deque<Instant> times = failures.computeIfAbsent(key, k -> new ArrayDeque<>());
        times.addLast(now);
        if (times.size() > MAX_FAILURES_KEPT) {
            times.pollFirst();
        }
    }

    private static Map<String, Deque<Instant>> lru() {
        return new LinkedHashMap<>(256, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Deque<Instant>> eldest) {
                return size() > MAX_TRACKED;
            }
        };
    }
}
