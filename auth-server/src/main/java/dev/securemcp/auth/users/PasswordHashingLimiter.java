package dev.securemcp.auth.users;

import java.time.Duration;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Caps how many Argon2id computations run at once. Each one allocates 19 MiB, so without a
 * cap a burst of sign-ins from many addresses (which the per-address throttle does not stop)
 * could exhaust the container's memory. A caller that cannot get a permit within the wait
 * is refused with {@link PasswordHashingBusyException} before any hashing starts.
 */
public final class PasswordHashingLimiter {

    private final Semaphore permits;
    private final long maxWaitNanos;
    private final AtomicInteger running = new AtomicInteger();
    private final AtomicInteger peak = new AtomicInteger();

    public PasswordHashingLimiter(Settings settings) {
        this.permits = new Semaphore(settings.maxConcurrent(), true);
        this.maxWaitNanos = settings.maxWait().toNanos();
    }

    /** Runs a hash computation under a permit, or throws without running it. */
    public <T> T run(Supplier<T> hashing) {
        boolean acquired;
        try {
            acquired = permits.tryAcquire(maxWaitNanos, TimeUnit.NANOSECONDS);
        }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new PasswordHashingBusyException();
        }
        if (!acquired) {
            throw new PasswordHashingBusyException();
        }
        try {
            peak.accumulateAndGet(running.incrementAndGet(), Math::max);
            return hashing.get();
        }
        finally {
            running.decrementAndGet();
            permits.release();
        }
    }

    /** Takes a permit without hashing, e.g. to hold capacity in a test. Returns false on timeout. */
    public boolean tryAcquire(Duration wait) throws InterruptedException {
        return permits.tryAcquire(wait.toNanos(), TimeUnit.NANOSECONDS);
    }

    public void release() {
        permits.release();
    }

    /** The most computations ever seen running at once. */
    public int peakConcurrent() {
        return peak.get();
    }

    /**
     * @param maxConcurrent how many hashes may run at once; each needs 19 MiB
     * @param maxWait       how long a sign-in waits for a free slot before getting 503
     */
    @ConfigurationProperties("securemcp.password-hashing")
    public record Settings(int maxConcurrent, Duration maxWait) {

        public Settings {
            if (maxConcurrent < 1 || maxWait == null || maxWait.isNegative()) {
                throw new IllegalArgumentException(
                        "securemcp.password-hashing needs max-concurrent >= 1 and a non-negative max-wait");
            }
        }
    }
}
