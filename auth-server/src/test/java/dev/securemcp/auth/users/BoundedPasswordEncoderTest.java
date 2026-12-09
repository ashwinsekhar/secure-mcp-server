package dev.securemcp.auth.users;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;

class BoundedPasswordEncoderTest {

    @Test
    void excessConcurrentChecksAreRefusedWithoutHashing() throws Exception {
        PasswordHashingLimiter limiter = new PasswordHashingLimiter(new PasswordHashingLimiter.Settings(4,
                Duration.ofMillis(100)));
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger hashed = new AtomicInteger();
        PasswordEncoder encoder = new BoundedPasswordEncoder(blockingEncoder(release, hashed), limiter);

        try (ExecutorService pool = Executors.newFixedThreadPool(20)) {
            List<Future<Boolean>> checks = new ArrayList<>();
            for (int i = 0; i < 20; i++) {
                checks.add(pool.submit(() -> encoder.matches("password", "{argon2id}stored")));
            }
            // The four running checks are held until the other sixteen have given up waiting.
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (checks.stream().filter(Future::isDone).count() < 16 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            int busy = 0;
            release.countDown();
            for (Future<Boolean> check : checks) {
                try {
                    check.get(5, TimeUnit.SECONDS);
                }
                catch (ExecutionException e) {
                    assertThat(e.getCause()).isInstanceOf(PasswordHashingBusyException.class);
                    busy++;
                }
            }

            assertThat(busy).isEqualTo(16);
            assertThat(hashed).hasValue(4);
            assertThat(limiter.peakConcurrent()).isEqualTo(4);
        }
    }

    @Test
    void aRealBurstNeverHasMoreHashesInMemoryThanThePermits() throws Exception {
        // Real Argon2id (19 MiB each): 32 simultaneous checks, a wait long enough for all.
        PasswordHashingLimiter limiter = new PasswordHashingLimiter(new PasswordHashingLimiter.Settings(4,
                Duration.ofSeconds(30)));
        PasswordEncoder encoder = new BoundedPasswordEncoder(PasswordHashing.encoder(), limiter);
        String stored = PasswordHashing.encoder().encode("correct horse");
        CountDownLatch start = new CountDownLatch(1);

        try (ExecutorService pool = Executors.newFixedThreadPool(32)) {
            List<Future<Boolean>> checks = new ArrayList<>();
            for (int i = 0; i < 32; i++) {
                checks.add(pool.submit(() -> {
                    start.await();
                    return encoder.matches("correct horse", stored);
                }));
            }
            start.countDown();
            for (Future<Boolean> check : checks) {
                assertThat(check.get(60, TimeUnit.SECONDS)).isTrue();
            }
        }

        assertThat(limiter.peakConcurrent()).isBetween(1, 4);
    }

    @Test
    void creatingAHashIsLimitedToo() throws Exception {
        // Spring Security creates its dummy hash for unknown usernames with encode().
        PasswordHashingLimiter limiter = new PasswordHashingLimiter(new PasswordHashingLimiter.Settings(1,
                Duration.ZERO));
        PasswordEncoder encoder = new BoundedPasswordEncoder(PasswordHashing.encoder(), limiter);
        assertThat(limiter.tryAcquire(Duration.ZERO)).isTrue();

        assertThatThrownBy(() -> encoder.encode("anything")).isInstanceOf(PasswordHashingBusyException.class);

        limiter.release();
        assertThat(encoder.encode("anything")).startsWith("{argon2id}");
    }

    @Test
    void checkingWhetherAHashNeedsUpgradingNeedsNoPermit() throws Exception {
        PasswordHashingLimiter limiter = new PasswordHashingLimiter(new PasswordHashingLimiter.Settings(1,
                Duration.ZERO));
        PasswordEncoder encoder = new BoundedPasswordEncoder(PasswordHashing.encoder(), limiter);
        String stored = PasswordHashing.encoder().encode("pw");
        assertThat(limiter.tryAcquire(Duration.ZERO)).isTrue();

        assertThat(encoder.upgradeEncoding(stored)).isFalse();
    }

    private static PasswordEncoder blockingEncoder(CountDownLatch release, AtomicInteger hashed) {
        return new PasswordEncoder() {
            @Override
            public String encode(CharSequence rawPassword) {
                throw new UnsupportedOperationException();
            }

            @Override
            public boolean matches(CharSequence rawPassword, String encodedPassword) {
                hashed.incrementAndGet();
                try {
                    release.await();
                }
                catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return true;
            }
        };
    }
}
