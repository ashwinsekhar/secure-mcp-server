package dev.securemcp.auth;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import dev.securemcp.auth.users.PasswordHashingLimiter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.TestPropertySource;

/**
 * Password hashing is capped (each Argon2id check holds 19 MiB): a sign-in that finds every
 * slot taken gets 503 with Retry-After, its password is not evaluated, and it does not count
 * as a failed attempt.
 */
@AuthServerTest
@TestPropertySource(properties = {
        "securemcp.password-hashing.max-concurrent=2",
        "securemcp.password-hashing.max-wait=100ms",
        // One failure would slow the username down: shows that a 503 is not counted.
        "securemcp.login.failures-before-username-slowdown=1",
        "securemcp.login.max-failures-per-address=1000"})
class SignInCapacityTest {

    @LocalServerPort
    int port;

    @Autowired
    PasswordHashingLimiter limiter;

    private int held;

    @AfterEach
    void releaseHeldSlots() {
        for (; held > 0; held--) {
            limiter.release();
        }
    }

    @Test
    void withEverySlotTakenTheRightPasswordGets503AndIsNotCounted() throws Exception {
        holdAllSlots();
        Browser browser = new Browser(port);

        HttpResponse<String> busy = browser.signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);

        assertThat(busy.statusCode()).isEqualTo(503);
        assertThat(busy.headers().firstValue("Retry-After")).hasValue("1");
        assertThat(busy.headers().firstValue("Cache-Control")).hasValue("no-store");
        assertThat(busy.body()).contains("Sign-in is busy").doesNotContain("demo-clerk");
        assertThat(browser.get("/account").statusCode()).as("not signed in").isEqualTo(302);

        releaseHeldSlots();
        HttpResponse<String> retry = browser.signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);
        assertThat(retry.statusCode()).as("not throttled: the 503 was not a failure").isEqualTo(302);
        assertThat(retry.headers().firstValue("Location")).hasValueSatisfying(l -> assertThat(l).contains("/account").doesNotContain("error"));
    }

    @Test
    void anUnknownUsernameGets503TooSoItCannotBeToldApart() throws Exception {
        // Spring Security hashes a dummy password for unknown usernames; that is capped as well.
        holdAllSlots();

        HttpResponse<String> busy = new Browser(port).signIn("no-such-user", "whatever-password");

        assertThat(busy.statusCode()).isEqualTo(503);
        assertThat(busy.headers().firstValue("Retry-After")).hasValue("1");
    }

    @Test
    void aBurstOfConcurrentSignInsNeverRunsMoreHashesThanTheCap() throws Exception {
        int signIns = 24;
        List<Browser> browsers = new ArrayList<>();
        List<Map<String, String>> forms = new ArrayList<>();
        for (int i = 0; i < signIns; i++) {
            Browser browser = new Browser(port);
            Map<String, String> form = new LinkedHashMap<>();
            form.put("username", "demo-auditor");
            form.put("password", AuthServerTest.AUDITOR_PASSWORD);
            form.put("_csrf", Browser.csrfFrom(browser.get("/login").body()));
            browsers.add(browser);
            forms.add(form);
        }
        CountDownLatch start = new CountDownLatch(1);

        List<Integer> statuses = new ArrayList<>();
        try (ExecutorService pool = Executors.newFixedThreadPool(signIns)) {
            List<Future<HttpResponse<String>>> responses = new ArrayList<>();
            for (int i = 0; i < signIns; i++) {
                Browser browser = browsers.get(i);
                Map<String, String> form = forms.get(i);
                responses.add(pool.submit(() -> {
                    start.await();
                    return browser.post("/login", form);
                }));
            }
            start.countDown();
            for (Future<HttpResponse<String>> response : responses) {
                statuses.add(response.get(60, TimeUnit.SECONDS).statusCode());
            }
        }

        // Every sign-in either succeeded or was told to come back; none failed or errored.
        assertThat(statuses).containsOnly(302, 503).contains(302, 503);
        assertThat(limiter.peakConcurrent()).isBetween(1, 2);
    }

    private void holdAllSlots() throws InterruptedException {
        while (limiter.tryAcquire(Duration.ofMillis(500))) {
            held++;
            if (held == 2) {
                return;
            }
        }
        throw new AssertionError("Could not take every hashing slot");
    }
}
