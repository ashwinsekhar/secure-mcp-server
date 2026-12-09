package dev.securemcp.auth.clients;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.Map;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Limits dynamic registrations per address and in total, per window (docs/adr/0008), and
 * turns the endpoint off entirely when dynamic registration is disabled. In memory, per
 * instance: the limits bound how fast the client table can grow, not who may register.
 */
public final class RegistrationRateLimitFilter extends OncePerRequestFilter {

    private static final int MAX_TRACKED_ADDRESSES = 10_000;
    private static final byte[] LIMITED = "{\"error\":\"too_many_requests\"}".getBytes(StandardCharsets.UTF_8);

    private final String registrationEndpoint;
    private final ClientRegistrationProperties.Dynamic settings;
    private final Clock clock;
    private final Deque<Instant> all = new ArrayDeque<>();
    private final Map<String, Deque<Instant>> byAddress = new LinkedHashMap<>(16, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Deque<Instant>> eldest) {
            return size() > MAX_TRACKED_ADDRESSES;
        }
    };

    public RegistrationRateLimitFilter(String registrationEndpoint, ClientRegistrationProperties settings, Clock clock) {
        this.registrationEndpoint = registrationEndpoint;
        this.settings = settings.dynamic();
        this.clock = clock;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !("POST".equals(request.getMethod()) && registrationEndpoint.equals(request.getServletPath()));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (!settings.enabled()) {
            response.sendError(HttpServletResponse.SC_NOT_FOUND);
            return;
        }
        Duration wait = admit(request.getRemoteAddr());
        if (wait != null) {
            response.setStatus(429);
            response.setHeader(HttpHeaders.RETRY_AFTER, Long.toString(Math.max(1, wait.toSeconds())));
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getOutputStream().write(LIMITED);
            return;
        }
        chain.doFilter(request, response);
    }

    /** Counts the attempt if it is allowed; otherwise how long until it would be. */
    private synchronized Duration admit(String address) {
        Instant now = clock.instant();
        Instant windowStart = now.minus(settings.window());
        Deque<Instant> mine = byAddress.computeIfAbsent(address, key -> new ArrayDeque<>());
        expire(all, windowStart);
        expire(mine, windowStart);
        if (mine.size() >= settings.maxPerAddress()) {
            return Duration.between(now, mine.peekFirst().plus(settings.window()));
        }
        if (all.size() >= settings.maxTotal()) {
            return Duration.between(now, all.peekFirst().plus(settings.window()));
        }
        mine.addLast(now);
        all.addLast(now);
        return null;
    }

    private static void expire(Deque<Instant> attempts, Instant windowStart) {
        while (!attempts.isEmpty() && !attempts.peekFirst().isAfter(windowStart)) {
            attempts.removeFirst();
        }
    }
}
