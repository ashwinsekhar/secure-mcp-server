package dev.securemcp.auth.login;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Optional;

import dev.securemcp.auth.users.UserAccount;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Runs before the password is checked: a throttled attempt gets 429 with Retry-After and is
 * not evaluated at all, so even the right password is refused until the wait is over. That
 * keeps throttled guesses from learning anything.
 */
public class LoginThrottleFilter extends OncePerRequestFilter {

    static final String LOGIN_PATH = "/login";

    private final LoginThrottle throttle;

    public LoginThrottleFilter(LoginThrottle throttle) {
        this.throttle = throttle;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !("POST".equals(request.getMethod()) && LOGIN_PATH.equals(request.getServletPath()));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String username = UserAccount.normalize(request.getParameter("username"));
        Optional<Duration> wait = throttle.retryAfter(request.getRemoteAddr(), username);
        if (wait.isEmpty()) {
            chain.doFilter(request, response);
            return;
        }
        long seconds = Math.max(1, (wait.get().toMillis() + 999) / 1000);
        response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
        response.setHeader(HttpHeaders.RETRY_AFTER, Long.toString(seconds));
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        response.setContentType(MediaType.TEXT_HTML_VALUE + ";charset=UTF-8");
        // Static text plus a number: nothing from the request is echoed.
        response.getOutputStream().write(("""
                <!DOCTYPE html>
                <html lang="en"><head><meta charset="utf-8"><title>Too many attempts</title>
                <link rel="stylesheet" href="/css/auth.css"></head>
                <body><main class="card"><h1>Too many sign-in attempts</h1>
                <p>Wait %d seconds, then <a href="/login">try again</a>.</p></main></body></html>
                """.formatted(seconds)).getBytes(StandardCharsets.UTF_8));
    }
}
