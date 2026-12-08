package dev.securemcp.mcp.auth;

import java.net.MalformedURLException;
import java.net.URI;
import java.time.Duration;

import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.CachingJWKSetSource;
import com.nimbusds.jose.jwk.source.JWKSetBasedJWKSource;
import com.nimbusds.jose.jwk.source.JWKSetCacheRefreshEvaluator;
import com.nimbusds.jose.jwk.source.JWKSetSource;
import com.nimbusds.jose.jwk.source.JWKSetSourceWrapper;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.RateLimitReachedException;
import com.nimbusds.jose.jwk.source.RateLimitedJWKSetSource;
import com.nimbusds.jose.jwk.source.URLBasedJWKSetSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;

/**
 * The issuer's signing keys: fetched from the JWKS URI, cached, re-fetched when a token names
 * an unknown kid (that is how key rotation is picked up), and with those re-fetches
 * rate-limited (docs/adr/0007).
 *
 * <p>Built by hand rather than by {@code NimbusJwtDecoder.withJwkSetUri}: Spring Security 7.2
 * turns Nimbus's rate limiting off there, so every token with an unknown kid made the server
 * fetch the JWKS again (measured: 50 such tokens, 50 fetches). An attacker needs no valid key
 * for that.
 *
 * <p>The chain is: cache, then {@link LastGoodOnRateLimit}, then the rate limiter, then the
 * HTTP fetch. A rate-limited refresh answers with the last JWKS fetched successfully instead
 * of failing. Without that, an attacker who keeps the refresh budget spent would (1) turn
 * their own invalid tokens into 500s instead of 401s, and (2) make the cache's routine
 * refresh fail when its TTL ends, locking out every legitimate token until the next window.
 * A real failure to reach the issuer is not hidden: it still fails as before.
 */
final class JwksKeySource {

    /** How long fetched keys are used before the JWKS is fetched again. */
    static final Duration CACHE_TTL = Duration.ofMinutes(5);
    static final Duration REFRESH_TIMEOUT = Duration.ofSeconds(5);
    /** Nimbus allows at most two fetches per interval, however many unknown kids arrive. */
    static final Duration MIN_REFRESH_INTERVAL = Duration.ofSeconds(30);
    // A slow or huge JWKS response cannot tie up request threads or memory.
    static final int CONNECT_TIMEOUT_MS = 2_000;
    static final int READ_TIMEOUT_MS = 3_000;
    static final int MAX_BYTES = 50 * 1024;

    private JwksKeySource() {
    }

    static JWKSource<SecurityContext> create(URI jwksUri) {
        return create(jwksUri, CACHE_TTL, MIN_REFRESH_INTERVAL);
    }

    /** With explicit timings, for tests that cannot wait five minutes for a cache to expire. */
    static JWKSource<SecurityContext> create(URI jwksUri, Duration cacheTtl, Duration minRefreshInterval) {
        JWKSetSource<SecurityContext> fetch;
        try {
            fetch = new URLBasedJWKSetSource<>(jwksUri.toURL(),
                    new DefaultResourceRetriever(CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS, MAX_BYTES));
        }
        catch (MalformedURLException e) {
            throw new IllegalArgumentException("securemcp.auth.jwks-uri: " + jwksUri, e);
        }
        JWKSetSource<SecurityContext> rateLimited = new RateLimitedJWKSetSource<>(fetch,
                minRefreshInterval.toMillis(), null);
        JWKSetSource<SecurityContext> cached = new CachingJWKSetSource<>(new LastGoodOnRateLimit(rateLimited),
                cacheTtl.toMillis(), REFRESH_TIMEOUT.toMillis(), null);
        return new JWKSetBasedJWKSource<>(cached);
    }

    /** Answers a rate-limited refresh with the last key set fetched successfully, if there is one. */
    static final class LastGoodOnRateLimit extends JWKSetSourceWrapper<SecurityContext> {

        private volatile JWKSet lastGood;

        LastGoodOnRateLimit(JWKSetSource<SecurityContext> source) {
            super(source);
        }

        @Override
        public JWKSet getJWKSet(JWKSetCacheRefreshEvaluator refreshEvaluator, long currentTime,
                SecurityContext context) throws KeySourceException {
            try {
                JWKSet fetched = getSource().getJWKSet(refreshEvaluator, currentTime, context);
                lastGood = fetched;
                return fetched;
            }
            catch (RateLimitReachedException e) {
                JWKSet fallback = lastGood;
                if (fallback == null) {
                    throw e;
                }
                return fallback;
            }
        }
    }
}
