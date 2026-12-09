package dev.securemcp.auth.clients;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class RegistrationRateLimitFilterTest {

    private static final Instant START = Instant.parse("2026-12-09T10:00:00Z");

    @Test
    void eachAddressHasItsOwnLimitWithinTheWindow() throws Exception {
        RegistrationRateLimitFilter filter = filter(true, Clock.fixed(START, ZoneOffset.UTC));

        assertThat(register(filter, "203.0.113.1")).isEqualTo(200);
        assertThat(register(filter, "203.0.113.1")).isEqualTo(200);
        MockHttpServletResponse refused = response(filter, "203.0.113.1");
        assertThat(refused.getStatus()).isEqualTo(429);
        assertThat(refused.getHeader("Retry-After")).isEqualTo("3600");
        assertThat(register(filter, "203.0.113.2")).isEqualTo(200);
    }

    @Test
    void allAddressesTogetherHaveALimit() throws Exception {
        RegistrationRateLimitFilter filter = filter(true, Clock.fixed(START, ZoneOffset.UTC));

        for (int i = 1; i <= 3; i++) {
            assertThat(register(filter, "198.51.100." + i)).isEqualTo(200);
        }
        assertThat(register(filter, "198.51.100.4")).isEqualTo(429);
    }

    @Test
    void theWindowMovesOn() throws Exception {
        MovableClock clock = new MovableClock();
        RegistrationRateLimitFilter filter = filter(true, clock);
        register(filter, "203.0.113.1");
        register(filter, "203.0.113.1");
        assertThat(register(filter, "203.0.113.1")).isEqualTo(429);

        clock.now = START.plus(Duration.ofHours(1)).plusSeconds(1);

        assertThat(register(filter, "203.0.113.1")).isEqualTo(200);
    }

    @Test
    void whenDisabledTheEndpointDoesNotExist() throws Exception {
        assertThat(register(filter(false, Clock.systemUTC()), "203.0.113.1")).isEqualTo(404);
    }

    @Test
    void otherRequestsAreLeftAlone() throws Exception {
        RegistrationRateLimitFilter filter = filter(false, Clock.systemUTC());
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/register");
        request.setServletPath("/oauth2/register");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertThat(chain.getRequest()).isNotNull();
    }

    private static RegistrationRateLimitFilter filter(boolean enabled, Clock clock) {
        ClientRegistrationProperties settings = new ClientRegistrationProperties(
                new ClientRegistrationProperties.MetadataDocuments(Duration.ofMinutes(5), Duration.ofHours(24),
                        Duration.ofMinutes(5), Duration.ofHours(1), 8),
                new ClientRegistrationProperties.Dynamic(enabled, 2, 3, Duration.ofHours(1), Duration.ofHours(24)));
        return new RegistrationRateLimitFilter("/oauth2/register", settings, clock);
    }

    private static int register(RegistrationRateLimitFilter filter, String address) throws Exception {
        return response(filter, address).getStatus();
    }

    private static MockHttpServletResponse response(RegistrationRateLimitFilter filter, String address)
            throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/oauth2/register");
        request.setServletPath("/oauth2/register");
        request.setRemoteAddr(address);
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, new MockFilterChain());
        return response;
    }

    private static final class MovableClock extends Clock {

        Instant now = START;

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }
    }
}
