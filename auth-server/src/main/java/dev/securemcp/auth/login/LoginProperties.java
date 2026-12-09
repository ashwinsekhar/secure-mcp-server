package dev.securemcp.auth.login;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Sign-in throttling (docs/adr/0008).
 *
 * @param window                         how long a failed attempt counts
 * @param maxFailuresPerAddress          failures from one address within the window after
 *                                       which that address is refused until the window passes
 * @param failuresBeforeUsernameSlowdown failures for one username (from any address) within
 *                                       the window after which that username is slowed down
 * @param usernameInterval               the slowed-down rate: one attempt per interval
 */
@ConfigurationProperties("securemcp.login")
public record LoginProperties(Duration window, int maxFailuresPerAddress, int failuresBeforeUsernameSlowdown,
        Duration usernameInterval) {

    public LoginProperties {
        if (window == null || usernameInterval == null || maxFailuresPerAddress < 1
                || failuresBeforeUsernameSlowdown < 1) {
            throw new IllegalArgumentException("securemcp.login needs window, max-failures-per-address, "
                    + "failures-before-username-slowdown and username-interval");
        }
    }
}
