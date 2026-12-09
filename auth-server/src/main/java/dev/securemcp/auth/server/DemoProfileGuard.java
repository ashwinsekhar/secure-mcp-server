package dev.securemcp.auth.server;

import java.net.URI;
import java.util.Locale;
import java.util.Set;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * The demo profile creates users whose passwords sit in .env.example and turns off secure
 * cookies. It is for the local stack only, so it refuses to start unless the issuer is
 * http://localhost or http://127.0.0.1 (any port). A deployment that enables it by mistake
 * fails at startup, before serving anything or writing a demo user (docs/adr/0008).
 */
@Component
@Profile("demo")
public class DemoProfileGuard {

    private static final Set<String> LOCAL_HOSTS = Set.of("localhost", "127.0.0.1");

    public DemoProfileGuard(AuthorizationServerProperties settings) {
        check(settings.issuer());
    }

    static void check(URI issuer) {
        if (!"http".equals(issuer.getScheme()) || issuer.getHost() == null
                || !LOCAL_HOSTS.contains(issuer.getHost().toLowerCase(Locale.ROOT))) {
            throw new IllegalStateException("The demo profile is for the local stack only: its issuer must be "
                    + "http://localhost or http://127.0.0.1, not " + issuer + ". Remove \"demo\" from "
                    + "SPRING_PROFILES_ACTIVE outside your machine.");
        }
    }
}
