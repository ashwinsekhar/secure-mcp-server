package dev.securemcp.auth.keys;

import java.time.Clock;

import com.nimbusds.jose.jwk.JWK;
import dev.securemcp.auth.server.AuthorizationServerProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Wires {@link SigningKeys} in as Spring Authorization Server's JWK source (the JWKS endpoint
 * publishes its public keys) and as the key behind the JWT encoder.
 */
@Configuration(proxyBeanMethods = false)
@EnableScheduling
public class SigningKeyConfiguration {

    private static final Logger log = LoggerFactory.getLogger(SigningKeyConfiguration.class);

    @Bean
    SigningKeys signingKeys(SigningKeyRepository repository, SigningKeyProperties settings,
            AuthorizationServerProperties authorization, Clock clock, TransactionTemplate transactions) {
        // A previous key is unpublished one rotation interval after it stopped signing. Tokens
        // it signed, including by an instance that has not reloaded yet, must expire first.
        if (settings.rotationInterval().compareTo(authorization.accessTokenTtl().plus(settings.refreshInterval())) <= 0) {
            throw new IllegalArgumentException("securemcp.signing-keys.rotation-interval must be longer than "
                    + "access-token-ttl + refresh-interval");
        }
        return new SigningKeys(repository, settings, clock, transactions);
    }

    /**
     * Signs with the one key that has its private half loaded: the current key. (The JWK
     * source also holds the next and previous public keys.)
     */
    @Bean
    JwtEncoder jwtEncoder(SigningKeys keys) {
        NimbusJwtEncoder encoder = new NimbusJwtEncoder(keys);
        encoder.setJwkSelector(candidates -> candidates.stream().filter(JWK::isPrivate).findFirst()
                .orElseThrow(() -> new IllegalStateException("No current signing key is loaded")));
        return encoder;
    }

    /** Keys are loaded before the server takes requests, and checked on a schedule after. */
    @Bean
    SigningKeyMaintenance signingKeyMaintenance(SigningKeys keys) {
        return new SigningKeyMaintenance(keys);
    }

    static final class SigningKeyMaintenance implements SmartInitializingSingleton {

        private final SigningKeys keys;

        SigningKeyMaintenance(SigningKeys keys) {
            this.keys = keys;
        }

        /** After every bean (and the Flyway migration) is ready, before the web server starts. */
        @Override
        public void afterSingletonsInstantiated() {
            keys.rotateIfDue();
            log.info("Signing with key {}", keys.currentKid());
        }

        @Scheduled(initialDelayString = "${securemcp.signing-keys.refresh-interval}",
                fixedDelayString = "${securemcp.signing-keys.refresh-interval}")
        void maintain() {
            try {
                keys.rotateIfDue();
            }
            catch (RuntimeException e) {
                // Keep serving the keys already loaded; the next run tries again.
                log.error("Signing key maintenance failed; still signing with {}", keys.currentKid(), e);
            }
        }
    }
}
