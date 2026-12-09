package dev.securemcp.auth;

import java.time.Clock;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.context.annotation.Bean;

/** The OAuth 2.1 authorization server for secure-mcp-server (docs/adr/0008). */
@SpringBootApplication
@ConfigurationPropertiesScan
public class AuthServerApplication {

    public static void main(String[] args) {
        SpringApplication.run(AuthServerApplication.class, args);
    }

    /** One clock for every time-based rule (throttling, token lifetimes), so tests can move it. */
    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }
}
