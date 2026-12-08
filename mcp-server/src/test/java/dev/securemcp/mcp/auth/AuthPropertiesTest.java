package dev.securemcp.mcp.auth;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;

/** No defaults that could accept the wrong tokens: incomplete or malformed config stops startup. */
class AuthPropertiesTest {

    private static final String[] COMPLETE = {
            "securemcp.auth.resource=https://mcp.example.com/mcp",
            "securemcp.auth.issuer=https://auth.example.com",
            "securemcp.auth.jwks-uri=https://auth.example.com/oauth2/jwks"};

    private final ApplicationContextRunner context = new ApplicationContextRunner()
            .withUserConfiguration(Properties.class);

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(AuthProperties.class)
    static class Properties {
    }

    @Test
    void startsWithAllThreeSettings() {
        context.withPropertyValues(COMPLETE).run(started -> {
            assertThat(started).hasNotFailed();
            AuthProperties properties = started.getBean(AuthProperties.class);
            assertThat(properties.metadataUri())
                    .isEqualTo(URI.create("https://mcp.example.com/.well-known/oauth-protected-resource/mcp"));
        });
    }

    @Test
    void failsToStartWithNoAuthConfigurationAtAll() {
        context.run(started -> assertThat(started).hasFailed().getFailure().rootCause()
                .hasMessageContaining("securemcp.auth.resource is required"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"resource", "issuer", "jwks-uri"})
    void failsToStartWhenAnySettingIsMissing(String missing) {
        String[] withoutOne = java.util.Arrays.stream(COMPLETE)
                .filter(setting -> !setting.startsWith("securemcp.auth." + missing + "=")).toArray(String[]::new);

        context.withPropertyValues(withoutOne).run(started -> assertThat(started).hasFailed().getFailure()
                .rootCause().hasMessageContaining("securemcp.auth." + missing + " is required"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"mcp.example.com/mcp", "/mcp", "ftp://mcp.example.com/mcp",
            "https://mcp.example.com/mcp#fragment", "https://mcp.example.com/mcp?tenant=1",
            "https://user:pass@mcp.example.com/mcp"})
    void failsToStartWithAMalformedResource(String resource) {
        context.withPropertyValues(COMPLETE).withPropertyValues("securemcp.auth.resource=" + resource)
                .run(started -> assertThat(started).hasFailed().getFailure().rootCause()
                        .hasMessageContaining("securemcp.auth.resource"));
    }

    @Test
    void metadataUrlKeepsThePortAndIsRootForABareOrigin() {
        AuthProperties local = new AuthProperties(URI.create("http://localhost:8080/mcp"),
                URI.create("http://issuer:9000"), URI.create("http://issuer:9000/jwks.json"));
        AuthProperties bare = new AuthProperties(URI.create("https://mcp.example.com"),
                URI.create("https://auth.example.com"), URI.create("https://auth.example.com/jwks"));

        assertThat(local.metadataUri())
                .isEqualTo(URI.create("http://localhost:8080/.well-known/oauth-protected-resource/mcp"));
        assertThat(bare.metadataUri()).isEqualTo(URI.create("https://mcp.example.com/.well-known/oauth-protected-resource"));
        assertThat(bare.resourcePath()).isEmpty();
    }
}
