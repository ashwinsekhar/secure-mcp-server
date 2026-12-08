package dev.securemcp.mcp.transport;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;

import io.modelcontextprotocol.server.transport.HeaderAccessor;
import io.modelcontextprotocol.server.transport.ServerHttpHeaderValidator;
import io.modelcontextprotocol.server.transport.ServerTransportSecurityException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** The Origin allowlist: local browser clients in, everything foreign out with 403. */
class OriginValidationTest {

    private final ServerHttpHeaderValidator defaults = validator(new AllowedOriginsProperties(null));

    @Test
    void requestWithoutOriginIsAllowed() {
        // Non-browser clients (curl, SDKs, agents) send no Origin and must keep working.
        assertThatCode(() -> defaults.validate(headers(Map.of()))).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://localhost:6274", "http://localhost:8080", "http://localhost",
            "http://127.0.0.1:8080", "http://127.0.0.1"})
    void localOriginsAreAllowedByDefault(String origin) {
        assertThatCode(() -> defaults.validate(origin(origin))).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "http://evil.example",             // a foreign site
            "http://evil.example:8080",
            "http://localhost.evil.example",   // prefix trick
            "http://localhost:8080.evil.example",
            "http://localhost:99999",          // not a port
            "https://localhost:8080",          // scheme is part of the origin
            "http://[::1]:8080",               // not in the default list
            "null"})                           // sandboxed or file:// pages
    void foreignOriginsAreRejectedWith403(String origin) {
        assertThatThrownBy(() -> defaults.validate(origin(origin)))
                .isInstanceOfSatisfying(ServerTransportSecurityException.class,
                        e -> assertThat(e.getStatusCode()).isEqualTo(403));
    }

    @Test
    void configuredListReplacesTheDefault() {
        ServerHttpHeaderValidator configured =
                validator(new AllowedOriginsProperties(List.of("https://inspector.example")));

        assertThatCode(() -> configured.validate(origin("https://inspector.example"))).doesNotThrowAnyException();
        assertThatThrownBy(() -> configured.validate(origin("http://localhost:6274")))
                .isInstanceOf(ServerTransportSecurityException.class);
    }

    @Test
    void emptyListAllowsNoBrowserOrigin() {
        ServerHttpHeaderValidator none = validator(new AllowedOriginsProperties(List.of()));

        assertThatThrownBy(() -> none.validate(origin("http://localhost:6274")))
                .isInstanceOf(ServerTransportSecurityException.class);
        assertThatCode(() -> none.validate(headers(Map.of()))).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @ValueSource(strings = {"*", "localhost:8080", "http://localhost:8080/", "http://localhost/mcp",
            "ftp://localhost", "http://localhost:abc", ""})
    void malformedEntriesFailAtStartup(String entry) {
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new AllowedOriginsProperties(List.of(entry)))
                .withMessageContaining("securemcp.mcp.allowed-origins");
    }

    @Test
    void ipv6OriginsCanBeConfigured() {
        ServerHttpHeaderValidator configured = validator(new AllowedOriginsProperties(List.of("http://[::1]:*")));

        assertThatCode(() -> configured.validate(origin("http://[::1]:8080"))).doesNotThrowAnyException();
    }

    private static ServerHttpHeaderValidator validator(AllowedOriginsProperties properties) {
        return new OriginValidationConfiguration().originValidator(properties);
    }

    private static HeaderAccessor origin(String value) {
        return headers(Map.of("Origin", List.of(value)));
    }

    private static HeaderAccessor headers(Map<String, List<String>> headers) {
        return new HeaderAccessor() {
            @Override
            public List<String> getHeader(String name) {
                return headers.entrySet().stream().filter(e -> e.getKey().equalsIgnoreCase(name))
                        .findFirst().map(Map.Entry::getValue).orElse(null);
            }

            @Override
            public List<String> getHeaderNames() {
                return List.copyOf(headers.keySet());
            }
        };
    }
}
