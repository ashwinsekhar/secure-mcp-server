package dev.securemcp.mcp.auth;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class QueryStringRejectingBearerTokenResolverTest {

    @ParameterizedTest
    @ValueSource(strings = {"access_token=abc", "a=1&access_token=abc", "access_token", "access%5Ftoken=abc",
            "access_%74oken=abc"})
    void findsATokenParameterHoweverItIsWritten(String query) {
        assertThat(QueryStringRejectingBearerTokenResolver.hasAccessTokenParameter(query)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "a=1", "my_access_token=abc", "token=abc", "x=access_token", "bad=%zz"})
    void ignoresOtherParameters(String query) {
        assertThat(QueryStringRejectingBearerTokenResolver.hasAccessTokenParameter(query)).isFalse();
    }
}
