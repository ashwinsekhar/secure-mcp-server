package dev.securemcp.auth.clients;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ClientUrisTest {

    @ParameterizedTest
    @ValueSource(strings = {
            "https://app.example/client.json", "https://app.example/.well-known/oauth-client",
            "https://app.example:443/clients/mcp"})
    void documentUrlsAreAccepted(String clientId) {
        assertThat(ClientUris.documentUrl(clientId)).isPresent();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "http://app.example/client.json",            // not https
            "https://app.example", "https://app.example/", // no path
            "https://app.example:8443/client.json",      // not the default port: no port probing
            "https://app.example:22/client.json",
            "https://app.example:0/client.json",
            "https://app.example/client.json#x",         // fragment
            "https://user@app.example/client.json",      // user info
            "https://app.example/client.json?v=1",       // query
            "https://app.example/a/../client.json",      // dot segment
            "https://app.example/a/%2e%2e/client.json",  // encoded dot segment
            "https://10.0.0.1/client.json",              // IP literal
            "https://[::1]/client.json",                 // IP literal
            "https://app.example/client json",           // not a URI
            "test-client"})
    void otherClientIdsAreNotDocumentUrls(String clientId) {
        assertThat(ClientUris.documentUrl(clientId)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "https://app.example/callback", "http://localhost:3000/callback", "http://127.0.0.1/cb",
            "http://[::1]:8080/cb", "https://app.example/cb?tenant=1"})
    void acceptableRedirectUris(String uri) {
        assertThat(ClientUris.isAcceptableRedirectUri(uri)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "http://app.example/callback", "http://localhost.app.example/cb", "javascript:alert(1)",
            "data:text/html,x", "myapp:/callback", "/relative", "https://app.example/cb#fragment",
            "https://user:pw@app.example/cb", ""})
    void unacceptableRedirectUris(String uri) {
        assertThat(ClientUris.isAcceptableRedirectUri(uri)).isFalse();
    }
}
