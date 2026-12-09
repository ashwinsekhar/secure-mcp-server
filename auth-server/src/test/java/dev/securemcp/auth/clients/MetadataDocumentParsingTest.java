package dev.securemcp.auth.clients;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class MetadataDocumentParsingTest {

    private static final String ID = "https://app.example/client.json";

    @Test
    void theNameAndRedirectUrisAreTaken() throws Exception {
        ClientMetadataDocuments.Document document = parse("""
                {"client_id": "%s", "client_name": "  Example\\u0007 App ", "redirect_uris": ["https://app.example/cb",
                 "http://localhost:3000/cb"], "grant_types": ["authorization_code", "refresh_token"],
                 "response_types": ["code"], "token_endpoint_auth_method": "none", "logo_uri": "ignored"}""".formatted(ID));

        assertThat(document.clientName()).isEqualTo("Example App");
        assertThat(document.redirectUris()).containsExactly("https://app.example/cb", "http://localhost:3000/cb");
    }

    @Test
    void withoutANameTheHostIsShown() throws Exception {
        assertThat(parse("{\"client_id\": \"%s\", \"redirect_uris\": [\"https://app.example/cb\"]}".formatted(ID))
                .clientName()).isEqualTo("app.example");
    }

    @Test
    void longNamesAreCut() throws Exception {
        String name = "n".repeat(300);
        assertThat(parse("{\"client_id\": \"%s\", \"client_name\": \"%s\", \"redirect_uris\": [\"https://a.example/cb\"]}"
                .formatted(ID, name)).clientName()).hasSize(ClientMetadataDocuments.MAX_NAME_LENGTH);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "[]",
            "not json",
            "{\"redirect_uris\": [\"https://app.example/cb\"]}",
            "{\"client_id\": \"https://evil.example/client.json\", \"redirect_uris\": [\"https://app.example/cb\"]}",
            "{\"client_id\": \"$ID\", \"redirect_uris\": []}",
            "{\"client_id\": \"$ID\", \"redirect_uris\": \"https://app.example/cb\"}",
            "{\"client_id\": \"$ID\", \"redirect_uris\": [\"http://app.example/cb\"]}",
            "{\"client_id\": \"$ID\", \"redirect_uris\": [\"https://app.example/cb#x\"]}",
            "{\"client_id\": \"$ID\", \"redirect_uris\": [42]}",
            "{\"client_id\": \"$ID\", \"redirect_uris\": [\"https://a.example/cb\"], \"client_secret\": \"s\"}",
            "{\"client_id\": \"$ID\", \"redirect_uris\": [\"https://a.example/cb\"], \"token_endpoint_auth_method\": \"private_key_jwt\"}",
            "{\"client_id\": \"$ID\", \"redirect_uris\": [\"https://a.example/cb\"], \"grant_types\": [\"client_credentials\"]}",
            "{\"client_id\": \"$ID\", \"redirect_uris\": [\"https://a.example/cb\"], \"grant_types\": \"authorization_code\"}",
            "{\"client_id\": \"$ID\", \"redirect_uris\": [\"https://a.example/cb\"], \"response_types\": [\"token\"]}"})
    void unusableDocumentsAreRefused(String json) {
        assertThatThrownBy(() -> parse(json.replace("$ID", ID)))
                .isInstanceOf(ClientMetadataDocuments.InvalidDocument.class);
    }

    @Test
    void atMostTenRedirectUris() {
        String uris = "\"https://a.example/cb\",".repeat(11).replaceAll(",$", "");
        assertThatThrownBy(() -> parse("{\"client_id\": \"%s\", \"redirect_uris\": [%s]}".formatted(ID, uris)))
                .isInstanceOf(ClientMetadataDocuments.InvalidDocument.class);
    }

    private static ClientMetadataDocuments.Document parse(String json) throws Exception {
        return ClientMetadataDocuments.parse(ID, json.getBytes(StandardCharsets.UTF_8));
    }
}
