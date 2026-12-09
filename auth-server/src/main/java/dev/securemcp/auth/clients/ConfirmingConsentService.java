package dev.securemcp.auth.clients;

import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;

/**
 * Spring's consent store, plus: the first consent a user gives to a client from a metadata
 * document confirms that client, so it is no longer deleted as provisional.
 */
public final class ConfirmingConsentService implements OAuth2AuthorizationConsentService {

    private final OAuth2AuthorizationConsentService delegate;
    private final ClientMetadataDocuments documents;

    public ConfirmingConsentService(OAuth2AuthorizationConsentService delegate, ClientMetadataDocuments documents) {
        this.delegate = delegate;
        this.documents = documents;
    }

    @Override
    public void save(OAuth2AuthorizationConsent consent) {
        delegate.save(consent);
        documents.confirm(consent.getRegisteredClientId());
    }

    @Override
    public void remove(OAuth2AuthorizationConsent consent) {
        delegate.remove(consent);
    }

    @Override
    public OAuth2AuthorizationConsent findById(String registeredClientId, String principalName) {
        return delegate.findById(registeredClientId, principalName);
    }
}
