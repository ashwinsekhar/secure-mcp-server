package dev.securemcp.auth.web;

import java.security.Principal;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import dev.securemcp.auth.server.AuthorizationServerConfiguration;
import dev.securemcp.auth.server.Consents;
import dev.securemcp.auth.server.Scopes;
import dev.securemcp.auth.users.UserAccount;
import dev.securemcp.auth.users.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

/**
 * The consent page Spring Authorization Server sends the user to, and the account page's
 * list of consents given. Every value from the request or a client registration is shown
 * through Thymeleaf's escaping; nothing is echoed raw.
 */
@Controller
class ConsentController {

    private final RegisteredClientRepository clients;
    private final OAuth2AuthorizationConsentService consentService;
    private final UserRepository users;
    private final Consents consents;

    ConsentController(RegisteredClientRepository clients, OAuth2AuthorizationConsentService consentService,
            UserRepository users, Consents consents) {
        this.clients = clients;
        this.consentService = consentService;
        this.users = users;
        this.consents = consents;
    }

    /** A scope as the page shows it. */
    record ScopeView(String scope, String description) {
    }

    @GetMapping(AuthorizationServerConfiguration.CONSENT_PAGE)
    String consent(Principal principal, @RequestParam(OAuth2ParameterNames.CLIENT_ID) String clientId,
            @RequestParam(name = OAuth2ParameterNames.SCOPE, defaultValue = "") String scope,
            @RequestParam(OAuth2ParameterNames.STATE) String state, CsrfToken csrf, Model model) {
        RegisteredClient client = clients.findByClientId(clientId);
        if (client == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown client");
        }
        UserAccount user = users.findByUsername(principal.getName())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.FORBIDDEN));
        Set<String> grantable = Scopes.grantableBy(user.role());
        OAuth2AuthorizationConsent previous = consentService.findById(client.getId(), principal.getName());
        Set<String> alreadyGiven = previous == null ? Set.of() : previous.getScopes();

        List<ScopeView> toApprove = new ArrayList<>();
        List<ScopeView> approvedBefore = new ArrayList<>();
        List<ScopeView> notGrantable = new ArrayList<>();
        // In a fixed order (Spring passes the scopes as a set): this server's own scopes first.
        List<String> requestedScopes = new ArrayList<>(new LinkedHashSet<>(Arrays.asList(scope.trim().split("\\s+"))));
        requestedScopes.sort(Comparator.comparingInt(
                s -> Scopes.ALL.contains(s) ? Scopes.ALL.indexOf(s) : Scopes.ALL.size()));
        for (String requested : requestedScopes) {
            if (requested.isEmpty()) {
                continue;
            }
            ScopeView view = new ScopeView(requested, Scopes.describe(requested));
            if (!grantable.contains(requested)) {
                notGrantable.add(view);
            }
            else if (alreadyGiven.contains(requested)) {
                approvedBefore.add(view);
            }
            else {
                toApprove.add(view);
            }
        }

        model.addAttribute("clientName", client.getClientName());
        model.addAttribute("clientId", client.getClientId());
        model.addAttribute("username", user.username());
        model.addAttribute("state", state);
        model.addAttribute("toApprove", toApprove);
        model.addAttribute("approvedBefore", approvedBefore);
        model.addAttribute("notGrantable", notGrantable);
        model.addAttribute("csrf", csrf);
        return "consent";
    }

    @GetMapping("/account")
    String account(Principal principal, CsrfToken csrf, Model model) {
        model.addAttribute("csrf", csrf);
        model.addAttribute("username", principal.getName());
        users.findByUsername(principal.getName())
                .ifPresent(user -> model.addAttribute("role", user.role().dbValue()));
        model.addAttribute("consents", consents.givenBy(principal.getName()));
        return "account";
    }

    @PostMapping("/account/consents/revoke")
    String revoke(Principal principal, @RequestParam("client") String registeredClientId) {
        consents.revoke(principal.getName(), registeredClientId);
        return "redirect:/account?revoked";
    }
}
