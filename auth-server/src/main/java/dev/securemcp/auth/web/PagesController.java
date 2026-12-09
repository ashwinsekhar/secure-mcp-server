package dev.securemcp.auth.web;

import java.security.Principal;

import dev.securemcp.auth.users.UserRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
class PagesController {

    private final UserRepository users;

    PagesController(UserRepository users) {
        this.users = users;
    }

    @GetMapping("/login")
    String login(CsrfToken csrf, Model model) {
        model.addAttribute("csrf", csrf);
        return "login";
    }

    @GetMapping("/account")
    String account(Principal principal, CsrfToken csrf, Model model) {
        model.addAttribute("csrf", csrf);
        model.addAttribute("username", principal.getName());
        users.findByUsername(principal.getName())
                .ifPresent(user -> model.addAttribute("role", user.role().dbValue()));
        return "account";
    }
}
