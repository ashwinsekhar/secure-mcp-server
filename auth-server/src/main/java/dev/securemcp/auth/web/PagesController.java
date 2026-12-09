package dev.securemcp.auth.web;

import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
class PagesController {

    @GetMapping("/login")
    String login(CsrfToken csrf, Model model) {
        model.addAttribute("csrf", csrf);
        return "login";
    }
}
