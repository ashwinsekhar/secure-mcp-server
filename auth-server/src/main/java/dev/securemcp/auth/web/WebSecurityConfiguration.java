package dev.securemcp.auth.web;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import dev.securemcp.auth.login.LoginThrottle;
import dev.securemcp.auth.login.LoginThrottleFilter;
import dev.securemcp.auth.users.PasswordHashingBusyException;
import dev.securemcp.auth.users.UserAccount;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy;

/**
 * The browser-facing part: sign-in (and later consent and account pages). The OAuth
 * endpoints get their own chain, ahead of this one.
 */
@Configuration(proxyBeanMethods = false)
public class WebSecurityConfiguration {

    /**
     * No inline scripts or styles, nothing from other origins, never framed (clickjacking on
     * the sign-in and consent pages). No form-action directive: browsers apply it to the
     * redirects that follow a form post, and consent ends in a redirect to the client.
     */
    static final String CONTENT_SECURITY_POLICY =
            "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'";

    static final String BUSY_RETRY_AFTER_SECONDS = "1";

    private static final byte[] BUSY_PAGE = """
            <!DOCTYPE html>
            <html lang="en"><head><meta charset="utf-8"><title>Busy</title>
            <link rel="stylesheet" href="/css/auth.css"></head>
            <body><main class="card"><h1>Sign-in is busy</h1>
            <p>Too many people are signing in right now. Wait a second, then <a href="/login">try again</a>.</p>
            </main></body></html>
            """.getBytes(StandardCharsets.UTF_8);

    @Bean
    @Order(2)
    SecurityFilterChain webSecurity(HttpSecurity http, LoginThrottle throttle) throws Exception {
        SavedRequestAwareAuthenticationSuccessHandler success = new SavedRequestAwareAuthenticationSuccessHandler() {
            @Override
            public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                    Authentication authentication) throws ServletException, IOException {
                throttle.recordSuccess(UserAccount.normalize(authentication.getName()));
                super.onAuthenticationSuccess(request, response, authentication);
            }
        };
        success.setDefaultTargetUrl("/account");

        SimpleUrlAuthenticationFailureHandler failure = new SimpleUrlAuthenticationFailureHandler("/login?error") {
            @Override
            public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
                    AuthenticationException exception) throws IOException, ServletException {
                if (PasswordHashingBusyException.isCause(exception)) {
                    // The password was never checked: not a failed attempt, just come back shortly.
                    busy(response);
                    return;
                }
                throttle.recordFailure(request.getRemoteAddr(), UserAccount.normalize(request.getParameter("username")));
                super.onAuthenticationFailure(request, response, exception);
            }
        };

        http
                .authorizeHttpRequests(requests -> requests
                        .requestMatchers(HttpMethod.GET, "/login", "/css/**", "/actuator/health",
                                "/actuator/health/**").permitAll()
                        .requestMatchers("/error").permitAll()
                        .anyRequest().authenticated())
                .formLogin(form -> form
                        .loginPage("/login")
                        .successHandler(success)
                        .failureHandler(failure)
                        .permitAll())
                .logout(logout -> logout.logoutSuccessUrl("/login?logout"))
                .addFilterBefore(new LoginThrottleFilter(throttle), UsernamePasswordAuthenticationFilter.class)
                .headers(headers -> headers
                        .contentSecurityPolicy(csp -> csp.policyDirectives(CONTENT_SECURITY_POLICY))
                        .frameOptions(HeadersConfigurer.FrameOptionsConfig::deny)
                        .referrerPolicy(referrer -> referrer.policy(ReferrerPolicy.NO_REFERRER)));
        return http.build();
    }

    /** 503: every password-hashing slot is in use (docs/adr/0008). Static text only. */
    static void busy(HttpServletResponse response) throws IOException {
        response.setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
        response.setHeader(HttpHeaders.RETRY_AFTER, BUSY_RETRY_AFTER_SECONDS);
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        response.setContentType(MediaType.TEXT_HTML_VALUE + ";charset=UTF-8");
        response.getOutputStream().write(BUSY_PAGE);
    }
}
