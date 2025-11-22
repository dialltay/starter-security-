package com.onesofts.security.config;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.logout.HeaderWriterLogoutHandler;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.header.writers.ClearSiteDataHeaderWriter;

import java.util.Arrays;
import java.util.List;

@ConditionalOnProperty(name = "onesofts.security.dev-roles", matchIfMissing = true, havingValue = "not_valide_value")
@EnableWebSecurity
@EnableMethodSecurity
@Configuration
@RequiredArgsConstructor
@Slf4j
public class OAut2ClientWebSecurity {
    private static final String[] COMMON_PUBLIC_PATH = {"/authenticated", "/denied", "/login", "/logout", "/oauth2/**"};
    private final SecurityConfiguration  securityConfiguration;
    private final List<Auth2ResourceSecurityConfiguration> auth2ResourceSecurityConfigurations;

    @Bean
    SecurityFilterChain springSecurityFilterChainClient(HttpSecurity http,
                                                        OAut2LogoutHandler oAut2LogoutHandler,
                                                        OAuth2UserService<OidcUserRequest, OidcUser> userService,
                                                        TenantSwitchFilter tenantSwitchFilter) throws Exception {

        log.debug(" Initializing Spring Security Client FilterChain");

    /* =========================
       CSRF CONFIGURATION
       ========================= */
        log.debug("Configuring CSRF protection");

        CsrfTokenRequestAttributeHandler csrfTokenRequestAttributeHandler =
                new CsrfTokenRequestAttributeHandler();
        csrfTokenRequestAttributeHandler.setCsrfRequestAttributeName(null);

        http.csrf(conf -> conf
                .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
                .csrfTokenRequestHandler(csrfTokenRequestAttributeHandler)
                .ignoringRequestMatchers(this.securityConfiguration.getPublicUrls())
        );

        log.debug("CSRF configured with CookieCsrfTokenRepository (HttpOnly=false)");
        log.debug("CSRF ignored for public URLs: {}", Arrays.toString(this.securityConfiguration.getPublicUrls()));

    /* =========================
       CORS
       ========================= */
        log.debug("Enabling CORS with default configuration");
        http.cors(Customizer.withDefaults());

    /* =========================
       AUTHORIZATION RULES
       ========================= */
        log.debug("Configuring authorization rules");

        http.authorizeHttpRequests(authorize -> authorize
                .requestMatchers(COMMON_PUBLIC_PATH).permitAll()
                .requestMatchers(this.securityConfiguration.getPublicUrls()).permitAll()
                .anyRequest().authenticated()
        );

        log.debug("Public paths permitted: {}", Arrays.toString(COMMON_PUBLIC_PATH));
        log.debug("Additional public URLs: {}", Arrays.toString(this.securityConfiguration.getPublicUrls()));
        log.debug("All other requests require authentication");

        http.exceptionHandling(exceptionHandler ->
                exceptionHandler.accessDeniedPage("/denied") //TODO  A Terminer
        );

        log.debug("AccessDeniedPage set to [/denied]");

    /* =========================
       OAUTH2 LOGIN
       ========================= */
        log.debug("Configuring OAuth2 Login");

        http.oauth2Login(oauth2 ->
                oauth2.userInfoEndpoint(userInfo ->
                        userInfo.oidcUserService(userService)
                )
        );

        log.debug("OIDC UserService registered: {}", userService.getClass().getSimpleName());

    /* =========================
       RESOURCE SERVER COMPLEMENTERS
       ========================= */
        log.debug("Applying OAuth2 resource server complementers");

        this.auth2ResourceSecurityConfigurations.forEach(complementer -> {
            log.debug("Applying SecurityConfigurationComplementer: {}",
                    complementer.getClass().getSimpleName());
            complementer.configure(http);
        });

    /* =========================
       OAUTH2 CLIENT
       ========================= */
        log.debug("Enabling OAuth2 Client support");
        http.oauth2Client(Customizer.withDefaults());

    /* =========================
       CUSTOM FILTER
       ========================= */
        log.debug("Registering TenantSwitchFilter");

        http.addFilterAfter(tenantSwitchFilter, OAuth2LoginAuthenticationFilter.class);
        // OAuth2LoginAuthenticationFilter est un filtre Spring Security utilisé dans le cadre de l’authentification OAuth 2.0 / OpenID Connect (login via Google, GitHub, Keycloak, etc.).
        // OAuth2LoginAuthenticationFilter traite le retour et authentifie l’utilisateur

        log.debug("TenantSwitchFilter added after OAuth2LoginAuthenticationFilter");

    /* =========================
       SECURITY HEADERS
       ========================= */
        log.info("Configuring security headers");

        http.headers(headers ->
                headers.contentSecurityPolicy(csp ->
                                csp.policyDirectives(
                                        this.securityConfiguration.getContentSecurityPolicy()))
                        .xssProtection(HeadersConfigurer.XXssConfig::disable)
        );

        log.debug("Content-Security-Policy: {}",
                this.securityConfiguration.getContentSecurityPolicy());
        log.debug("X-XSS-Protection disabled");

    /* =========================
       LOGOUT
       ========================= */
        log.debug("Configuring logout");

        if (this.securityConfiguration.isClearSiteData()) {
            log.debug("Clear-Site-Data enabled on logout");

            HeaderWriterLogoutHandler headerWriterLogoutHandler =
                    new HeaderWriterLogoutHandler(
                            new ClearSiteDataHeaderWriter(
                                    ClearSiteDataHeaderWriter.Directive.ALL));

            http.logout(logout -> logout
                    .addLogoutHandler(oAut2LogoutHandler)
                    .addLogoutHandler(headerWriterLogoutHandler)
                    .logoutSuccessUrl("/")
            );
        } else {
            log.debug("Standard logout (invalidate session & clear cookies)");

            http.logout(logout -> logout
                    .logoutSuccessUrl("/")
                    .invalidateHttpSession(true)
                    .clearAuthentication(true)
                    .deleteCookies("JSESSIONID")
            );
        }

    /* =========================
       BUILD
       ========================= */
        log.debug("Spring Security Client FilterChain successfully built");

        return http.build();
    }

}
