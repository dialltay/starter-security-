package com.onesofts.security.config;

import com.onesofts.multitenant.TenantThreadLocalStorage;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.SecurityFilterChain;

import java.util.Arrays;

import static com.onesofts.security.config.TenantThreadLocalResolver.NOT_MULTITENANT;

@ConditionalOnProperty(name = "onesofts.security.dev-roles")
@EnableWebSecurity
@EnableMethodSecurity
@Configuration
@EnableConfigurationProperties(SecurityConfiguration.class)
@RequiredArgsConstructor
@Slf4j
public class DevWebSecurity {
    private static final String[] COMMON_PUBLIC_PATH = {"/authenticated", "/denied", "/login", "/logout"};
    private final SecurityConfiguration securityConfiguration;

    @Bean
    SecurityFilterChain springSecurityFilterChainDev(HttpSecurity http) throws Exception {

        log.debug(
                "[SECURITY-DEV] SecurityFilterChain activated (springSecurityFilterChainDev). "
                        + "HTTP Basic + Form Login enabled"
        );

        http
                // --- CORS ---
                .cors(cors -> {
                    log.debug("[SECURITY-DEV] CORS protection is DISABLED");
                    cors.disable();
                })

                // --- CSRF ---
                .csrf(csrf -> {
                    log.debug("[SECURITY-DEV] CSRF protection is DISABLED (stateless / API usage).");
                    csrf.disable();
                })

                // --- Authorization rules ---
                .authorizeHttpRequests(auth -> {
                    log.debug("[SECURITY-DEV] Public paths permitted: {}", Arrays.toString(COMMON_PUBLIC_PATH));
                    log.debug(
                            "[SECURITY-DEV] Configuring authorization rules. Public URLs={}",
                            Arrays.toString(this.securityConfiguration.getPublicUrls())
                    );
                    auth
                            .requestMatchers(COMMON_PUBLIC_PATH).permitAll()
                            .requestMatchers(this.securityConfiguration.getPublicUrls())
                            .permitAll()

                            .anyRequest()
                            .authenticated();
                })

                // --- HTTP Basic authentication ---
                .httpBasic(basic -> {
                    log.debug(
                            "[SECURITY-DEV] HTTP Basic authentication is ENABLED. "
                    );
                })

                // --- HTTP headers ---
                .headers(headers -> {
                    log.debug(
                            "[SECURITY-DEV] HTTP security headers configuration started."
                    );

                    headers.frameOptions(frame -> {
                        log.debug(
                                "[SECURITY-DEV] X-Frame-Options is DISABLED "
                        );
                        frame.disable();
                    });
                })

                // --- Form Login ---
                .formLogin(form -> {
                    log.debug(
                            "[SECURITY-DEV] Form Login is ENABLED. "
                                    + "Default login page available at /login."
                    );
                });

        log.debug(
                "[SECURITY-DEV] SecurityFilterChain successfully built and registered."
        );

        return http.build();
    }


    @ConditionalOnMissingBean(UserDetailsService.class)
    @Bean
    public UserDetailsService userDetailsService() {

        log.debug(
                "[SECURITY-DEV] Default UserDetailsService activated. "
        );

        log.debug(
                "[SECURITY-DEV] roles configured: {}",
                Arrays.toString(this.securityConfiguration.getDevRoles())
        );

        return username -> {
            log.trace(
                    "[SECURITY-DEV] UserDetailsService invoked for username='{}'",
                    username
            );

            UserDetails userDetails =
                    new DevRoleDetailService(this.securityConfiguration.getDevRoles())
                            .loadUserByUsername(username);

            log.trace(
                    "[SECURITY-DEV] UserDetails loaded for username='{}'. Authorities={}",
                    username,
                    userDetails.getAuthorities()
            );

            return userDetails;
        };
    }


    @Bean
    @ConditionalOnClass(TenantThreadLocalStorage.class)
    @ConditionalOnProperty(prefix = "onesofts.multitenant", name = "type")
    TenantThreadLocalResolver tenantResolver() {

        log.debug(
                "[TENANT-DEV] Multi-tenant TenantResolver activated. "
                        + "Tenant will be resolved from TenantThreadLocalStorage."
        );

        return () -> {
            String tenant = TenantThreadLocalStorage.getTenantName();

            log.trace(
                    "[TENANT-DEV] Resolving tenant from TenantThreadLocalStorage -> '{}'",
                    tenant
            );

            return tenant;
        };
    }


    @ConditionalOnMissingBean
    @Bean
    TenantThreadLocalResolver defaultTenantResolver() {
        log.debug(
                "[TENANT-DEV] Default TenantResolver activated. "
                        + "All requests will use tenant='{}'",
                NOT_MULTITENANT
        );
        return () -> {
            log.trace(
                    "[TENANT-DEV] Resolving tenant using defaultTenantResolver -> '{}'",
                    NOT_MULTITENANT
            );
            return NOT_MULTITENANT;
        };
    }

}
