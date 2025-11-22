package com.onesofts.security.common;

import com.onesofts.multitenant.TenantThreadLocalStorage;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.web.SecurityFilterChain;

import static com.onesofts.security.common.TenantResolver.NOT_MULTITENANT;

@ConditionalOnProperty(name = "onesofts.security.dev-roles")
@EnableConfigurationProperties(SecurityConfiguration.class)
@EnableWebSecurity
@EnableMethodSecurity
@Configuration
@RequiredArgsConstructor
@Slf4j
public class DevWebSecurity {
    private final SecurityConfiguration securityConfiguration;

    @Bean
    SecurityFilterChain springSecurityFilterChain(HttpSecurity http) throws Exception {

        log.info("DevWebSecurity springSecurityFilterChain is activated");

        http
                // --- CORS ---
                // Ici CORS est désactivé. Cela signifie que Spring Security n'ajoute
                // pas de gestion Cross-Origin.
                // Souvent on met "cors(Customizer.withDefaults())" au lieu de disable().
                .cors(AbstractHttpConfigurer::disable)

                // --- CSRF désactivé ---
                // Le CSRF est une protection utile pour les formulaires Web "stateful".
                // On le désactive généralement pour des APIs REST ou des login stateless.
                .csrf(AbstractHttpConfigurer::disable)

                // --- Règles d'accès ---
                .authorizeHttpRequests(auth -> auth

                        // Les URLs configurées comme "publiques" ne nécessitent aucune auth.
                        // Exemple : /actuator/health, /public/**, etc.
                        .requestMatchers(this.securityConfiguration.getPublicUrls()).permitAll()

                        // Toutes les autres requêtes nécessitent une authentification.
                        .anyRequest().authenticated()
                )

                // --- Http Basic ---
                // Active l’authentification HTTP Basic.
                // Utile pour tester avec Postman, curl ou pour des scripts internes.
                .httpBasic(Customizer.withDefaults())

                // Configuration des headers HTTP
                .headers(headerConfig ->
                        headerConfig
                                // Désactive "X-Frame-Options: DENY"
                                // Cela permet d’intégrer certains outils (ex: H2-Console)
                                .frameOptions(HeadersConfigurer.FrameOptionsConfig::disable)
                )

                // --- Form Login ---
                // Active un formulaire HTML de login géré par Spring Security.
                // Accessible par défaut à /login
                .formLogin(Customizer.withDefaults());

        // Finalisation de la configuration : on construit l'objet SecurityFilterChain
        return http.build();
    }

    @Bean
    @ConditionalOnClass(TenantThreadLocalStorage.class)
    @ConditionalOnProperty(prefix = "onesofts.mutitenant", name = "type")
    TenantResolver tenantResolver() {
        log.info("DevWebSecurity tenantResolver is activated");
        return TenantThreadLocalStorage::getTenantName;
    }

    @ConditionalOnMissingBean
    @Bean
    TenantResolver defaultTenantResolver() {
        log.info("DevWebSecurity defaultTenantResolver is activated");
        return () -> NOT_MULTITENANT;
    }
}
