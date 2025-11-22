package com.onesofts.security.config;

import lombok.RequiredArgsConstructor;
import lombok.SneakyThrows;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;


import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Objects;

import static com.onesofts.security.config.RoleUtils.ROLE_PREFIX;
import static com.onesofts.security.config.TenantThreadLocalResolver.NOT_MULTITENANT;
import static org.springframework.security.oauth2.core.oidc.StandardClaimNames.PREFERRED_USERNAME;

@Configuration
@ConditionalOnClass(BearerTokenAuthenticationToken.class)
@RequiredArgsConstructor
@Slf4j
public class Auth2ResourceServerClientSecurity {

    private final SecurityConfiguration securityConfiguration;

    /**
     * Complète la configuration Spring Security existante
     * pour activer OAuth2 Resource Server avec JWT.
     */
    @Bean
    Auth2ResourceSecurityConfiguration securityConfigurationComplementer(
            AuthentificationConverter authentificationConverter) {

        log.debug("[AUTH2-SECURITY-CLIENT] OAuth2 Resource Server is ACTIVE");

        return new Auth2ResourceSecurityConfiguration() {
            @Override
            @SneakyThrows
            public void configure(HttpSecurity httpSecurity) {

                log.debug("[AUTH2-SECURITY-CLIENT] Applying JWT authentication converter to HttpSecurity");

                httpSecurity.oauth2ResourceServer(oauth2 ->
                        oauth2.jwt(jwt ->
                                jwt.jwtAuthenticationConverter(authentificationConverter)
                        )
                );
            }
        };
    }

    /**
     * Converter utilisé lorsque UserDetailsService est présent.
     * Les rôles peuvent être :
     *  - chargés depuis la base (UserDetailsService)
     *  - OU conservés depuis Keycloak selon user_type
     */
    @ConditionalOnBean(UserDetailsService.class)
    @Bean
    AuthentificationConverter authentificationConverterWithUserDetail(
            UserDetailsService userDetailsService,
            TenantThreadLocalResolver tenantThreadLocalResolver) {

        log.debug("[AUTH2-SECURITY-CLIENT] AuthentificationConverter WITH UserDetailsService is ACTIVE");

        Converter<Jwt, ? extends Collection<? extends GrantedAuthority>> authoritiesConverter = jwt -> {

            log.debug("[JWT] authentificationConverterWithUserDetail invoked");

            log.debug("[AUTH2-SECURITY-CLIENT] Incoming JWT authentication request");
            log.debug("[AUTH2-SECURITY-CLIENT] JWT subject: {}", jwt.getSubject());


            String userType = (String) jwt.getClaims().get("user_type");
            log.debug("[JWT-SECURITY-CLIENT] user_type='{}'", userType);

            // Cas où on décide de PRESERVER les rôles Keycloak
            if (Objects.nonNull(userType)
                    && Arrays.asList(securityConfiguration.getPreserveRolesForUserType()).contains(userType)) {

                log.debug(
                        "[JWT-SECURITY-CLIENT] Keycloak roles WILL be preserved for user_type='{}'",
                        userType
                );

                new AuthentificationConverter(this.keyCloakAuthoritiesConverter(tenantThreadLocalResolver));
            } else {
                log.debug(
                        "[JWT-SECURITY-CLIENT] Keycloak roles will NOT be preserved for user_type='{}' → using UserDetailsService",
                        userType
                );
            }

            String username = jwt.getClaim(PREFERRED_USERNAME);
            log.debug("[JWT-SECURITY-CLIENT] preferred_username='{}'", username);

            log.debug("[JWT-SECURITY-CLIENT] Loading authorities from UserDetailsService for user={}", username);
            // Chargement des rôles internes depuis la base
            Collection<? extends GrantedAuthority> authorities =
                    userDetailsService.loadUserByUsername(username).getAuthorities();


            log.info("[JWT-SECURITY-CLIENT] Authentication successful for user={}, authorities={}",
                    username,
                    authorities.stream().map(GrantedAuthority::getAuthority).toList()
            );

            return new ArrayList<>(authorities);
        };

        return new AuthentificationConverter(authoritiesConverter);
    }

    /**
     * Converter par défaut (sans UserDetailsService)
     * → Utilise uniquement les rôles Keycloak filtrés par tenant.
     */
    @ConditionalOnMissingBean
    @Bean
    AuthentificationConverter authentificationConverter(TenantThreadLocalResolver tenantThreadLocalResolver) {

        log.debug("[AUTH2-SECURITY-CLIENT] Default AuthentificationConverter (Keycloak only) is ACTIVE");

        return new AuthentificationConverter(this.keyCloakAuthoritiesConverter(tenantThreadLocalResolver));
    }

    /**
     * Convertit les rôles Keycloak en GrantedAuthority
     * avec filtrage par tenant.
     */
    private Converter<Jwt, ? extends Collection<? extends GrantedAuthority>> keyCloakAuthoritiesConverter(
            TenantThreadLocalResolver tenantThreadLocalResolver) {

        return jwt -> {

            String tenant = tenantThreadLocalResolver.getTenantName();

            log.debug("[JWT] keyCloakAuthoritiesConverter invoked");

            log.debug("[JWT-SECURITY-CLIENT] Starting Keycloak authorities extraction");
            log.debug("[TENANT-SECURITY-CLIENT] Current tenant='{}'", tenant);

            Collection<GrantedAuthority> grantedAuthorities =
                    KeyCloakRoleAuthoritiesUtils.extractGrantedAuthorities(jwt.getClaims());

            grantedAuthorities.forEach(a ->
                    log.debug("[JWT-SECURITY-CLIENT] Raw authority from token: {}", a.getAuthority())
            );

            Collection<GrantedAuthority> result = grantedAuthorities.stream()
                    .map(GrantedAuthority::getAuthority)
                    .filter(authority -> {
                        boolean accepted = filterTenant(authority, tenant);
                        log.debug(
                                "[TENANT-SECURITY-CLIENT] Authority '{}' accepted={} for tenant='{}'",
                                authority, accepted, tenant
                        );
                        return accepted;
                    })
                    .map(RoleUtils::extractRole)
                    .map(SimpleGrantedAuthority::new)
                    .map(GrantedAuthority.class::cast)
                    .toList();

            log.debug("[JWT-SECURITY-CLIENT] Authorities returned after tenant filtering: {}", result);

            return result;
        };
    }

    /**
     * Règle de filtrage des rôles par tenant.
     */
    private boolean filterTenant(String authority, String tenant) {

        return !authority.startsWith(ROLE_PREFIX)
                || NOT_MULTITENANT.equals(tenant)
                || RoleUtils.extracTenant(authority).equals(tenant);
    }
}

