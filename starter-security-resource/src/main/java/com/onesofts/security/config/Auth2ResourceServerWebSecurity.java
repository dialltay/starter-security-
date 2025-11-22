package com.onesofts.security.config;

import com.onesofts.multitenant.TenantThreadLocalStorage;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Objects;

import static com.onesofts.security.config.TenantThreadLocalResolver.NOT_MULTITENANT;
import static org.springframework.security.oauth2.core.oidc.StandardClaimNames.PREFERRED_USERNAME;

@ConditionalOnProperty(name = "onesofts.security.dev-roles", matchIfMissing = true, havingValue = "not_valide_value") // Cette annotation active le bean uniquement si la propriété est absente
@EnableWebSecurity
@EnableMethodSecurity
@Configuration
@EnableConfigurationProperties(SecurityConfiguration.class) // Charge cette classe comme une configuration de propriétés
@RequiredArgsConstructor
@Slf4j
public class Auth2ResourceServerWebSecurity {

    // Injection de la configuration de sécurité, par exemple les URLs publiques et rôles de dev
    private final SecurityConfiguration securityConfiguration;

    @Bean
    SecurityFilterChain springSecurityFilterChainResource(HttpSecurity http,
                                                  Converter<Jwt, ? extends AbstractAuthenticationToken> authenticationConverter)
            throws Exception {



        log.debug("[RESOURCE-SECURITY] Initializing OAuth2 Resource Server Security Filter Chain");
        log.debug("[RESOURCE-SECURITY] Public URLs: {}", Arrays.toString(this.securityConfiguration.getPublicUrls()));

        http
                .authorizeHttpRequests(auth -> {
                    log.debug("[RESOURCE-SECURITY] Applying authorization rules");
                    auth
                            .requestMatchers(securityConfiguration.getPublicUrls()).permitAll()
                            .anyRequest().authenticated(); // Tant que l’utilisateur est authentifié, il peut accéder
                });

        log.debug("[RESOURCE-SECURITY] Enabling JWT authentication (OAuth2 Resource Server)");

        http.oauth2ResourceServer(oauth2 ->
                oauth2.jwt(jwt -> {
                    log.debug("[RESOURCE-SECURITY] Registering custom JwtAuthenticationConverter");
                    jwt.jwtAuthenticationConverter(authenticationConverter);
                })
        );

        log.debug("[RESOURCE-SECURITY] Configuring stateless session management");

        http.sessionManagement(session ->
                session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
        );

        log.info("[RESOURCE-SECURITY] Security Filter Chain successfully built");

        return http.build();
    }



    private Converter<Jwt, Collection<GrantedAuthority>> keycloakGrantedAuthoritiesConverter(TenantThreadLocalResolver tenantThreadLocalResolver) {
        return jwt -> {

            log.debug("[RESOURCE-SECURITY-JWT] Starting extracted Keycloak roles from JWT");

            Collection<GrantedAuthority> extractedAuthorities =
                    KeyCloakRoleAuthoritiesUtils.extractGrantedAuthorities(jwt.getClaims());

            log.debug("[RESOURCE-SECURITY-JWT] Extracted authorities: {}",
                    extractedAuthorities.stream()
                            .map(GrantedAuthority::getAuthority)
                            .toList()
            );

            String tenant = tenantThreadLocalResolver.getTenantName();
            log.debug("[RESOURCE-SECURITY-TENANT] tenant extracted authorities resolved as '{}'", tenant);

            Collection<GrantedAuthority> filteredAuthorities =
                    extractedAuthorities.stream()
                            .map(GrantedAuthority::getAuthority)
                            .filter(authority -> {
                                boolean accepted = this.isAuthorityValidForTenant(authority, tenant);
                                /*log.debug("[TENANT] Authority '{}' accepted={} for tenant={}",
                                        authority, accepted, tenant);

                                 */
                                return accepted;
                            })
                            .map(RoleUtils::extractRole)
                            .map(SimpleGrantedAuthority::new)
                            .map(GrantedAuthority.class::cast)
                            .toList();

            log.info("[RESOURCE-SECURITY-JWT] Final authorities after tenant filtering: {}",
                    filteredAuthorities.stream()
                            .map(GrantedAuthority::getAuthority)
                            .toList()
            );

            return filteredAuthorities; // Authorities vides = utilisateur authentifié mais sans privilèges
        };
    }

    /**
     *  Détermine si une authority (rôle Spring Security) est valide
     *  pour le tenant courant.
     *
     *  Cette méthode est utilisée pour FILTRER les rôles extraits du JWT
     *  avant de les injecter dans le JwtAuthenticationToken.
     * @param grantedAuthority grantedAuthority authority Spring Security (ex: ROLE_USER__224)
     * @param tenant tenant courant résolu depuis la requête
     * @return true si l'authority est autorisée pour ce tenant
     */
    private boolean isAuthorityValidForTenant(String grantedAuthority, String tenant) {
        boolean accepted = // 1 Mode non multi-tenant → tous les rôles sont acceptés
                        NOT_MULTITENANT.equals(tenant)

                        // 2 Le tenant du rôle correspond au tenant courant
                        || RoleUtils.extracTenant(grantedAuthority).equals(tenant);


        log.debug(
                "[RESOURCE-SECURITY-VALID-TENANT] Authority '{}' accepted={} for tenant='{}'",
                grantedAuthority,
                accepted,
                tenant
        );

        return accepted;
    }

    @ConditionalOnBean(UserDetailsService.class)
    @Bean
    Converter<Jwt, ? extends AbstractAuthenticationToken> authenticationConverterWithUserDetail(
            UserDetailsService userDetailsService,
            TenantThreadLocalResolver tenantThreadLocalResolver) {

        log.debug("[SECURITY] JwtAuthenticationConverter WITH UserDetailsService activated");

        Converter<Jwt, Collection<GrantedAuthority>> authenticationConverter = jwt -> {

            log.debug("[JWT] Incoming JWT authentication request");
            log.debug("[JWT] JWT subject: {}", jwt.getSubject());
            log.debug("[JWT] preferred_username: {}", jwt.getClaim(PREFERRED_USERNAME).toString());

            String userType = String.valueOf(jwt.getClaims().get("user_type"));
            log.debug("[JWT] user_type claim: {}", userType);

            if (Objects.nonNull(userType)
                    && !Arrays.asList(this.securityConfiguration.getPreserveRolesForUserType()).contains(userType)) {

                log.debug("[JWT] Keycloak roles will NOT be preserved for user_type={}", userType);
                new AuthentificationConverter(
                        this.keycloakGrantedAuthoritiesConverter(tenantThreadLocalResolver)
                );
            } else {
                log.debug("[JWT] Preserving Keycloak roles for user_type={}", userType);
            }

            String username = jwt.getClaim(PREFERRED_USERNAME);
            log.debug("[JWT] Loading authorities from UserDetailsService for user={}", username);

            Collection<? extends GrantedAuthority> authorities =
                    userDetailsService.loadUserByUsername(username).getAuthorities();

            log.info("[JWT] Authentication successful for user={}, authorities={}",
                    username,
                    authorities.stream().map(GrantedAuthority::getAuthority).toList()
            );

            return new ArrayList<>(authorities);
        };

        return this.toJwtAuthenticationConverter(authenticationConverter);
    }


    @ConditionalOnMissingBean
    @Bean
    Converter<Jwt, ? extends AbstractAuthenticationToken> authenticationConverter(TenantThreadLocalResolver tenantThreadLocalResolver) {

        log.debug("[RESOURCE-SECURITY-JWT] Default JwtAuthenticationConverter (Keycloak-based) activated");

        Converter<Jwt, Collection<GrantedAuthority>> authenticationConverter =
                jwt -> {

                    log.debug("[RESOURCE-SECURITY-JWT] Default JwtAuthenticationConverter (Keycloak-based) invoked");

                    log.debug("[RESOURCE-SECURITY-JWT] Starting JWT to GrantedAuthority conversion");
                    log.debug("[RESOURCE-SECURITY-JWT] JWT subject: {}", jwt.getSubject());
                    log.debug("[RESOURCE-SECURITY-JWT] preferred_username: {}", jwt.getClaim(PREFERRED_USERNAME).toString());

                    String tenant = tenantThreadLocalResolver.getTenantName();
                    log.debug("[RESOURCE-SECURITY-JWT] Tenant JwtAuthenticationConverter resolved as '{}'", tenant);

                    Collection<GrantedAuthority> authorities =
                            this.keycloakGrantedAuthoritiesConverter(tenantThreadLocalResolver).convert(jwt);

                    log.info(
                            "[RESOURCE-SECURITY-JWT] GrantedAuthorities resolved after tenant filtering: {}",
                            authorities.stream()
                                    .map(GrantedAuthority::getAuthority)
                                    .toList()
                    );

                    log.debug("[RESOURCE-SECURITY-JWT] Finished JWT authority conversion");
                    return authorities;
                };

        log.debug("[RESOURCE-SECURITY-JWT] Wrapping GrantedAuthority converter into JwtAuthenticationConverter");

        return this.toJwtAuthenticationConverter(authenticationConverter);
    }


    /*
     Cette méthode est appelée une seule fois au démarrage, mais le converter retourné est utilisé à chaque requête.
     */
    private JwtAuthenticationConverter toJwtAuthenticationConverter(
            Converter<Jwt, Collection<GrantedAuthority>> authenticationConverter) {

        log.debug("[RESOURCE-SECURITY-JWTCONVERTER] Creating JwtAuthenticationConverter");
        log.debug("[RESOURCE-SECURITY-JWTCONVERTER] Setting JwtGrantedAuthoritiesConverter");

        JwtAuthenticationConverter jwtAuthenticationConverter =
                new JwtAuthenticationConverter();

        jwtAuthenticationConverter.setJwtGrantedAuthoritiesConverter(jwt -> {

            log.debug("[RESOURCE-SECURITY-JWTCONVERTER] JwtGrantedAuthoritiesConverter invoked");

            Collection<GrantedAuthority> authorities =
                    authenticationConverter.convert(jwt);

            log.debug(
                    "[RESOURCE-SECURITY-JWTCONVERTER] Authorities returned to JwtAuthenticationConverter: {}",
                    authorities.stream()
                            .map(GrantedAuthority::getAuthority)
                            .toList()
            );

            return authorities;
        });

        log.debug(
                "[RESOURCE-SECURITY-JWTCONVERTER] Setting principal claim name to '{}'",
                PREFERRED_USERNAME
        );

        jwtAuthenticationConverter.setPrincipalClaimName(PREFERRED_USERNAME);

        log.info("[RESOURCE-SECURITY-JWTCONVERTER] JwtAuthenticationConverter fully initialized");

        return jwtAuthenticationConverter;
    }


    @Bean
    @ConditionalOnClass(TenantThreadLocalStorage.class)
    @ConditionalOnMissingBean
    TenantThreadLocalResolver tenantThreadLocalResolver() {
        log.debug("[RESOURCE-SECURITY-TENANT] TenantResolver using TenantThreadLocalStorage activated");

        return () -> {
            String tenant = TenantThreadLocalStorage.getTenantName();
            log.debug("[RESOURCE-SECURITY-TENANT] Tenant resolved from ThreadLocal: {}", tenant);
            return tenant;
        };
    }

    @ConditionalOnMissingBean
    @Bean
    TenantThreadLocalResolver defaultTenantResolver() {
        log.debug("[RESOURCE-SECURITY-TENANT] Default TenantResolver activated (multi-tenancy not enabled)");

        return () -> {
            String tenant = NOT_MULTITENANT;
            log.debug("[RESOURCE-SECURITY-TENANT] Resolved tenant (default): '{}'", tenant);
            return tenant;
        };
    }

    @ConditionalOnMissingBean
    @Bean
    UserDetailsService defaultUserDetailsService() {


        log.debug(
                "[RESOURCE-SECURITY] Default UserDetailsService activated (DEV MODE). "
                        + "Keycloak roles may be overridden by development roles."
        );

        log.debug(
                "[RESOURCE-SECURITY] Development roles configured: {}",
                Arrays.toString(this.securityConfiguration.getDevRoles())
        );

        return username -> {

            log.info(
                    "[RESOURCE-SECURITY] Loading user '{}' using default DevRoleDetailService",
                    username
            );

            UserDetails user =
                    new DevRoleDetailService(
                            this.securityConfiguration.getDevRoles()
                    ).loadUserByUsername(username);

            log.debug(
                    "[SECURITY] User '{}' loaded with authorities: {}",
                    username,
                    user.getAuthorities()
                            .stream()
                            .map(GrantedAuthority::getAuthority)
                            .toList()
            );

            return user;
        };
    }




}
