import com.onesofts.multitenant.TenantThreadLocalStorage;
import com.onesofts.security.common.*;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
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
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;

import java.util.Collection;

import static com.onesofts.security.common.RoleUtils.ROLE_PREFIX;
import static com.onesofts.security.common.TenantResolver.NOT_MULTITENANT;
import static org.springframework.security.oauth2.core.oidc.StandardClaimNames.PREFERRED_USERNAME;

@ConditionalOnProperty(name = "onesofts.security.dev-roles", matchIfMissing = true, havingValue = "not_valide_value")
@EnableWebSecurity
@EnableMethodSecurity
@Configuration
@RequiredArgsConstructor
@Slf4j
@EnableConfigurationProperties(SecurityConfiguration.class)
public class Auth2ResourceServerWebSecurity {

    // Injection de la configuration de sécurité, par exemple les URLs publiques et rôles de dev
    private final SecurityConfiguration securityConfiguration;

    @Bean
    SecurityFilterChain springSecurityFilterChain(HttpSecurity http,
                                                  Converter<Jwt, ? extends AbstractAuthenticationToken> authenticationConverter)
            throws Exception {

        log.debug("Auth2ResourceServerWebSecurity is activated");

        http
                // --- Règles d'accès ---
                .authorizeHttpRequests(auth -> auth

                        // Les URLs configurées comme "publiques" ne nécessitent aucune authentification.
                        // Exemple : "/actuator/health", "/public/**"
                        .requestMatchers(this.securityConfiguration.getPublicUrls())
                        .permitAll()

                        // Toute autre requête doit être authentifiée
                        .anyRequest()
                        .authenticated()
                );

        // --- OAuth2 Resource Server ---
        // Active l'authentification JWT avec un converter personnalisé
        http.oauth2ResourceServer(httpSecurityOAuth2ResourceServerConfigurer ->
                httpSecurityOAuth2ResourceServerConfigurer
                        .jwt(jwtConfigurer ->
                                jwtConfigurer.jwtAuthenticationConverter(authenticationConverter)
                        )
        );

        // --- Session Management ---
        // Définit que le serveur est stateless : pas de session côté serveur,
        // l'état est uniquement dans le token d'accès
        http.sessionManagement(httpSecuritySessionManagementConfigurer ->
                httpSecuritySessionManagementConfigurer
                        .sessionCreationPolicy(SessionCreationPolicy.STATELESS)
        );

        // Finalisation : on construit la chaîne de filtres de sécurité
        return http.build();
    }



    private Converter<Jwt, Collection<GrantedAuthority>> keycloakGrantedAuthoritiesConverter(TenantResolver tenantResolver) {
        return jwt -> {

            // Extraction des rôles Keycloak depuis le JWT
            Collection<GrantedAuthority> grantedAuthorityCollection =
                    KeyCloakRoleAuthoritiesUtils.extractGrantedAuthorities(jwt.getClaims());

            //  Récupération du tenant courant
            String tenant = tenantResolver.getTenantName();

            // Filtrage et transformation des rôles
            return grantedAuthorityCollection.stream()
                    .map(GrantedAuthority::getAuthority)         // récupère le nom du rôle
                    .filter(grantedAuthority ->
                            this.filterTenant(grantedAuthority, tenant) // ne garde que les rôles valides pour le tenant
                    )
                    .map(RoleUtils::extractRole)                // extrait le rôle sans le tenant
                    .map(SimpleGrantedAuthority::new)           // transforme en GrantedAuthority
                    .map(GrantedAuthority.class::cast)          // cast pour compatibilité
                    .toList();
        };
    }

    /**
     * Filtre les rôles selon le tenant
     *
     *  Si le rôle ne commence pas par ROLE_ → toujours accepté (ex: non multi-tenant)
     *  Si tenant = NOT_MULTITENANT → accepte tous les rôles
     *  Sinon, ne garde que les rôles dont le tenant correspond
     */
    private boolean filterTenant(String grantedAuthority, String tenant) {
        return !grantedAuthority.startsWith(ROLE_PREFIX)
                || NOT_MULTITENANT.equals(tenant)
                || RoleUtils.extracTenant(grantedAuthority).equals(tenant);
    }


    @ConditionalOnProperty
    @Bean
    Converter<Jwt, ? extends AbstractAuthenticationToken> authenticationConverter(TenantResolver tenantResolver) {

        // Crée un converter qui transforme les rôles Keycloak en GrantedAuthority filtrés par tenant
        Converter<Jwt, Collection<GrantedAuthority>> authenticationConverter =
                this.keycloakGrantedAuthoritiesConverter(tenantResolver);

        // Transforme ce converter en JwtAuthenticationConverter Spring Security
        return this.toJwtAuthenticationConverter(authenticationConverter);
    }

    /**
     * Transforme un Converter<Jwt, Collection<GrantedAuthority>> en JwtAuthenticationConverter
     *
     * - Définit les authorities à partir du converter
     * - Définit la claim à utiliser comme principal (ex: "preferred_username")
     */
    private JwtAuthenticationConverter toJwtAuthenticationConverter(
            Converter<Jwt, Collection<GrantedAuthority>> authenticationConverter) {

        JwtAuthenticationConverter jwtAuthenticationConverter = new JwtAuthenticationConverter();
        jwtAuthenticationConverter.setJwtGrantedAuthoritiesConverter(authenticationConverter);
        jwtAuthenticationConverter.setPrincipalClaimName(PREFERRED_USERNAME);
        return jwtAuthenticationConverter;
    }


    @Bean
    @ConditionalOnClass(TenantThreadLocalStorage.class)
    @ConditionalOnMissingBean
    TenantResolver tenantResolver() {
        log.info("Auth2ResourceServerWebSecurity tenantResolver is activated");

        // Utilise la classe TenantThreadLocalStorage pour déterminer le tenant courant
        return TenantThreadLocalStorage::getTenantName;
    }

    @ConditionalOnMissingBean
    @Bean
    TenantResolver defaultTenantResolver() {
        log.info("Auth2ResourceServerWebSecurity defaultTenantResolver is activated");

        // Renvoie un tenant "par défaut" si multi-tenancy non activé
        return () -> NOT_MULTITENANT;
    }

    @ConditionalOnProperty
    @Bean
    UserDetailsService defaultUserDetailsService() {
        // Service de dev : crée des utilisateurs à la volée avec les rôles de dev
        return new DevRoleDetailService(this.securityConfiguration.getDevRoles());
    }

}
