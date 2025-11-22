package com.onesofts.security.config;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenDecoderFactory;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUserAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.util.StringUtils;

import java.util.HashSet;
import java.util.Set;
import java.util.function.BiFunction;

/**
 * Mapper personnalisé pour les utilisateurs OIDC. Cette classe transforme un
 * {@link OidcUserRequest} et le {@link OidcUserInfo} récupéré depuis le fournisseur
 * OIDC en un {@link OidcUser} complet avec toutes les authorities enrichies
 * (rôles présents dans l'ID Token, UserInfo et scopes de l'access token).
 *
 * <p>Ce mapper est typiquement utilisé avec un fournisseur OIDC comme Keycloak.
 * Il permet de personnaliser la construction de l'utilisateur authentifié final.</p>
 *
 * <h2>Ce que fait cette classe</h2>
 * <ul>
 *     <li>Extrait les authorities standard OIDC depuis l'ID Token et UserInfo.</li>
 *     <li>Ajoute les authorities pour chaque scope OAuth2
 *         (ex : "SCOPE_email", "SCOPE_profile").</li>
 *     <li>Décode l'access token (JWT) pour extraire les rôles Keycloak et
 *         les mapper en authorities Spring Security.</li>
 *     <li>Construit un {@link OidcUser} en utilisant soit l'attribut username
 *         configuré, soit une valeur par défaut.</li>
 * </ul>
 *
 * <h2>Quand l'utiliser</h2>
 * <p>Cette classe est utile lorsque le mapping utilisateur OIDC par défaut
 * de Spring Security ne fournit pas assez de flexibilité, notamment avec
 * Keycloak où les rôles sont souvent imbriqués dans le token (rôles de realm,
 * rôles du client, etc.).</p>
 *
 * <h2>Exemples</h2>
 *
 * <h3>Exemple 1 — Utilisateur avec scopes et rôles Keycloak</h3>
 * <pre>
 * Access Token :
 * {
 *     "realm_access": {
 *         "roles": ["user", "admin"]
 *     },
 *     "scope": "openid profile email"
 * }
 *
 * → Authorities résultantes :
 *  - ROLE_user
 *  - ROLE_admin
 *  - SCOPE_openid
 *  - SCOPE_profile
 *  - SCOPE_email
 * </pre>
 *
 * <h3>Exemple 2 — Utilisation de l'attribut username</h3>
 * <pre>
 * Configuration du provider :
 *   userNameAttribute = "preferred_username"
 *
 * ID Token :
 *   { "preferred_username": "thierno123" }
 *
 * → OidcUser.getName() = "thierno123"
 * → Authorities incluent ID Token + UserInfo + rôles + scopes
 * </pre>
 *
 * <p>Ce mapper est essentiel si vous souhaitez un contrôle complet sur la
 * représentation de l'utilisateur dans Spring Security après l'authentification
 * via Keycloak.</p>
 */
public class OAuthOidcUserMapper implements BiFunction<OidcUserRequest, OidcUserInfo, OidcUser> {


    @Override
    public OidcUser apply(OidcUserRequest oidcUserRequest, OidcUserInfo oidcUserInfo) {

        // ============================
        // 1️ Construction des authorities de base
        // ============================

        Set<GrantedAuthority> authorities = new HashSet<>();

        // Récupère les infos sur le provider (Keycloak, etc.)
        ClientRegistration.ProviderDetails providerDetails =
                oidcUserRequest.getClientRegistration().getProviderDetails();

        // Nom de l’attribut utilisé comme identifiant utilisateur (ex: "preferred_username")
        String userNameAttributeName =
                providerDetails.getUserInfoEndpoint().getUserNameAttributeName();

        // Ajoute l'autorité OIDC de base :
        // - contient l'idToken
        // - contient les claims userInfo
        // - peut utiliser un attribut spécifique comme identifiant
        if (StringUtils.hasText(userNameAttributeName)) {
            authorities.add(new OidcUserAuthority(
                    oidcUserRequest.getIdToken(),
                    oidcUserInfo,
                    userNameAttributeName
            ));
        } else {
            authorities.add(new OidcUserAuthority(
                    oidcUserRequest.getIdToken(),
                    oidcUserInfo
            ));
        }

        // ============================
        // 2️ Ajouter les scopes comme authorities
        // ex : "profile" → "SCOPE_profile"
        // ============================

        OAuth2AccessToken accessToken = oidcUserRequest.getAccessToken();

        for (String scope : accessToken.getScopes()) {
            authorities.add(new SimpleGrantedAuthority("SCOPE_" + scope));
        }

        // ============================
        // 3️ Forcer l’ID Token décodé à être toujours valide
        // (tu bypasses la validation JWT ici)
        // ============================

        OidcIdTokenDecoderFactory decoderFactory = new OidcIdTokenDecoderFactory();

        // On remplace le validateur par un validateur qui accepte toujours
        decoderFactory.setJwtValidatorFactory(
                client -> token -> OAuth2TokenValidatorResult.success()
        );

        // ============================
        // 4️ Extraction des rôles Keycloak depuis l’access_token
        // ============================

        // Décode le JWT (access token)
        JwtDecoder jwtDecoder = decoderFactory.createDecoder(
                oidcUserRequest.getClientRegistration()
        );
        Jwt jwt = jwtDecoder.decode(accessToken.getTokenValue());

        // Extraire les "roles" depuis realm_access / resource_access
        Set<GrantedAuthority> grantedAuthorities = new HashSet<>(authorities);
        grantedAuthorities.addAll(KeyCloakRoleAuthoritiesUtils.extractGrantedAuthorities(jwt.getClaims()));

        // ============================
        // 5️ Création du OidcUser final
        // ============================

        if (StringUtils.hasText(userNameAttributeName)) {
            return new DefaultOidcUser(
                    grantedAuthorities,
                    oidcUserRequest.getIdToken(),
                    oidcUserInfo,
                    userNameAttributeName
            );
        }

        return new DefaultOidcUser(
                grantedAuthorities,
                oidcUserRequest.getIdToken(),
                oidcUserInfo
        );
    }
}


