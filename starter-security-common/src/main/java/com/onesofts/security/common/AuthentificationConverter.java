package com.onesofts.security.common;

import lombok.RequiredArgsConstructor;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.oidc.StandardClaimNames;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.Collection;


/**
 * Cette classe convertit un JWT en un objet d'authentification Spring Security.
 * Elle est utilisée par Spring pour transformer un jeton JWT reçu dans une requête
 * en un objet JwtAuthenticationToken qui sera placé dans le SecurityContext.
 */
@RequiredArgsConstructor
public class AuthentificationConverter implements Converter<Jwt, AbstractAuthenticationToken> {

    /**
     * Ce converter extrait les autorités (rôles) depuis le JWT.
     * Exemple : lire "realm_access.roles" depuis un JWT Keycloak.
     */
    private final Converter<Jwt, ? extends Collection<? extends GrantedAuthority>> authoritiesConverter;


    @Override
    public AbstractAuthenticationToken convert(Jwt jwt) {

        // 1) Extraction des rôles/authorities depuis le JWT
        Collection<? extends GrantedAuthority> authorities = authoritiesConverter.convert(jwt);


        // 2) Si aucun rôle → on refuse l’accès
        /**
         * Exemple :
         * JWT : { "realm_access": { "roles": ["ADMIN", "USER"] } }
         * authorities = ["ADMIN", "USER"]
         */
        if (authorities.isEmpty()) {
            throw new AccessDeniedException("No authorities found");
        }

        // 3) Création du token d’authentification Spring Security
        /**
         * Exemple JWT :
         * {
         *   "preferred_username": "john.doe",
         *   "realm_access": { "roles": ["ADMIN"] }
         * }
         *
         * JwtAuthenticationToken créé :
         * principal = "john.doe"
         * authorities = ["ADMIN"]
         */
        return new JwtAuthenticationToken(
                jwt,
                authorities,
                jwt.getClaimAsString(StandardClaimNames.PREFERRED_USERNAME) // nom d'utilisateur
        );

    }
}

