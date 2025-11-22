package com.onesofts.security.common;

import lombok.RequiredArgsConstructor;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Service UserDetails pour un environnement de développement.
 * Il permet de créer un utilisateur fictif avec une liste de rôles fixée
 * via le constructeur.
 */
@RequiredArgsConstructor
public class DevRoleDetailService implements UserDetailsService {
    /**
     * @param roles Liste des rôles autorisés pour l'utilisateur fictif.
     *              Exemple : new String[]{"ADMIN", "USER"}.
     */
    private final String [] roles;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {

        // --- Exemple d'utilisation ---
        // Si tu appelles ce service avec username="bob",
        // il retournera un utilisateur "bob" avec les rôles définis au constructeur.

        if (username == null || username.isBlank()) {
            throw new UsernameNotFoundException("Username cannot be null or empty");
        }

        // Conversion des rôles en GrantedAuthority
        List<GrantedAuthority> authorities = Arrays.stream(roles)
                .map(role -> role.startsWith("ROLE_") ? role : "ROLE_" + role) // normalisation
                .map(SimpleGrantedAuthority::new)
                .collect(Collectors.toList());

        /**
         * Création d'un utilisateur Spring Security.
         *
         * username  : celui passé en paramètre
         * password  : "dev" encodé en {noop} → aucun encodage (pour le développement)
         * authorities : les rôles transformés en authorities
         *
         * En DEV, utiliser {noop} est OK.
         */
        return User
                .withUsername(username)
                .password("{noop}") // mot de passe simplifié pour dev
                .authorities(authorities)
                .build();
    }
}
