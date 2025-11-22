package com.onesofts.security.config;

import lombok.RequiredArgsConstructor;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.*;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static com.onesofts.security.config.RoleUtils.ROLE_PREFIX;

@RequiredArgsConstructor
public class KeyCloakRoleAuthoritiesUtils {

    /**
     * Extrait les rôles Keycloak depuis une collection de GrantedAuthority bruts
     * (ou via JSON si besoin).
     *
     * Cette méthode fusionne :
     *   - realm_access.roles
     *   - resource_access.*.roles
     */
    public static Collection<GrantedAuthority> extractGrantedAuthorities(Map<String, Object> claims) {

        // Récupération des rôles depuis realm_access.roles
        List<String> realmRoles = Optional.ofNullable(claims.get("realm_access"))
                .filter(Map.class::isInstance)
                .map(raw -> (Map<String, Object>) raw)
                .map(map -> (List<String>) map.get("roles"))
                .orElse(Collections.emptyList());

        // Récupération des rôles d'application dans resource_access.*.roles
        List<String> clientRoles = Optional.ofNullable(claims.get("resource_access"))
                .filter(Map.class::isInstance)
                .map(raw -> (Map<String, Object>) raw)
                .map(map -> map.values().stream()
                        .filter(Map.class::isInstance)
                        .map(value -> (Map<String, Object>) value)
                        .filter(clientMap -> clientMap.containsKey("roles"))
                        .flatMap(clientMap -> ((List<String>) clientMap.get("roles")).stream())
                        .collect(Collectors.toList())
                )
                .orElse(Collections.emptyList());

        // Fusion + suppression des doublons
        List<String> allRoles = Stream.concat(realmRoles.stream(), clientRoles.stream())
                .distinct()
                .toList();

        // Transformation en SimpleGrantedAuthority ("ROLE_" ajouté si absent)
        return allRoles.stream()
                .map(role -> role.startsWith(ROLE_PREFIX) ? role : ROLE_PREFIX + role)
                .map(SimpleGrantedAuthority::new)
                .collect(Collectors.toSet());
    }
}
