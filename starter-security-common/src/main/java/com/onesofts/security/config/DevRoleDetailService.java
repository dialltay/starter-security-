package com.onesofts.security.config;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

@RequiredArgsConstructor
@Slf4j
public class DevRoleDetailService implements UserDetailsService {
    private final String [] roles;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {

        log.debug("[AUTH-DEV] loadUserByUsername called with username='{}'", username);

        // Validation du username
        if (username == null || username.isBlank()) {
            log.warn("[AUTH-DEV] Username is null or blank – authentication aborted");
            throw new UsernameNotFoundException("Username cannot be null or empty");
        }

        log.debug("[AUTH-DEV] Building GrantedAuthorities from configured roles");

        // Conversion des rôles en GrantedAuthority
        List<GrantedAuthority> authorities = Arrays.stream(roles)
                .map(role -> {
                    if(role.startsWith("ROLE_")) {
                        return role;
                    }
                    return "ROLE_" + role;
                })
                .map(role -> {
                    log.debug("[AUTH-DEV] Adding authority '{}'", role);
                    return new SimpleGrantedAuthority(role);
                })
                .collect(Collectors.toList());

        log.debug(
                "[AUTH-DEV] UserDetails successfully built for username='{}'. Authorities={}",
                username,
                authorities.stream()
                        .map(GrantedAuthority::getAuthority)
                        .toList()
        );

        // Création de l'utilisateur Spring Security
        return new User(
                username,
                "{noop}" + username,
                authorities
        );
    }

}
