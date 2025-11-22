package com.onesofts.security.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Objects;
import java.util.Optional;

import static com.onesofts.security.config.RoleUtils.ROLE_PREFIX;
import static com.onesofts.security.config.TenantThreadLocalResolver.NOT_MULTITENANT;

@RequiredArgsConstructor
@Slf4j
public class TenantSwitchFilterKeycloak extends OncePerRequestFilter implements TenantSwitchFilter {

    private static final String ORIGINAL_AUTHORITIES = "originalAuthorities";
    private static final String SCOPE_TENANT = "SCOPE_TENANT_";

    private final TenantThreadLocalResolver tenantThreadLocalResolver;
    private final RequestMatcher requestMatcher;


    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException {

        log.debug("TenantFilter - Incoming request [{} {}]",
                request.getMethod(), request.getRequestURI());

        if (!this.requestMatcher.matches(request)
                && SecurityContextHolder.getContext().getAuthentication() instanceof OAuth2AuthenticationToken oauth2AuthenticationToken) {

            log.debug("OAuth2AuthenticationToken detected for user [{}]",
                    oauth2AuthenticationToken.getName());

            Collection<GrantedAuthority> originalAuthorities;
            HttpSession session = request.getSession();

            Optional<GrantedAuthority> optionalGrantedAuthority =
                    oauth2AuthenticationToken.getAuthorities().stream()
                            .filter(auth -> auth.getAuthority().equals(SCOPE_TENANT))
                            .findAny();

           // Gérer le changement de tenant à la volée pour un utilisateur déjà authentifié
           // Sans refaire un login Keycloak
            // En modifiant dynamiquement les authorities Spring Security

            String cachedTenant = null; //TODO A CHANGER

            // Recherche d’un tenant déjà stocké
            if (optionalGrantedAuthority.isPresent()) {
                cachedTenant = optionalGrantedAuthority.get()
                        .getAuthority()
                        .replace(SCOPE_TENANT, "");

                originalAuthorities =
                        (Collection<GrantedAuthority>) session.getAttribute(ORIGINAL_AUTHORITIES);

                log.debug("Cached tenant found in authorities [{}]", cachedTenant);
            } else {
                originalAuthorities = oauth2AuthenticationToken.getAuthorities();
                session.setAttribute(ORIGINAL_AUTHORITIES, originalAuthorities);

                log.debug("No tenant authority found, storing original authorities in session");
            }

            String currentTenant = this.tenantThreadLocalResolver.getTenantName();
            log.debug("Resolved tenant [{}]", currentTenant);

            if (this.isTenantChanged(cachedTenant)) {
                log.info("Tenant change detected: [{}] -> [{}]", cachedTenant, currentTenant);

                Collection<GrantedAuthority> newAuthorities = new ArrayList<>();
                newAuthorities.add(new SimpleGrantedAuthority(SCOPE_TENANT + currentTenant));
                newAuthorities.addAll(this.getOriginalAuthorities(originalAuthorities));

                OAuth2AuthenticationToken authentication =
                        new OAuth2AuthenticationToken(
                                oauth2AuthenticationToken.getPrincipal(),
                                newAuthorities,
                                oauth2AuthenticationToken.getAuthorizedClientRegistrationId()
                        );

                authentication.setDetails(oauth2AuthenticationToken.getDetails());
                SecurityContextHolder.getContext().setAuthentication(authentication);

                log.debug("SecurityContext updated with new tenant authorities: {}",
                        newAuthorities.stream()
                                .map(GrantedAuthority::getAuthority)
                                .toList());
            }

            boolean hasRole = SecurityContextHolder.getContext()
                    .getAuthentication()
                    .getAuthorities()
                    .stream()
                    .anyMatch(this::isRole);

            if (!hasRole) {
                log.warn("Access denied: no role found for tenant [{}] and user [{}]",
                        currentTenant,
                        oauth2AuthenticationToken.getName());

                throw new AccessDeniedException(
                        "Not any role found with tenant " + currentTenant
                );
            }

            log.debug("TenantFilter - Access granted, continuing filter chain");
            filterChain.doFilter(request, response);
            return;
        }

        log.debug("TenantFilter - Request ignored (matcher or authentication mismatch)");
        filterChain.doFilter(request, response);
    }


    private boolean isTenantChanged(String cachedTenant) {
        return !Objects.equals(cachedTenant, this.tenantThreadLocalResolver.getTenantName());
    }

    private boolean isRole(GrantedAuthority grantedAuthority) {
        return grantedAuthority.getAuthority().startsWith(ROLE_PREFIX);
    }

    private Collection<? extends GrantedAuthority> getOriginalAuthorities(Collection<? extends GrantedAuthority> originalAuthorities) {
        return originalAuthorities.stream()
                .map(GrantedAuthority::getAuthority)
                .filter(this::filterTenant)
                .map(RoleUtils::extracTenant)
                .map(SimpleGrantedAuthority::new)
                .toList();
    }

    private boolean filterTenant (String authority) {
        return !authority.startsWith(ROLE_PREFIX) || NOT_MULTITENANT.equals(this.tenantThreadLocalResolver.getTenantName())
        || RoleUtils.extracTenant(authority).equals(this.tenantThreadLocalResolver.getTenantName());
    }

}
