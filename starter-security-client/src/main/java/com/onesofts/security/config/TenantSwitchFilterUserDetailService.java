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
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.util.*;
import java.util.function.Predicate;
import java.util.stream.Collectors;

import static com.onesofts.security.config.RoleUtils.ROLE_PREFIX;
import static com.onesofts.security.config.TenantThreadLocalResolver.NOT_MULTITENANT;

@RequiredArgsConstructor
@Slf4j
public class TenantSwitchFilterUserDetailService extends OncePerRequestFilter implements TenantSwitchFilter{

    private static final String ORIGINAL_AUTHORITIES = "originalAuthorities";
    private static final String SCOPE_TENANT = "SCOPE_TENANT";

    private final TenantThreadLocalResolver tenantThreadLocalResolver;
    private final UserDetailsService userDetailsService;
    private final RequestMatcher requestMatcher;
    private final String[] preserveRolesForUserType;


    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        String currentTenant = "";
        Collection<GrantedAuthority> originalAuthorities;
        Collection<? extends GrantedAuthority> cachedAuthorities ;

        if(!this.requestMatcher.matches(request) && SecurityContextHolder.getContext().getAuthentication() instanceof OAuth2AuthenticationToken oauth2AuthenticationToken) {

            HttpSession session = request.getSession();
            Collection<GrantedAuthority> mappedAuthorities = new ArrayList<>();
             currentTenant = this.tenantThreadLocalResolver.getTenantName();

            Optional<GrantedAuthority> optionalGrantedAuthority = oauth2AuthenticationToken.getAuthorities().stream()
                    .filter(auth -> auth.getAuthority().equals(SCOPE_TENANT))
                    .findAny();
            boolean tenanChanged = true;
            if(optionalGrantedAuthority.isPresent()) {
               String cachedTenant = optionalGrantedAuthority.get().getAuthority().replace(SCOPE_TENANT,"");
               tenanChanged = !Objects.equals(cachedTenant, currentTenant);
                originalAuthorities = (Collection<GrantedAuthority>) session.getAttribute(ORIGINAL_AUTHORITIES);
            }else {
                originalAuthorities = oauth2AuthenticationToken.getAuthorities();
                session.setAttribute(ORIGINAL_AUTHORITIES,originalAuthorities);
            }

            if(tenanChanged) {
                mappedAuthorities.add(new SimpleGrantedAuthority(SCOPE_TENANT + this.tenantThreadLocalResolver.getTenantName()));
                mappedAuthorities.addAll(this.getOriginalAuthorities(originalAuthorities));
                OAuth2AuthenticationToken authentication = new OAuth2AuthenticationToken(
                        oauth2AuthenticationToken.getPrincipal(),
                        mappedAuthorities, oauth2AuthenticationToken.getAuthorizedClientRegistrationId()
                );
                authentication.setDetails(authentication.getDetails());
                SecurityContextHolder.getContext().setAuthentication(authentication);
            }
            if(SecurityContextHolder.getContext().getAuthentication().getAuthorities().stream().noneMatch(this::isRole)) {
                throw  new AccessDeniedException("Not any role found with tenant "+ this.tenantThreadLocalResolver.getTenantName());
            }

            filterChain.doFilter(request, response);
        }
    }

    private Collection<? extends GrantedAuthority> getAuthoritiesForCurrentTenant(Collection<GrantedAuthority> authorities, OAuth2AuthenticationToken auth2AuthenticationToken, String tenant) {
        Collection<GrantedAuthority> grantedAuthorities ;
        String userType = auth2AuthenticationToken.getPrincipal().getAttribute("user_type");
        if(Arrays.asList(this.preserveRolesForUserType).contains(userType)){
            grantedAuthorities = this.getOriginalAuthorities(authorities);
            log.debug("Load Granted Authorities: {} with user type {} of {} in tenant {}", grantedAuthorities, userType, this.preserveRolesForUserType, tenant);
        }else {
            grantedAuthorities = this.getAuthoritiesWithoutRolePrefixAndScopTenant(authorities);
            grantedAuthorities.addAll(this.userDetailsService.loadUserByUsername(auth2AuthenticationToken.getName()).getAuthorities());
            log.debug("Load Granted Authorities: {} with user {} in tenant {}", grantedAuthorities, tenant, tenant);
        }
        return grantedAuthorities;
    }


    private List<GrantedAuthority> getAuthoritiesWithoutRolePrefixAndScopTenant(Collection<GrantedAuthority> authorities) {
        return authorities.stream()
                .filter(Predicate.not(this::isRole))
                .toList();
    }


    private boolean isTenantChanged(String cachedTenant) {
        return !Objects.equals(cachedTenant, this.tenantThreadLocalResolver.getTenantName());
    }

    private boolean isRole(GrantedAuthority grantedAuthority) {
        return grantedAuthority.getAuthority().startsWith(ROLE_PREFIX);
    }

    private Collection<GrantedAuthority> getOriginalAuthorities(Collection<? extends GrantedAuthority> originalAuthorities) {
        return originalAuthorities.stream()
                .map(GrantedAuthority::getAuthority)
                .filter(this::filterTenant)
                .map(RoleUtils::extracTenant)
                .map(SimpleGrantedAuthority::new)
                .collect(Collectors.toSet());
    }

    private boolean filterTenant (String authority) {
        return !authority.startsWith(ROLE_PREFIX) || NOT_MULTITENANT.equals(this.tenantThreadLocalResolver.getTenantName())
                || RoleUtils.extracTenant(authority).equals(this.tenantThreadLocalResolver.getTenantName());
    }
}
