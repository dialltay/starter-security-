package com.onesofts.security.config;

import com.onesofts.multitenant.TenantThreadLocalStorage;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.client.RestTemplateBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.client.RestTemplate;


import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static com.onesofts.security.config.TenantThreadLocalResolver.NOT_MULTITENANT;

@ConditionalOnProperty(name = "onesofts.security.dev-roles", matchIfMissing = true, havingValue = "not_valide_value")
@EnableConfigurationProperties(SecurityConfiguration.class)
@Configuration
@RequiredArgsConstructor
@Slf4j
public class OAut2ClientConfig {

    private final SecurityConfiguration securityConfiguration;

    @Bean
    @ConditionalOnClass(TenantThreadLocalStorage.class)
    @ConditionalOnProperty(prefix = "onesofts.multitenant", name = "type")
    TenantThreadLocalResolver tenantResolver() {
        log.debug("OAuth2ClientConfig - tenantResolver bean initialized");

        return () -> {
            String tenant = TenantThreadLocalStorage.getTenantName();

            if (tenant == null) {
                log.warn("[TENANT-CLIENT] TenantResolver called but no tenant found in ThreadLocal");
            } else {
                log.debug("[TENANT-CLIENT] TenantResolver resolved tenant [{}]", tenant);
            }

            log.trace("[TENANT-CLIENT] Thread [{}] - Tenant [{}]",
                    Thread.currentThread().getName(), tenant);

            return tenant;
        };
    }


    @ConditionalOnMissingBean
    @Bean
    TenantThreadLocalResolver defaultTenantResolver() {
        log.debug("OAuth2ClientConfig - defaultTenantResolver bean initialized");

        return () -> {
            log.warn("[TENANT-CLIENT] DefaultTenantResolver used – multi-tenancy disabled");
            log.trace("[TENANT-CLIENT] Thread [{}] - Default tenant [{}]",
                    Thread.currentThread().getName(), NOT_MULTITENANT);
            return NOT_MULTITENANT;
        };
    }


    @Bean
    OAuth2UserService<OidcUserRequest, OidcUser> oAuth2UserService(){
        log.debug("OAuth2ClientConfig - oAuth2UserService bean is activated");

        OidcUserService oidcUserService = new OidcUserService();
        oidcUserService.setOidcUserMapper(new OAuthOidcUserMapper());

        return new UserServiceWithKeycloakRole(oidcUserService, this.securityConfiguration) {
            @Override
            public OidcUser loadUser(OidcUserRequest userRequest) throws OAuth2AuthenticationException {
                log.debug("[OAUTH2_USER_SERVICE] loadUser called for client [{}], token [{}]",
                        userRequest.getClientRegistration().getClientName(),
                        userRequest.getAccessToken().getTokenValue().substring(0, 10) + "...");
                OidcUser user = super.loadUser(userRequest);
                log.debug("[OAUTH2_USER_SERVICE] User loaded: username [{}], authorities [{}]",
                        user.getName(),
                        user.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList());
                return user;
            }
        };
    }

    @ConditionalOnBean(UserDetailsService.class)
    @Bean
    TenantSwitchFilter tenantSwitchFilterUserDetailsService(TenantThreadLocalResolver tenantThreadLocalResolver, UserDetailsService userDetailsService) {
        log.debug("OAuth2ClientConfig - tenantSwitchFilterUserDetailsService bean is activated");

        return new TenantSwitchFilterUserDetailService(
                tenantThreadLocalResolver,
                userDetailsService,
                this.createMatcher(),
                this.securityConfiguration.getPreserveRolesForUserType()
        ) {
            @Override
            protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
                    throws ServletException, IOException {
                log.debug("[TENANT_SWITCH_FILTER_USERDETAILS] Incoming request [{} {}]", request.getMethod(), request.getRequestURI());
                super.doFilterInternal(request, response, filterChain);
                log.debug("[TENANT_SWITCH_FILTER_USERDETAILS] Filter chain completed for request [{} {}]", request.getMethod(), request.getRequestURI());
            }
        };
    }


    @ConditionalOnMissingBean
    @Bean
    TenantSwitchFilter tenantSwitchFilterKeyCloak(TenantThreadLocalResolver tenantThreadLocalResolver) {
        log.debug("OAuth2ClientConfig - tenantSwitchFilterKeyCloak bean is activated");

        return new TenantSwitchFilterKeycloak(tenantThreadLocalResolver, this.createMatcher()) {
            @Override
            protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
                    throws ServletException, IOException {
                log.debug("[TENANT_SWITCH_FILTER_KEYCLOAK] Incoming request [{} {}]", request.getMethod(), request.getRequestURI());

                if (SecurityContextHolder.getContext().getAuthentication() != null) {
                    log.debug("[TENANT_SWITCH_FILTER_KEYCLOAK] Authentication detected for user [{}], authorities [{}]",
                            SecurityContextHolder.getContext().getAuthentication().getName(),
                            SecurityContextHolder.getContext().getAuthentication().getAuthorities().stream()
                                    .map(GrantedAuthority::getAuthority).toList());
                } else {
                    log.debug("[TENANT_SWITCH_FILTER_KEYCLOAK] No authentication detected");
                }

                super.doFilterInternal(request, response, filterChain);

                log.debug("[TENANT_SWITCH_FILTER_KEYCLOAK] Filter chain completed for request [{} {}]", request.getMethod(), request.getRequestURI());
            }
        };
    }



    @Bean
   @ConditionalOnMissingBean
   public RestTemplate restTemplate(RestTemplateBuilder restTemplateBuilder) {
        log.debug("OAut2ClientConfig restTemplate is activated");
        return restTemplateBuilder.build();
   }


    private RequestMatcher createMatcher() {
        log.debug("OAut2ClientConfig createMatcher is activated");
        List<RequestMatcher> matchers = new ArrayList<>();
        matchers.add(new AntPathRequestMatcher("/logout**"));
        Arrays.stream(this.securityConfiguration.getPublicUrls())
                .map(AntPathRequestMatcher::new)
                .forEach(matchers::add);
        return new OrRequestMatcher(matchers);
    }
}
