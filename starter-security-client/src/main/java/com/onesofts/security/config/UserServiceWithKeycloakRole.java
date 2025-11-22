package com.onesofts.security.config;

import lombok.RequiredArgsConstructor;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;

import java.util.Arrays;
import java.util.Objects;

@RequiredArgsConstructor
public class UserServiceWithKeycloakRole implements OAuth2UserService<OidcUserRequest, OidcUser> {
    private final OAuth2UserService<OidcUserRequest, OidcUser> oidcUserService;
    private final SecurityConfiguration securityConfiguration;

    @Override
    public OidcUser loadUser(OidcUserRequest userRequest) throws OAuth2AuthenticationException {
        OidcUser oidcUser = this.oidcUserService.loadUser(userRequest);
        String userType = oidcUser.getUserInfo().getClaim("user_type");
        if(Objects.nonNull(userType)&& !Arrays.asList(this.securityConfiguration.getUserTypeFilter()).contains(userType)){
            OAuth2Error auth2Error = new OAuth2Error("INVALID_USER_TYPE", "Access denied for user type " + userType, null);
            throw new OAuth2AuthenticationException(auth2Error, auth2Error.toString());
        }
        return oidcUser;
    }
}
