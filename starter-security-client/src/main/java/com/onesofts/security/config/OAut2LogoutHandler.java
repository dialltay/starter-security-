package com.onesofts.security.config;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;

import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.authentication.logout.HeaderWriterLogoutHandler;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;

@ConditionalOnProperty(name = "onesofts.security.dev-roles", matchIfMissing = true, havingValue = "not_valide_value")
@Component
@RequiredArgsConstructor
@Slf4j
public class OAut2LogoutHandler implements LogoutHandler {
    private final RestTemplate restTemplate;
    @Override
    public void logout(HttpServletRequest request, HttpServletResponse response, Authentication authentication) {
            this.logoutFromKeycloak((OidcUser) authentication.getPrincipal());
    }
 private void logoutFromKeycloak(OidcUser user) {
        String endSessionUrl = user.getIssuer() + "/protocol/openid-connect/logout";

        UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(endSessionUrl)
                .queryParam("id_token_hint", user.getIdToken().getTokenValue());

     ResponseEntity<String> logoutResponse = restTemplate.getForEntity(builder.build().toUriString(),  String.class);

     if(logoutResponse.getStatusCode().is2xxSuccessful()){
         log.debug("Logout successful");
     }else {
         log.debug("Logout failed with status code {}", logoutResponse.getStatusCode());
     }
 }
}
