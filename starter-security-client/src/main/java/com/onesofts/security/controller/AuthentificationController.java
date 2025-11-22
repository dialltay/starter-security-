package com.onesofts.security.controller;

import com.onesofts.security.auth.IAuthentificationsService;
import com.onesofts.security.auth.UserAuthenticated;
import com.onesofts.security.config.SecurityConfiguration;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.SneakyThrows;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Controller;

import java.security.Principal;
import java.util.Objects;

@Controller
@RequiredArgsConstructor
@Slf4j
public class AuthentificationController implements IAuthentificationsService {
    private final SecurityConfiguration securityConfiguration;

    @Override
    public String index() {
        log.debug("[AUTH-CONTROLLER] index() called → redirecting to '/index.html'");

        // Redirection vers le fichier statique index.html après l’action (ex: login ou logout)
// pour que l’application Angular prenne le relais.
// Utiliser "/index.html" évite que Spring MVC tente de résoudre une vue nommée "/",
// ce qui pourrait provoquer des boucles de redirection.
        return "redirect:/index.html";
    }

    @Override
    public UserAuthenticated getUserAuthenticated(
            HttpServletRequest request,
            Authentication authentication
    ) {
        log.debug(
                "[AUTH-CONTROLLER] getUserAuthenticated() called. RequestURI='{}'",
                request.getRequestURI()
        );

        UserAuthenticated userAuthenticated;

        if (Objects.isNull(authentication)) {
            log.debug("[AUTH-CONTROLLER] No Authentication found → user is NOT authenticated");

            userAuthenticated = new UserAuthenticated(false, "");
        } else {
            log.debug(
                    "[AUTH-CONTROLLER] Authentication found for user='{}'",
                    authentication.getName()
            );

            String[] roles = authentication.getAuthorities().stream()
                    .map(GrantedAuthority::getAuthority)
                    .peek(role ->
                            log.debug("[AUTH-CONTROLLER] GrantedAuthority detected: {}", role)
                    )
                    .toArray(String[]::new);

            userAuthenticated = new UserAuthenticated(
                    true,
                    authentication.getName(),
                    roles
            );

            log.debug(
                    "[AUTH-CONTROLLER] UserAuthenticated built: authenticated=true, username='{}', roles={}",
                    authentication.getName(),
                    roles
            );
        }

        return userAuthenticated;
    }

    @Override
    @SneakyThrows
    public String logout(
            HttpServletRequest request,
            HttpServletResponse response,
            Principal principal
    ) {
        log.debug(
                "[AUTH-CONTROLLER] logout() called. Principal='{}'",
                principal != null ? principal.getName() : "<anonymous>"
        );

        request.logout();

        log.debug("[AUTH-CONTROLLER] Logout successful → redirecting to index()");
        return this.index();
    }

    @Override
    @SneakyThrows
    public String denied(
            HttpServletRequest request,
            HttpServletResponse response,
            Principal principal
    ) {
        log.warn(
                "[AUTH-CONTROLLER] Access denied. Principal='{}'. RequestURI='{}'",
                principal != null ? principal.getName() : "<anonymous>",
                request.getRequestURI()
        );

        if (Objects.isNull(this.securityConfiguration.getAccessDeniedRedirectPage())) {
            log.debug(
                    "[AUTH-CONTROLLER] No custom accessDeniedRedirectPage configured → using default behavior"
            );
            return IAuthentificationsService.super.denied(request, response, principal);
        }

        log.debug(
                "[AUTH-CONTROLLER] Redirecting to custom accessDeniedRedirectPage='{}'",
                this.securityConfiguration.getAccessDeniedRedirectPage()
        );

        return "redirect:" + this.securityConfiguration.getAccessDeniedRedirectPage();
    }


}
