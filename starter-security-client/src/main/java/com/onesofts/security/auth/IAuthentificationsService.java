package com.onesofts.security.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.SneakyThrows;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ResponseBody;

import java.security.Principal;
import java.util.Objects;

public interface IAuthentificationsService {

    @GetMapping("/")
    String index();

    @GetMapping("/authenticated")
    @ResponseBody
    UserAuthenticated getUserAuthenticated(HttpServletRequest request, Authentication authentication);

    @GetMapping("/logout")
    String logout(HttpServletRequest request, HttpServletResponse response, Principal principal);

    @GetMapping("/denied")
    @SneakyThrows
    default String denied(HttpServletRequest request, HttpServletResponse response, Principal principal) {
        String subject = "unknown principal";
        if (Objects.nonNull(principal)) {
            subject = principal.getName();
        }
        response.getWriter().write("default Access denied controller on "+ request.getRequestURL()+ " for " + subject);

        return null;
    }

}
