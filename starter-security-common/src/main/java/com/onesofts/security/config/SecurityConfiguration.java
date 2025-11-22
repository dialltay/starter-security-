package com.onesofts.security.config;

import jakarta.annotation.PostConstruct;
import lombok.Getter;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.util.Assert;

import java.util.Arrays;

@Slf4j
@ConfigurationProperties(prefix = SecurityConfiguration.CONFIGURATION_PREFIX)
@Getter
@Setter
public class SecurityConfiguration {
    static final String CONFIGURATION_PREFIX = "onesofts.security";

    private String[] publicUrls = {};
    private String accessDeniedRedirectPage;
    private String[] devRoles;
    private String[] preserveRolesForUserType={"NONE"};
    private String[] userTypeFilter={"STANDARD"};
    private String contentSecurityPolicy = "default-scr 'none'; object-src 'non'";
    private boolean clearSiteData = true;


    @PostConstruct
    public void validationParam() {

        log.debug("[SECURITY-CONFIG] Starting security configuration validation");

        log.debug(
                "[SECURITY-CONFIG] Validating accessDeniedRedirectPage value: '{}'",
                accessDeniedRedirectPage
        );

        // /denied        → 403 JSON
        // /deniedpage    → page HTML
        boolean isForbiddenValue =
                Arrays.asList("/denied", "/deniedpage")
                        .contains(accessDeniedRedirectPage);

        if (isForbiddenValue) {
            log.error(
                    "[SECURITY-CONFIG] Invalid configuration detected: accessDeniedRedirectPage='{}'. "
                            + "Forbidden values are ['/denied', '/deniedpage']",
                    accessDeniedRedirectPage
            );
        }

        Assert.isTrue(
                !isForbiddenValue,
                CONFIGURATION_PREFIX
                        + ".access-denied-redirect-page cannot be '/denied' or '/deniedpage'"
        );

        log.info("[SECURITY-CONFIG] Security configuration validation completed successfully");

    }


}
