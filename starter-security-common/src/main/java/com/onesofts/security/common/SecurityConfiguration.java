package com.onesofts.security.common;

import jakarta.annotation.PostConstruct;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.util.Assert;

import java.util.Arrays;

@ConfigurationProperties(prefix = SecurityConfiguration.CONFIGURATION_PREFIX)
@Getter
@Setter
public class SecurityConfiguration {
    static final String CONFIGURATION_PREFIX = "onsofts.security";

    private String [] publicUrls = {};
    private String accessDeniedRedirectPage;
    private String [] devRoles;
    private String contentSecurityPolicy = "default-scr 'none'; object-src 'non'";
    private boolean clearSiteData = true;


    @PostConstruct
    public void validationParam() {
        Assert.isTrue(!Arrays.asList("/denied", "/deniedpage").contains(accessDeniedRedirectPage), CONFIGURATION_PREFIX+".access-denied-redirect-page ne peut être /denied ou /deniedpage");

    }


}
