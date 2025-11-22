package com.onesofts.security.config;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;

public interface Auth2ResourceSecurityConfiguration {
    void configure (HttpSecurity http);
}
