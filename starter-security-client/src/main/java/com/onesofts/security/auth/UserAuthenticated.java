package com.onesofts.security.auth;

import lombok.Value;

@Value
public class UserAuthenticated {
    Boolean authenticated;
    String username;
    String[] roles;

    public UserAuthenticated(Boolean authenticated, String username, String... roles) {
        this.authenticated = authenticated;
        this.username = username;
        this.roles = roles;
    }
}
