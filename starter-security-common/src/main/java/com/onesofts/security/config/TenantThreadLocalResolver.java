package com.onesofts.security.config;

public interface TenantThreadLocalResolver {
    String  NOT_MULTITENANT = "NOT_MULTITENANT";
    String getTenantName();
}
