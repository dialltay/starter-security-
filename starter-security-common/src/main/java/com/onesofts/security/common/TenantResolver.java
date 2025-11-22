package com.onesofts.security.common;

public interface TenantResolver {
    String  NOT_MULTITENANT = "NOT_MULTITENANT";
    String getTenantName();
}
