package com.onesofts.security.config;

public class RoleUtils {
    public static final String ROLE_PREFIX = "ROLE_";
    private static final String TENANT_SEPARATOR = "__";


    /**
     * Extrait le tenant depuis :
     *   ROLE_<ROLE>__<TENANT>
     *
     * Exemple :
     *   ROLE_ADMIN__224 → 224
     */
    public static String extracTenant(String authority) {

        // Cherche la position du séparateur "__"
        int pos = authority.indexOf(TENANT_SEPARATOR);

        // Si pas trouvé → pas de tenant
        if (pos == -1) {
            return "";
        }

        // Sinon retourne tout ce qui est après "__"
        return authority.substring(pos + 2);
    }


    /**
     * Extrait le rôle depuis:
     *  ROLE_<ROLE>__<TENANT>
     * Exemple :
     *   ROLE_ADMIN__224 → ROLE_ADMIN
     */
    public static String extractRole(String authority) {

        // Cherche la position du séparateur "__"
        int pos = authority.indexOf(TENANT_SEPARATOR);

        // Si pas trouvé →  authority EST le role
        if (pos == -1) {
            return authority;
        }

        // Sinon retourne tout ce qui est avant "__"
        return authority.substring(0, pos);
    }
}
