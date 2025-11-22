package com.onesofts.security.common;

public class RoleUtils {
    public static final String ROLE_PREFIX = "ROLE_";


    /**
     * Extrait la partie tenant d’un rôle composite du type :
     *   ROLE__TENANT
     *
     * Exemple :
     *   "ADMIN__tenant1"  → "tenant1"
     *   "USER__acme"      → "acme"
     *   "SUPER"           → ""   (pas de "__")
     */
    public static String extracTenant(String compositeRole) {

        // Cherche la position du séparateur "__"
        int pos = compositeRole.indexOf("__");

        // Si pas trouvé → pas de tenant
        if (pos == -1) {
            return "";
        }

        // Sinon retourne tout ce qui est après "__"
        return compositeRole.substring(pos + 2);
    }

    /**
     * Extrait la partie role d’un rôle composite du type :
     *   ROLE__TENANT
     *
     * Exemple :
     *   "ADMIN__tenant1"  → "ADMIN"
     *   "USER__acme"      → "USER"
     *   "SUPER"           → "SUPER"   (pas de "__")
     */
    public static String extractRole(String compositeRole) {

        // Cherche la position du séparateur "__"
        int pos = compositeRole.indexOf("__");

        // Si pas trouvé → entire compositeRole EST le role
        if (pos == -1) {
            return compositeRole;
        }

        // Sinon retourne tout ce qui est avant "__"
        return compositeRole.substring(0, pos);
    }
}
