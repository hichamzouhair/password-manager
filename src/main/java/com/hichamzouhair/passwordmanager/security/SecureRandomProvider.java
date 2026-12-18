
package com.hichamzouhair.passwordmanager.security;

import java.security.SecureRandom;

/**
 * Fournit une instance partagée et thread-safe de SecureRandom.
 */
public final class SecureRandomProvider {

    private static final SecureRandom INSTANCE = new SecureRandom();

    private static final int MAX_RANDOM_BYTES = 1_048_576;

    private SecureRandomProvider() {
        throw new UnsupportedOperationException(
                "Classe utilitaire non instanciable"
        );
    }

    /**
     * Retourne l'instance partagée de SecureRandom.
     */
    public static SecureRandom getInstance() {
        return INSTANCE;
    }

    /**
     * Génère un tableau d'octets cryptographiquement aléatoires.
     *
     * @param length nombre d'octets à générer
     * @return tableau d'octets aléatoires
     */
    public static byte[] generateRandomBytes(int length) {
        if (length <= 0 || length > MAX_RANDOM_BYTES) {
            throw new IllegalArgumentException(
                    "La longueur doit être comprise entre 1 et "
                            + MAX_RANDOM_BYTES
            );
        }

        byte[] bytes = new byte[length];
        INSTANCE.nextBytes(bytes);

        return bytes;
    }
}
