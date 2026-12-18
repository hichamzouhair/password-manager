
package com.hichamzouhair.passwordmanager.model;

import java.util.Objects;

/**
 * Contient les métadonnées nécessaires pour dériver la clé
 * et déchiffrer le coffre-fort.
 *
 * Ces données sont stockées en clair dans le fichier.
 */
public record VaultMetadata(
        byte[] salt,
        int iterations,
        byte[] masterKeyHash
) {

    public static final int RECOMMENDED_ITERATIONS = 600_000;
    public static final int SALT_LENGTH = 16;
    public static final int HASH_LENGTH = 32;

    public VaultMetadata {
        validateValues(salt, iterations, masterKeyHash);

        // Copies défensives pour protéger les tableaux internes.
        salt = salt.clone();
        masterKeyHash = masterKeyHash.clone();
    }

    @Override
    public byte[] salt() {
        return salt.clone();
    }

    @Override
    public byte[] masterKeyHash() {
        return masterKeyHash.clone();
    }

    /**
     * Vérifie la cohérence des métadonnées.
     */
    public void validate() {
        validateValues(salt, iterations, masterKeyHash);
    }

    private static void validateValues(
            byte[] salt,
            int iterations,
            byte[] masterKeyHash
    ) {
        Objects.requireNonNull(salt, "Le salt ne peut pas être null");
        Objects.requireNonNull(
                masterKeyHash,
                "Le hash ne peut pas être null"
        );

        if (salt.length != SALT_LENGTH) {
            throw new IllegalArgumentException(
                    "Salt invalide : doit faire "
                            + SALT_LENGTH + " octets"
            );
        }

        if (iterations < 100_000) {
            throw new IllegalArgumentException(
                    "Nombre d'itérations trop faible : minimum 100 000"
            );
        }

        if (masterKeyHash.length != HASH_LENGTH) {
            throw new IllegalArgumentException(
                    "Hash du mot de passe maître invalide : doit faire "
                            + HASH_LENGTH + " octets"
            );
        }
    }
}
