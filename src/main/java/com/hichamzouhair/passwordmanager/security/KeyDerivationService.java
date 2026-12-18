
package com.hichamzouhair.passwordmanager.security;

import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;
import java.util.Objects;

/**
 * Service de dérivation cryptographique des clés.
 */
public final class KeyDerivationService {

    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final String KEY_ALGORITHM = "AES";
    private static final int KEY_LENGTH_BITS = 256;

    public static final int MIN_ITERATIONS = 100_000;
    public static final int MAX_ITERATIONS = 2_000_000;

    private KeyDerivationService() {
        throw new UnsupportedOperationException(
                "Cette classe utilitaire ne peut pas être instanciée"
        );
    }

    public static SecretKey deriveKey(
            char[] password,
            byte[] salt,
            int iterations
    ) {
        byte[] keyBytes = deriveKeyBytes(password, salt, iterations);

        try {
            return new SecretKeySpec(keyBytes, KEY_ALGORITHM);
        } finally {
            Arrays.fill(keyBytes, (byte) 0);
        }
    }

    public static byte[] hashPassword(
            char[] password,
            byte[] salt,
            int iterations
    ) {
        return deriveKeyBytes(password, salt, iterations);
    }

    private static byte[] deriveKeyBytes(
            char[] password,
            byte[] salt,
            int iterations
    ) {
        validateInputs(password, salt, iterations);

        PBEKeySpec spec = null;

        try {
            spec = new PBEKeySpec(
                    password,
                    salt,
                    iterations,
                    KEY_LENGTH_BITS
            );

            SecretKeyFactory factory =
                    SecretKeyFactory.getInstance(ALGORITHM);

            byte[] derivedBytes = factory.generateSecret(spec).getEncoded();

            if (derivedBytes == null
                    || derivedBytes.length != KEY_LENGTH_BITS / 8) {

                if (derivedBytes != null) {
                    Arrays.fill(derivedBytes, (byte) 0);
                }

                throw new IllegalStateException(
                        "La dérivation de la clé a échoué"
                );
            }

            return derivedBytes;

        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new IllegalStateException(
                    "Impossible de dériver la clé cryptographique",
                    e
            );
        } finally {
            if (spec != null) {
                spec.clearPassword();
            }
        }
    }

    private static void validateInputs(
            char[] password,
            byte[] salt,
            int iterations
    ) {
        Objects.requireNonNull(
                password,
                "Le mot de passe ne peut pas être null"
        );
        Objects.requireNonNull(
                salt,
                "Le salt ne peut pas être null"
        );

        if (password.length == 0) {
            throw new IllegalArgumentException(
                    "Le mot de passe ne peut pas être vide"
            );
        }

        if (salt.length < 16) {
            throw new IllegalArgumentException(
                    "Le salt doit contenir au moins 16 octets"
            );
        }

        if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
            throw new IllegalArgumentException(
                    "Nombre d'itérations invalide : doit être compris entre "
                            + MIN_ITERATIONS + " et " + MAX_ITERATIONS
            );
        }
    }
}
