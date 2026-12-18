
package com.hichamzouhair.passwordmanager.service;

import com.hichamzouhair.passwordmanager.exception.InvalidMasterPasswordException;
import com.hichamzouhair.passwordmanager.exception.WeakPasswordException;
import com.hichamzouhair.passwordmanager.model.VaultMetadata;
import com.hichamzouhair.passwordmanager.security.KeyDerivationService;
import com.hichamzouhair.passwordmanager.security.SecureRandomProvider;

import java.security.MessageDigest;
import java.util.Arrays;

/**
 * Gère la création, la vérification et le changement du mot de passe maître.
 */
public final class MasterPasswordService {

    public static final int MIN_PASSWORD_LENGTH = 8;
    public static final int ITERATIONS = 600_000;

    private MasterPasswordService() {
        throw new UnsupportedOperationException(
                "Classe utilitaire non instanciable"
        );
    }

    public static void validatePasswordStrength(char[] password) {
        if (password == null || password.length < MIN_PASSWORD_LENGTH) {
            throw new WeakPasswordException(
                    "Le mot de passe doit contenir au moins "
                            + MIN_PASSWORD_LENGTH + " caractères"
            );
        }

        boolean hasUpper = false;
        boolean hasLower = false;
        boolean hasDigit = false;

        for (char c : password) {
            if (Character.isUpperCase(c)) hasUpper = true;
            if (Character.isLowerCase(c)) hasLower = true;
            if (Character.isDigit(c)) hasDigit = true;
        }

        if (!hasUpper) {
            throw new WeakPasswordException(
                    "Le mot de passe doit contenir au moins une majuscule"
            );
        }

        if (!hasLower) {
            throw new WeakPasswordException(
                    "Le mot de passe doit contenir au moins une minuscule"
            );
        }

        if (!hasDigit) {
            throw new WeakPasswordException(
                    "Le mot de passe doit contenir au moins un chiffre"
            );
        }
    }

    public static VaultMetadata createMetadata(char[] password) {
        validatePasswordStrength(password);

        byte[] salt = SecureRandomProvider.generateRandomBytes(
                VaultMetadata.SALT_LENGTH
        );

        byte[] hash = null;

        try {
            hash = KeyDerivationService.hashPassword(
                    password,
                    salt,
                    ITERATIONS
            );

            return new VaultMetadata(salt, ITERATIONS, hash);

        } finally {
            Arrays.fill(salt, (byte) 0);

            if (hash != null) {
                Arrays.fill(hash, (byte) 0);
            }
        }
    }

    public static boolean verify(
            char[] password,
            VaultMetadata metadata
    ) {
        if (password == null || metadata == null) {
            throw new IllegalArgumentException(
                    "Mot de passe ou métadonnées invalides"
            );
        }

        metadata.validate();

        byte[] salt = null;
        byte[] computedHash = null;
        byte[] storedHash = null;

        try {
            salt = metadata.salt();

            computedHash = KeyDerivationService.hashPassword(
                    password,
                    salt,
                    metadata.iterations()
            );

            storedHash = metadata.masterKeyHash();

            return MessageDigest.isEqual(storedHash, computedHash);

        } finally {
            if (salt != null) {
                Arrays.fill(salt, (byte) 0);
            }

            if (computedHash != null) {
                Arrays.fill(computedHash, (byte) 0);
            }

            if (storedHash != null) {
                Arrays.fill(storedHash, (byte) 0);
            }
        }
    }

    public static void verifyOrThrow(
            char[] password,
            VaultMetadata metadata
    ) {
        if (!verify(password, metadata)) {
            throw new InvalidMasterPasswordException();
        }
    }
}
