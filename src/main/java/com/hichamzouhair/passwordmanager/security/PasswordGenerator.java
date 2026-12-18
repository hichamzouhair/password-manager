
package com.hichamzouhair.passwordmanager.security;

import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Générateur de mots de passe aléatoires sécurisés.
 *
 * Garantit qu'au moins un caractère de chaque catégorie activée
 * apparaît dans le résultat.
 */
public final class PasswordGenerator {

    private static final char[] LOWER =
            "abcdefghijklmnopqrstuvwxyz".toCharArray();

    private static final char[] UPPER =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ".toCharArray();

    private static final char[] DIGITS =
            "0123456789".toCharArray();

    private static final char[] SPECIAL =
            "!@#$%^&*()-_=+[]{}|;:,.<>?".toCharArray();

    public static final int MIN_LENGTH = 8;
    public static final int MAX_LENGTH = 128;

    private PasswordGenerator() {
        throw new UnsupportedOperationException(
                "Classe utilitaire non instanciable"
        );
    }

    /**
     * Génère un mot de passe fort avec toutes les catégories.
     */
    public static char[] generateStrong(int length) {
        return generate(length, true, true, true, true);
    }

    /**
     * Génère un mot de passe selon les catégories sélectionnées.
     */
    public static char[] generate(
            int length,
            boolean useUpper,
            boolean useLower,
            boolean useDigits,
            boolean useSpecial
    ) {
        validate(
                length,
                useUpper,
                useLower,
                useDigits,
                useSpecial
        );

        SecureRandom random = SecureRandomProvider.getInstance();

        int poolLength = 0;
        int activeSetsCount = 0;

        if (useLower) {
            poolLength += LOWER.length;
            activeSetsCount++;
        }

        if (useUpper) {
            poolLength += UPPER.length;
            activeSetsCount++;
        }

        if (useDigits) {
            poolLength += DIGITS.length;
            activeSetsCount++;
        }

        if (useSpecial) {
            poolLength += SPECIAL.length;
            activeSetsCount++;
        }

        char[] pool = new char[poolLength];
        char[][] activeSets = new char[activeSetsCount][];

        int poolIndex = 0;
        int setIndex = 0;

        if (useLower) {
            activeSets[setIndex++] = LOWER;
            System.arraycopy(
                    LOWER, 0, pool, poolIndex, LOWER.length
            );
            poolIndex += LOWER.length;
        }

        if (useUpper) {
            activeSets[setIndex++] = UPPER;
            System.arraycopy(
                    UPPER, 0, pool, poolIndex, UPPER.length
            );
            poolIndex += UPPER.length;
        }

        if (useDigits) {
            activeSets[setIndex++] = DIGITS;
            System.arraycopy(
                    DIGITS, 0, pool, poolIndex, DIGITS.length
            );
            poolIndex += DIGITS.length;
        }

        if (useSpecial) {
            activeSets[setIndex++] = SPECIAL;
            System.arraycopy(
                    SPECIAL, 0, pool, poolIndex, SPECIAL.length
            );
        }

        char[] result = new char[length];
        boolean success = false;

        try {
            int index = 0;

            // Garantir au moins un caractère de chaque catégorie.
            for (char[] set : activeSets) {
                result[index++] = set[random.nextInt(set.length)];
            }

            // Compléter avec le pool global.
            while (index < length) {
                result[index++] = pool[random.nextInt(pool.length)];
            }

            // Mélanger les positions avec Fisher-Yates.
            shuffle(result, random);

            success = true;
            return result;

        } finally {
            Arrays.fill(pool, '\0');

            if (!success) {
                Arrays.fill(result, '\0');
            }
        }
    }

    /**
     * Mélange un tableau avec l'algorithme Fisher-Yates.
     */
    private static void shuffle(char[] array, SecureRandom random) {
        for (int i = array.length - 1; i > 0; i--) {
            int j = random.nextInt(i + 1);

            char temp = array[i];
            array[i] = array[j];
            array[j] = temp;
        }
    }

    /**
     * Vérifie les paramètres de génération.
     */
    private static void validate(
            int length,
            boolean useUpper,
            boolean useLower,
            boolean useDigits,
            boolean useSpecial
    ) {
        if (length < MIN_LENGTH || length > MAX_LENGTH) {
            throw new IllegalArgumentException(
                    "La longueur doit être comprise entre "
                            + MIN_LENGTH + " et " + MAX_LENGTH
            );
        }

        if (!useUpper && !useLower && !useDigits && !useSpecial) {
            throw new IllegalArgumentException(
                    "Au moins un type de caractère doit être activé"
            );
        }
    }
}
