package com.hichamzouhair.passwordmanager.security;

import org.junit.jupiter.api.Test;
import javax.crypto.SecretKey;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class KeyDerivationServiceTest {

    private static final byte[] SALT = SecureRandomProvider.generateRandomBytes(16);
    private static final int ITERATIONS = 100_000; // Réduit pour les tests (600 000 en prod)

    @Test
    void shouldDeriveKeyFromPassword() {
        char[] password = "MasterP@ss123!".toCharArray();
        SecretKey key = KeyDerivationService.deriveKey(password, SALT, ITERATIONS);

        assertNotNull(key);
        assertEquals("AES", key.getAlgorithm());
        assertEquals(32, key.getEncoded().length); // 256 bits = 32 octets
    }

    @Test
    void shouldDeriveSameKeyWithSameInputs() {
        char[] password = "MasterP@ss123!".toCharArray();
        SecretKey key1 = KeyDerivationService.deriveKey(password, SALT, ITERATIONS);
        SecretKey key2 = KeyDerivationService.deriveKey(password, SALT, ITERATIONS);

        assertArrayEquals(key1.getEncoded(), key2.getEncoded());
    }

    @Test
    void shouldDeriveDifferentKeysWithDifferentPasswords() {
        SecretKey key1 = KeyDerivationService.deriveKey("password1".toCharArray(), SALT, ITERATIONS);
        SecretKey key2 = KeyDerivationService.deriveKey("password2".toCharArray(), SALT, ITERATIONS);

        assertFalse(Arrays.equals(key1.getEncoded(), key2.getEncoded()));
    }

    @Test
    void shouldDeriveDifferentKeysWithDifferentSalts() {
        char[] password = "MasterP@ss123!".toCharArray();
        byte[] salt1 = SecureRandomProvider.generateRandomBytes(16);
        byte[] salt2 = SecureRandomProvider.generateRandomBytes(16);

        SecretKey key1 = KeyDerivationService.deriveKey(password, salt1, ITERATIONS);
        SecretKey key2 = KeyDerivationService.deriveKey(password, salt2, ITERATIONS);

        assertFalse(Arrays.equals(key1.getEncoded(), key2.getEncoded()));
    }

    @Test
    void shouldHashPassword() {
        char[] password = "MasterP@ss123!".toCharArray();
        byte[] hash = KeyDerivationService.hashPassword(password, SALT, ITERATIONS);

        assertNotNull(hash);
        assertEquals(32, hash.length); // SHA-256 = 256 bits = 32 octets
    }

    @Test
    void shouldRejectEmptyPassword() {
        assertThrows(IllegalArgumentException.class,
                () -> KeyDerivationService.deriveKey(new char[0], SALT, ITERATIONS));
    }

    @Test
    void shouldRejectShortSalt() {
        assertThrows(IllegalArgumentException.class,
                () -> KeyDerivationService.deriveKey("password".toCharArray(), new byte[8], ITERATIONS));
    }

    @Test
    void shouldRejectLowIterations() {
        assertThrows(IllegalArgumentException.class,
                () -> KeyDerivationService.deriveKey("password".toCharArray(), SALT, 1000));
    }
}