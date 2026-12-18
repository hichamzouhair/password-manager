
package com.hichamzouhair.passwordmanager.security;

import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class EncryptionServiceTest {

    private static final SecretKey KEY = KeyDerivationService.deriveKey(
            "TestP@ss123!".toCharArray(),
            SecureRandomProvider.generateRandomBytes(16),
            100_000
    );

    @Test
    void shouldEncryptAndDecryptSuccessfully() {
        byte[] plaintext = "Hello, secure world!".getBytes();

        byte[] ciphertext = EncryptionService.encrypt(plaintext, KEY);
        byte[] decrypted = EncryptionService.decrypt(ciphertext, KEY);

        assertArrayEquals(plaintext, decrypted);
    }

    @Test
    void shouldProduceDifferentCiphertextEachTime() {
        byte[] plaintext = "Same message".getBytes();

        byte[] ct1 = EncryptionService.encrypt(plaintext, KEY);
        byte[] ct2 = EncryptionService.encrypt(plaintext, KEY);

        assertFalse(Arrays.equals(ct1, ct2));
    }

    @Test
    void shouldIncludeNonceAtBeginning() {
        byte[] plaintext = "test".getBytes();

        byte[] ciphertext = EncryptionService.encrypt(plaintext, KEY);

        assertEquals(12 + 16 + plaintext.length, ciphertext.length);
    }

    @Test
    void shouldFailDecryptionWithWrongKey() {
        byte[] plaintext = "secret data".getBytes();

        byte[] ciphertext = EncryptionService.encrypt(plaintext, KEY);

        SecretKey wrongKey = KeyDerivationService.deriveKey(
                "WrongP@ss!".toCharArray(),
                SecureRandomProvider.generateRandomBytes(16),
                100_000
        );

        assertThrows(
                SecurityException.class,
                () -> EncryptionService.decrypt(ciphertext, wrongKey)
        );
    }

    @Test
    void shouldFailDecryptionWithTamperedData() {
        byte[] plaintext = "secret data".getBytes();

        byte[] ciphertext = EncryptionService.encrypt(plaintext, KEY);

        ciphertext[15] ^= 0xFF;

        assertThrows(
                SecurityException.class,
                () -> EncryptionService.decrypt(ciphertext, KEY)
        );
    }

    @Test
    void shouldRejectEmptyPlaintext() {
        assertThrows(
                IllegalArgumentException.class,
                () -> EncryptionService.encrypt(new byte[0], KEY)
        );
    }

    @Test
    void shouldRejectNullKey() {
        assertThrows(
                IllegalArgumentException.class,
                () -> EncryptionService.encrypt("test".getBytes(), null)
        );
    }

    @Test
    void shouldEncryptAndDecryptWithAssociatedData() {
        byte[] plaintext = "Secret vault data".getBytes();
        byte[] associatedData = "Vault header".getBytes();

        byte[] ciphertext = EncryptionService.encrypt(
                plaintext,
                KEY,
                associatedData
        );

        byte[] decrypted = EncryptionService.decrypt(
                ciphertext,
                KEY,
                associatedData
        );

        assertArrayEquals(plaintext, decrypted);
    }

    @Test
    void shouldFailDecryptionWithDifferentAssociatedData() {
        byte[] plaintext = "Secret vault data".getBytes();

        byte[] originalAAD = "Original header".getBytes();
        byte[] differentAAD = "Different header".getBytes();

        byte[] ciphertext = EncryptionService.encrypt(
                plaintext,
                KEY,
                originalAAD
        );

        assertThrows(
                SecurityException.class,
                () -> EncryptionService.decrypt(
                        ciphertext,
                        KEY,
                        differentAAD
                )
        );
    }

    @Test
    void shouldFailDecryptionWhenAssociatedDataIsTampered() {
        byte[] plaintext = "Secret vault data".getBytes();
        byte[] associatedData = "Vault header".getBytes();

        byte[] ciphertext = EncryptionService.encrypt(
                plaintext,
                KEY,
                associatedData
        );

        associatedData[0] ^= 0x01;

        assertThrows(
                SecurityException.class,
                () -> EncryptionService.decrypt(
                        ciphertext,
                        KEY,
                        associatedData
                )
        );
    }

    @Test
    void shouldRejectNullPlaintext() {
        assertThrows(
                IllegalArgumentException.class,
                () -> EncryptionService.encrypt(null, KEY)
        );
    }

    @Test
    void shouldRejectNullAssociatedData() {
        assertThrows(
                IllegalArgumentException.class,
                () -> EncryptionService.encrypt(
                        "secret".getBytes(),
                        KEY,
                        null
                )
        );
    }

    @Test
    void shouldRejectNullCiphertext() {
        assertThrows(
                IllegalArgumentException.class,
                () -> EncryptionService.decrypt(null, KEY)
        );
    }

    @Test
    void shouldFailDecryptionWhenNonceIsTampered() {
        byte[] plaintext = "Sensitive data".getBytes();

        byte[] ciphertext = EncryptionService.encrypt(
                plaintext,
                KEY
        );

        ciphertext[0] ^= 0x01;

        assertThrows(
                SecurityException.class,
                () -> EncryptionService.decrypt(ciphertext, KEY)
        );
    }
}
