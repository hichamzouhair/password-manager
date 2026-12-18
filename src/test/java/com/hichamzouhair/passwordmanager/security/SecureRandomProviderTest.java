package com.hichamzouhair.passwordmanager.security;

import org.junit.jupiter.api.Test;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class SecureRandomProviderTest {

    @Test
    void shouldReturnSameInstance() {
        assertSame(SecureRandomProvider.getInstance(), SecureRandomProvider.getInstance());
    }

    @Test
    void shouldGenerateRandomBytesOfRequestedLength() {
        byte[] bytes = SecureRandomProvider.generateRandomBytes(16);
        assertEquals(16, bytes.length);
    }

    @Test
    void shouldGenerateDifferentBytesEachTime() {
        byte[] first = SecureRandomProvider.generateRandomBytes(16);
        byte[] second = SecureRandomProvider.generateRandomBytes(16);
        assertFalse(Arrays.equals(first, second));
    }

    @Test
    void shouldThrowOnInvalidLength() {
        assertThrows(IllegalArgumentException.class, () -> SecureRandomProvider.generateRandomBytes(0));
        assertThrows(IllegalArgumentException.class, () -> SecureRandomProvider.generateRandomBytes(-5));
    }
}