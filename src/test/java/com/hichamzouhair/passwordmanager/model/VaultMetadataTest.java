
package com.hichamzouhair.passwordmanager.model;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class VaultMetadataTest {

    @Test
    void shouldCreateValidMetadata() {
        byte[] salt = new byte[16];
        byte[] hash = new byte[32];

        VaultMetadata metadata = new VaultMetadata(
                salt,
                600_000,
                hash
        );

        assertEquals(16, metadata.salt().length);
        assertEquals(600_000, metadata.iterations());
        assertEquals(32, metadata.masterKeyHash().length);
    }

    @Test
    void shouldValidateCorrectMetadata() {
        byte[] salt = new byte[16];
        byte[] hash = new byte[32];

        VaultMetadata metadata = new VaultMetadata(
                salt,
                600_000,
                hash
        );

        assertDoesNotThrow(metadata::validate);
    }

    @Test
    void shouldRejectInvalidSaltLength() {
        byte[] salt = new byte[8];
        byte[] hash = new byte[32];

        assertThrows(
                IllegalArgumentException.class,
                () -> new VaultMetadata(salt, 600_000, hash)
        );
    }

    @Test
    void shouldRejectLowIterations() {
        byte[] salt = new byte[16];
        byte[] hash = new byte[32];

        assertThrows(
                IllegalArgumentException.class,
                () -> new VaultMetadata(salt, 50_000, hash)
        );
    }
}
