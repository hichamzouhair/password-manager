
package com.hichamzouhair.passwordmanager.service;

import com.hichamzouhair.passwordmanager.exception.InvalidMasterPasswordException;
import com.hichamzouhair.passwordmanager.exception.WeakPasswordException;
import com.hichamzouhair.passwordmanager.model.VaultMetadata;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class MasterPasswordServiceTest {

    private static final String STRONG_PASSWORD = "StrongP@ss123";

    @Test
    void shouldCreateValidMetadata() {
        VaultMetadata metadata =
                MasterPasswordService.createMetadata(
                        STRONG_PASSWORD.toCharArray()
                );

        assertNotNull(metadata);
        assertEquals(16, metadata.salt().length);
        assertEquals(32, metadata.masterKeyHash().length);
        assertEquals(
                MasterPasswordService.ITERATIONS,
                metadata.iterations()
        );
    }

    @Test
    void shouldGenerateDifferentSalts() {
        VaultMetadata first =
                MasterPasswordService.createMetadata(
                        STRONG_PASSWORD.toCharArray()
                );

        VaultMetadata second =
                MasterPasswordService.createMetadata(
                        STRONG_PASSWORD.toCharArray()
                );

        assertFalse(Arrays.equals(first.salt(), second.salt()));
    }

    @Test
    void shouldVerifyCorrectPassword() {
        char[] password = STRONG_PASSWORD.toCharArray();
        VaultMetadata metadata =
                MasterPasswordService.createMetadata(password);

        assertTrue(MasterPasswordService.verify(password, metadata));
    }

    @Test
    void shouldRejectWrongPassword() {
        VaultMetadata metadata =
                MasterPasswordService.createMetadata(
                        STRONG_PASSWORD.toCharArray()
                );

        assertFalse(
                MasterPasswordService.verify(
                        "WrongP@ss999".toCharArray(),
                        metadata
                )
        );
    }

    @Test
    void shouldThrowOnWeakPassword() {
        assertThrows(
                WeakPasswordException.class,
                () -> MasterPasswordService.createMetadata(
                        "weak".toCharArray()
                )
        );
    }

    @Test
    void shouldRejectNullPasswordDuringCreation() {
        assertThrows(
                WeakPasswordException.class,
                () -> MasterPasswordService.createMetadata(null)
        );
    }

    @Test
    void shouldRejectEmptyPasswordDuringCreation() {
        assertThrows(
                WeakPasswordException.class,
                () -> MasterPasswordService.createMetadata(
                        new char[0]
                )
        );
    }

    @Test
    void shouldThrowOnNoUppercase() {
        assertThrows(
                WeakPasswordException.class,
                () -> MasterPasswordService.createMetadata(
                        "nouppercase123!".toCharArray()
                )
        );
    }

    @Test
    void shouldThrowOnNoLowercase() {
        assertThrows(
                WeakPasswordException.class,
                () -> MasterPasswordService.createMetadata(
                        "NOLOWERCASE123!".toCharArray()
                )
        );
    }

    @Test
    void shouldThrowOnNoDigit() {
        assertThrows(
                WeakPasswordException.class,
                () -> MasterPasswordService.createMetadata(
                        "NoDigitHere!".toCharArray()
                )
        );
    }

    @Test
    void shouldRejectNullPasswordDuringVerification() {
        VaultMetadata metadata =
                MasterPasswordService.createMetadata(
                        STRONG_PASSWORD.toCharArray()
                );

        assertThrows(
                IllegalArgumentException.class,
                () -> MasterPasswordService.verify(null, metadata)
        );
    }

    @Test
    void shouldRejectNullMetadataDuringVerification() {
        assertThrows(
                IllegalArgumentException.class,
                () -> MasterPasswordService.verify(
                        STRONG_PASSWORD.toCharArray(),
                        null
                )
        );
    }

    @Test
    void shouldVerifyCorrectPasswordWithoutThrowing() {
        VaultMetadata metadata =
                MasterPasswordService.createMetadata(
                        STRONG_PASSWORD.toCharArray()
                );

        assertDoesNotThrow(
                () -> MasterPasswordService.verifyOrThrow(
                        STRONG_PASSWORD.toCharArray(),
                        metadata
                )
        );
    }

    @Test
    void shouldThrowInvalidPasswordOnVerifyOrThrow() {
        VaultMetadata metadata =
                MasterPasswordService.createMetadata(
                        STRONG_PASSWORD.toCharArray()
                );

        assertThrows(
                InvalidMasterPasswordException.class,
                () -> MasterPasswordService.verifyOrThrow(
                        "WrongP@ss999".toCharArray(),
                        metadata
                )
        );
    }
}
