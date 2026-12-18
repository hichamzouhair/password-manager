
package com.hichamzouhair.passwordmanager.service;

import com.hichamzouhair.passwordmanager.exception.InvalidMasterPasswordException;
import com.hichamzouhair.passwordmanager.exception.VaultNotFoundException;
import com.hichamzouhair.passwordmanager.model.PasswordEntry;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class VaultServiceTest {

    private VaultService vaultService;
    private Path tempFile;

    private static final String MASTER_PASSWORD = "StrongP@ss123";

    @BeforeEach
    void setUp() throws IOException {
        vaultService = new VaultService();

        tempFile = Files.createTempFile(
                "vault_service_test_",
                ".dat"
        );

        Files.deleteIfExists(tempFile);
    }

    @AfterEach
    void tearDown() throws IOException {
        if (vaultService != null) {
            vaultService.lock();
        }

        if (tempFile != null) {
            Files.deleteIfExists(tempFile);
        }
    }

    @Test
    void shouldCreateAndOpenVault() {

        vaultService.createVault(
                MASTER_PASSWORD.toCharArray(),
                tempFile
        );

        assertTrue(Files.exists(tempFile));
        assertFalse(vaultService.isLocked());
        assertEquals(0, vaultService.getVault().size());
        assertEquals(tempFile, vaultService.getCurrentPath());

        vaultService.lock();

        assertTrue(vaultService.isLocked());
        assertNull(vaultService.getCurrentPath());

        vaultService.openVault(
                MASTER_PASSWORD.toCharArray(),
                tempFile
        );

        assertFalse(vaultService.isLocked());
        assertEquals(0, vaultService.getVault().size());
    }

    @Test
    void shouldThrowOnWrongPassword() {

        vaultService.createVault(
                MASTER_PASSWORD.toCharArray(),
                tempFile
        );

        vaultService.lock();

        assertThrows(
                InvalidMasterPasswordException.class,
                () -> vaultService.openVault(
                        "WrongP@ss999".toCharArray(),
                        tempFile
                )
        );

        assertTrue(vaultService.isLocked());
    }

    @Test
    void shouldThrowOnMissingFile() {

        Path missing = tempFile.resolveSibling(
                "does_not_exist_vault_test.dat"
        );

        assertThrows(
                VaultNotFoundException.class,
                () -> vaultService.openVault(
                        MASTER_PASSWORD.toCharArray(),
                        missing
                )
        );
    }

    @Test
    void shouldThrowWhenAccessingLockedVault() {

        assertThrows(
                IllegalStateException.class,
                () -> vaultService.getVault()
        );

        assertThrows(
                IllegalStateException.class,
                () -> vaultService.save()
        );
    }

    @Test
    void shouldPersistEntriesBetweenSessions() {

        vaultService.createVault(
                MASTER_PASSWORD.toCharArray(),
                tempFile
        );

        PasswordService service = new PasswordService(vaultService);

        service.addEntry(
                "github.com",
                "hicham",
                "gh_pass".toCharArray(),
                ""
        );

        vaultService.lock();

        vaultService.openVault(
                MASTER_PASSWORD.toCharArray(),
                tempFile
        );

        PasswordService loadedService =
                new PasswordService(vaultService);

        assertEquals(1, loadedService.getAllEntries().size());

        assertTrue(
                loadedService.findBySite("github.com").isPresent()
        );

        PasswordEntry entry = loadedService
                .findBySite("github.com")
                .orElseThrow();

        assertArrayEquals(
                "gh_pass".toCharArray(),
                entry.password()
        );
    }

    @Test
    void shouldRejectNullMasterPassword() {

        assertThrows(
                IllegalArgumentException.class,
                () -> vaultService.createVault(null, tempFile)
        );

        assertThrows(
                IllegalArgumentException.class,
                () -> vaultService.openVault(null, tempFile)
        );
    }

    @Test
    void shouldRejectEmptyMasterPassword() {

        assertThrows(
                IllegalArgumentException.class,
                () -> vaultService.createVault(
                        new char[0],
                        tempFile
                )
        );

        assertThrows(
                IllegalArgumentException.class,
                () -> vaultService.openVault(
                        new char[0],
                        tempFile
                )
        );
    }

    @Test
    void shouldRejectNullPath() {

        assertThrows(
                NullPointerException.class,
                () -> vaultService.createVault(
                        MASTER_PASSWORD.toCharArray(),
                        null
                )
        );

        assertThrows(
                NullPointerException.class,
                () -> vaultService.openVault(
                        MASTER_PASSWORD.toCharArray(),
                        null
                )
        );
    }

    @Test
    void shouldKeepCurrentVaultWhenOpeningAnotherVaultFails() {

        vaultService.createVault(
                MASTER_PASSWORD.toCharArray(),
                tempFile
        );

        vaultService.getVault().addEntry(
                new PasswordEntry(
                        "github.com",
                        "hicham",
                        "secret123".toCharArray(),
                        ""
                )
        );

        Path missing = tempFile.resolveSibling(
                "another_missing_vault.dat"
        );

        assertThrows(
                VaultNotFoundException.class,
                () -> vaultService.openVault(
                        MASTER_PASSWORD.toCharArray(),
                        missing
                )
        );

        assertFalse(vaultService.isLocked());
        assertEquals(1, vaultService.getVault().size());

        assertTrue(
                vaultService.getVault()
                        .findBySiteName("github.com")
                        .isPresent()
        );
    }

    @Test
    void shouldAllowLockingMultipleTimes() {

        vaultService.createVault(
                MASTER_PASSWORD.toCharArray(),
                tempFile
        );

        assertDoesNotThrow(() -> vaultService.lock());
        assertDoesNotThrow(() -> vaultService.lock());

        assertTrue(vaultService.isLocked());
        assertNull(vaultService.getCurrentPath());
    }
}
