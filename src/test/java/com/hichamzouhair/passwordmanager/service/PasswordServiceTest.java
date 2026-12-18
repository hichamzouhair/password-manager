
package com.hichamzouhair.passwordmanager.service;

import com.hichamzouhair.passwordmanager.model.PasswordEntry;
import com.hichamzouhair.passwordmanager.model.Vault;
import com.hichamzouhair.passwordmanager.repository.VaultRepository;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class PasswordServiceTest {

    private VaultService vaultService;
    private PasswordService passwordService;
    private Path tempFile;

    private static final String MASTER_PASSWORD = "StrongP@ss123";

    @BeforeEach
    void setUp() {
        vaultService = new VaultService();

        try {
            tempFile = Files.createTempFile(
                    "password_service_test_",
                    ".dat"
            );
            Files.delete(tempFile);
        } catch (IOException e) {
            throw new RuntimeException(e);
        }

        vaultService.createVault(
                MASTER_PASSWORD.toCharArray(),
                tempFile
        );

        passwordService = new PasswordService(vaultService);
    }

    @AfterEach
    void tearDown() {
        if (vaultService != null) {
            vaultService.lock();
        }

        try {
            if (tempFile != null) {
                Files.deleteIfExists(tempFile);
            }
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    @Test
    void shouldAddEntry() {
        PasswordEntry entry = passwordService.addEntry(
                "github.com",
                "hicham",
                "pass123".toCharArray(),
                "Test"
        );

        assertNotNull(entry.id());
        assertEquals(1, passwordService.getAllEntries().size());
    }

    @Test
    void shouldRemoveEntry() {
        PasswordEntry entry = passwordService.addEntry(
                "github.com",
                "hicham",
                "pass123".toCharArray(),
                ""
        );

        boolean removed = passwordService.removeEntry(entry.id());

        assertTrue(removed);
        assertEquals(0, passwordService.getAllEntries().size());

        assertArrayEquals(
                new char["pass123".length()],
                entry.password()
        );
    }

    @Test
    void shouldReturnFalseWhenRemovingUnknownEntry() {
        assertFalse(
                passwordService.removeEntry(UUID.randomUUID())
        );
    }

    @Test
    void shouldFindBySite() {
        passwordService.addEntry(
                "github.com",
                "hicham",
                "pass123".toCharArray(),
                ""
        );

        passwordService.addEntry(
                "google.com",
                "hicham",
                "pass456".toCharArray(),
                ""
        );

        var found = passwordService.findBySite("GitHub.com");

        assertTrue(found.isPresent());
        assertEquals("github.com", found.get().siteName());
    }

    @Test
    void shouldSearchByTerm() {
        passwordService.addEntry(
                "github.com",
                "hicham_dev",
                "pass123".toCharArray(),
                ""
        );

        passwordService.addEntry(
                "google.com",
                "hicham_personal",
                "pass456".toCharArray(),
                ""
        );

        List<PasswordEntry> results =
                passwordService.search("hicham");

        assertEquals(2, results.size());
    }

    @Test
    void shouldGenerateStrongPassword() {
        char[] pwd = passwordService.generateStrongPassword(16);

        try {
            assertEquals(16, pwd.length);

            String s = new String(pwd);

            assertTrue(s.matches(".*[a-z].*"));
            assertTrue(s.matches(".*[A-Z].*"));
            assertTrue(s.matches(".*[0-9].*"));
        } finally {
            Arrays.fill(pwd, '\0');
        }
    }

    @Test
    void shouldGenerateCustomPassword() {
        char[] pwd = passwordService.generatePassword(
                12,
                false,
                true,
                true,
                false
        );

        try {
            String s = new String(pwd);

            assertEquals(12, s.length());
            assertFalse(s.matches(".*[A-Z].*"));
            assertFalse(s.matches(".*[^a-zA-Z0-9].*"));
        } finally {
            Arrays.fill(pwd, '\0');
        }
    }

    @Test
    void shouldRestoreEntryWhenRemovalSaveFails() {
        FailingVaultRepository repository =
                new FailingVaultRepository(3);

        VaultService failingVaultService =
                new VaultService(repository);

        try {
            failingVaultService.createVault(
                    MASTER_PASSWORD.toCharArray(),
                    Path.of("test-vault.dat")
            );

            PasswordService service =
                    new PasswordService(failingVaultService);

            PasswordEntry entry = service.addEntry(
                    "github.com",
                    "hicham",
                    "secret123".toCharArray(),
                    ""
            );

            assertThrows(
                    RuntimeException.class,
                    () -> service.removeEntry(entry.id())
            );

            assertEquals(1, service.getAllEntries().size());

            PasswordEntry restored =
                    service.getAllEntries().get(0);

            assertEquals(entry.id(), restored.id());

            assertArrayEquals(
                    "secret123".toCharArray(),
                    restored.password()
            );

        } finally {
            failingVaultService.lock();
        }
    }

    /**
     * Repository de test qui échoue lors d'un appel save déterminé.
     */
    private static class FailingVaultRepository
            implements VaultRepository {

        private final int failingSaveCall;
        private int saveCalls;

        private FailingVaultRepository(int failingSaveCall) {
            this.failingSaveCall = failingSaveCall;
        }

        @Override
        public void save(
                Vault vault,
                SecretKey key,
                Path path
        ) throws IOException {

            saveCalls++;

            if (saveCalls == failingSaveCall) {
                throw new IOException(
                        "Échec de sauvegarde simulé pour le test"
                );
            }
        }

        @Override
        public Vault load(
                Path path,
                SecretKey key
        ) {
            throw new UnsupportedOperationException(
                    "Chargement non utilisé dans ce test"
            );
        }
    }
}
