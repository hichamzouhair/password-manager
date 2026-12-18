
package com.hichamzouhair.passwordmanager.repository;

import com.hichamzouhair.passwordmanager.model.PasswordEntry;
import com.hichamzouhair.passwordmanager.model.Vault;
import com.hichamzouhair.passwordmanager.model.VaultMetadata;
import com.hichamzouhair.passwordmanager.security.KeyDerivationService;
import com.hichamzouhair.passwordmanager.security.SecureRandomProvider;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class FileVaultRepositoryTest {

    private static final int ITERATIONS = 100_000;

    private FileVaultRepository repository;
    private Path tempFile;
    private SecretKey key;
    private VaultMetadata metadata;

    @BeforeEach
    void setUp() throws IOException {
        repository = new FileVaultRepository();

        byte[] salt = SecureRandomProvider.generateRandomBytes(16);
        char[] masterPassword = "Test1234!".toCharArray();
        byte[] hash = null;

        try {
            hash = KeyDerivationService.hashPassword(
                    masterPassword,
                    salt,
                    ITERATIONS
            );

            metadata = new VaultMetadata(salt, ITERATIONS, hash);

            key = KeyDerivationService.deriveKey(
                    masterPassword,
                    salt,
                    ITERATIONS
            );
        } finally {
            Arrays.fill(salt, (byte) 0);
            Arrays.fill(masterPassword, '\0');

            if (hash != null) {
                Arrays.fill(hash, (byte) 0);
            }
        }

        tempFile = Files.createTempFile("vault_test_", ".dat");
    }

    @AfterEach
    void tearDown() throws IOException {
        if (tempFile != null) {
            Files.deleteIfExists(tempFile);
        }
    }

    @Test
    void shouldSaveAndLoadVaultSuccessfully() throws IOException {
        Vault originalVault = new Vault(metadata);

        originalVault.addEntry(new PasswordEntry(
                "github.com",
                "hicham",
                "gh_pass123".toCharArray(),
                "Mon GitHub"
        ));

        originalVault.addEntry(new PasswordEntry(
                "amazon.com",
                "hicham_buyer",
                "amz_pass456".toCharArray(),
                ""
        ));

        repository.save(originalVault, key, tempFile);

        assertTrue(Files.exists(tempFile));
        assertTrue(Files.size(tempFile) > 52);

        Vault loadedVault = repository.load(tempFile, key);

        assertEquals(2, loadedVault.size());

        var githubEntry = loadedVault.findBySiteName("github.com");

        assertTrue(githubEntry.isPresent());
        assertEquals("hicham", githubEntry.get().username());
        assertArrayEquals(
                "gh_pass123".toCharArray(),
                githubEntry.get().password()
        );

        var amazonEntry = loadedVault.findBySiteName("amazon.com");

        assertTrue(amazonEntry.isPresent());
        assertEquals("hicham_buyer", amazonEntry.get().username());
        assertArrayEquals(
                "amz_pass456".toCharArray(),
                amazonEntry.get().password()
        );
    }

    @Test
    void shouldSaveAndLoadEmptyVaultSuccessfully() throws IOException {
        Vault originalVault = new Vault(metadata);

        repository.save(originalVault, key, tempFile);

        Vault loadedVault = repository.load(tempFile, key);

        assertNotNull(loadedVault);
        assertTrue(loadedVault.isEmpty());
        assertEquals(0, loadedVault.size());
    }

    @Test
    void shouldFailToLoadWithWrongKey() throws IOException {
        Vault vault = new Vault(metadata);

        vault.addEntry(new PasswordEntry(
                "test.com",
                "user",
                "pass".toCharArray(),
                ""
        ));

        repository.save(vault, key, tempFile);

        char[] wrongPassword = "WrongPass99!".toCharArray();
        byte[] salt = metadata.salt();

        SecretKey wrongKey;

        try {
            wrongKey = KeyDerivationService.deriveKey(
                    wrongPassword,
                    salt,
                    ITERATIONS
            );
        } finally {
            Arrays.fill(wrongPassword, '\0');
            Arrays.fill(salt, (byte) 0);
        }

        assertThrows(
                SecurityException.class,
                () -> repository.load(tempFile, wrongKey)
        );
    }

    @Test
    void shouldThrowOnMissingFile() {
        Path missingFile = tempFile.resolveSibling(
                "missing_vault_test.dat"
        );

        assertThrows(
                IOException.class,
                () -> repository.load(missingFile, key)
        );
    }

    @Test
    void shouldFailWhenCiphertextIsTampered() throws IOException {
        Vault vault = new Vault(metadata);

        vault.addEntry(new PasswordEntry(
                "test.com",
                "user",
                "secret123".toCharArray(),
                ""
        ));

        repository.save(vault, key, tempFile);

        byte[] fileContent = Files.readAllBytes(tempFile);

        try {
            assertTrue(fileContent.length > 0);

            // Modifier le dernier octet du fichier chiffré.
            fileContent[fileContent.length - 1] ^= 0x01;

            Files.write(tempFile, fileContent);

            assertThrows(
                    SecurityException.class,
                    () -> repository.load(tempFile, key)
            );
        } finally {
            Arrays.fill(fileContent, (byte) 0);
        }
    }
}
