
package com.hichamzouhair.passwordmanager.repository;

import com.hichamzouhair.passwordmanager.model.PasswordEntry;
import com.hichamzouhair.passwordmanager.model.Vault;
import com.hichamzouhair.passwordmanager.model.VaultMetadata;
import com.hichamzouhair.passwordmanager.security.KeyDerivationService;
import com.hichamzouhair.passwordmanager.security.SecureRandomProvider;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class VaultSerializerTest {

    private static final int ITERATIONS = 100_000;

    private VaultMetadata metadata;

    @BeforeEach
    void setUp() {
        byte[] salt = SecureRandomProvider.generateRandomBytes(16);
        byte[] hash = null;
        char[] password = "Test1234!".toCharArray();

        try {
            hash = KeyDerivationService.hashPassword(
                    password,
                    salt,
                    ITERATIONS
            );

            metadata = new VaultMetadata(salt, ITERATIONS, hash);
        } finally {
            Arrays.fill(salt, (byte) 0);
            Arrays.fill(password, '\0');

            if (hash != null) {
                Arrays.fill(hash, (byte) 0);
            }
        }
    }

    @Test
    void shouldSerializeAndDeserializeVaultSuccessfully() throws IOException {
        Vault originalVault = new Vault(metadata);

        originalVault.addEntry(new PasswordEntry(
                "github.com",
                "hicham",
                "GitHubSecret123!".toCharArray(),
                "GitHub account"
        ));

        originalVault.addEntry(new PasswordEntry(
                "amazon.com",
                "buyer",
                "AmazonSecret456!".toCharArray(),
                ""
        ));

        String json = VaultSerializer.toJson(originalVault);

        Vault restoredVault = VaultSerializer.fromJson(json, metadata);

        assertEquals(2, restoredVault.size());

        PasswordEntry github = restoredVault
                .findBySiteName("github.com")
                .orElseThrow();

        assertEquals("hicham", github.username());
        assertArrayEquals(
                "GitHubSecret123!".toCharArray(),
                github.password()
        );

        PasswordEntry amazon = restoredVault
                .findBySiteName("amazon.com")
                .orElseThrow();

        assertArrayEquals(
                "AmazonSecret456!".toCharArray(),
                amazon.password()
        );
    }

    @Test
    void shouldSerializeAndDeserializeEmptyVault() throws IOException {
        Vault originalVault = new Vault(metadata);

        String json = VaultSerializer.toJson(originalVault);

        Vault restoredVault = VaultSerializer.fromJson(json, metadata);

        assertNotNull(restoredVault);
        assertTrue(restoredVault.isEmpty());
        assertEquals(0, restoredVault.size());
    }

    @Test
    void shouldRejectNullVaultDuringSerialization() {
        assertThrows(
                IllegalArgumentException.class,
                () -> VaultSerializer.toJson(null)
        );
    }

    @Test
    void shouldRejectNullJson() {
        assertThrows(
                IOException.class,
                () -> VaultSerializer.fromJson(null, metadata)
        );
    }

    @Test
    void shouldRejectBlankJson() {
        assertThrows(
                IOException.class,
                () -> VaultSerializer.fromJson("   ", metadata)
        );
    }

    @Test
    void shouldRejectMalformedJson() {
        assertThrows(
                IOException.class,
                () -> VaultSerializer.fromJson(
                        "{ invalid json",
                        metadata
                )
        );
    }

    @Test
    void shouldRejectJsonWithoutEntries() {
        assertThrows(
                IOException.class,
                () -> VaultSerializer.fromJson(
                        "{}",
                        metadata
                )
        );
    }

    @Test
    void shouldRejectJsonWithNonArrayEntries() {
        assertThrows(
                IOException.class,
                () -> VaultSerializer.fromJson(
                        "{\"entries\":{}}",
                        metadata
                )
        );
    }

    @Test
    void shouldRejectMissingPasswordField() throws IOException {
        String json = """
                {
                  "entries": [
                    {
                      "id": "%s",
                      "siteName": "github.com",
                      "username": "hicham",
                      "createdAt": "%s",
                      "updatedAt": "%s"
                    }
                  ]
                }
                """.formatted(
                UUID.randomUUID(),
                LocalDateTime.now(),
                LocalDateTime.now()
        );

        assertThrows(
                IOException.class,
                () -> VaultSerializer.fromJson(json, metadata)
        );
    }

    @Test
    void shouldRejectInvalidUUID() {
        String json = """
                {
                  "entries": [
                    {
                      "id": "invalid-uuid",
                      "siteName": "github.com",
                      "username": "hicham",
                      "password": "secret",
                      "createdAt": "2026-01-01T10:00:00",
                      "updatedAt": "2026-01-01T10:00:00"
                    }
                  ]
                }
                """;

        assertThrows(
                IOException.class,
                () -> VaultSerializer.fromJson(json, metadata)
        );
    }

    @Test
    void shouldRejectInvalidCreatedAt() {
        String json = """
                {
                  "entries": [
                    {
                      "id": "%s",
                      "siteName": "github.com",
                      "username": "hicham",
                      "password": "secret",
                      "createdAt": "invalid-date",
                      "updatedAt": "2026-01-01T10:00:00"
                    }
                  ]
                }
                """.formatted(UUID.randomUUID());

        assertThrows(
                IOException.class,
                () -> VaultSerializer.fromJson(json, metadata)
        );
    }

    @Test
    void shouldRejectDuplicateEntryIds() {
        UUID duplicateId = UUID.randomUUID();

        String json = """
                {
                  "entries": [
                    {
                      "id": "%s",
                      "siteName": "github.com",
                      "username": "hicham",
                      "password": "secret1",
                      "createdAt": "2026-01-01T10:00:00",
                      "updatedAt": "2026-01-01T10:00:00"
                    },
                    {
                      "id": "%s",
                      "siteName": "amazon.com",
                      "username": "buyer",
                      "password": "secret2",
                      "createdAt": "2026-01-01T10:00:00",
                      "updatedAt": "2026-01-01T10:00:00"
                    }
                  ]
                }
                """.formatted(duplicateId, duplicateId);

        assertThrows(
                IOException.class,
                () -> VaultSerializer.fromJson(json, metadata)
        );
    }

    @Test
    void shouldRejectNullMetadata() {
        assertThrows(
                IllegalArgumentException.class,
                () -> VaultSerializer.fromJson(
                        "{\"entries\":[]}",
                        null
                )
        );
    }

    @Test
    void shouldAcceptMissingNotesAsEmptyString() throws IOException {
        String json = """
                {
                  "entries": [
                    {
                      "id": "%s",
                      "siteName": "github.com",
                      "username": "hicham",
                      "password": "secret",
                      "createdAt": "2026-01-01T10:00:00",
                      "updatedAt": "2026-01-01T10:00:00"
                    }
                  ]
                }
                """.formatted(UUID.randomUUID());

        Vault vault = VaultSerializer.fromJson(json, metadata);

        PasswordEntry entry = vault
                .findBySiteName("github.com")
                .orElseThrow();

        assertEquals("", entry.notes());
    }
}
