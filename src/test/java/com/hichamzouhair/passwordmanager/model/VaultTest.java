
package com.hichamzouhair.passwordmanager.model;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class VaultTest {

    private Vault vault;
    private VaultMetadata metadata;

    @BeforeEach
    void setUp() {
        metadata = new VaultMetadata(
                new byte[16],
                600_000,
                new byte[32]
        );

        vault = new Vault(metadata);
    }

    @Test
    void shouldAddEntry() {
        PasswordEntry entry = new PasswordEntry(
                "github.com",
                "hicham",
                "pass".toCharArray(),
                ""
        );

        vault.addEntry(entry);

        assertEquals(1, vault.size());
        assertEquals(entry, vault.getEntries().get(0));
    }

    @Test
    void shouldRemoveEntryById() {
        PasswordEntry entry = new PasswordEntry(
                "github.com",
                "hicham",
                "pass".toCharArray(),
                ""
        );

        vault.addEntry(entry);

        boolean removed = vault.removeEntry(entry.id());

        assertTrue(removed);
        assertTrue(vault.isEmpty());

        assertArrayEquals(
                new char[4],
                entry.password()
        );
    }

    @Test
    void shouldReturnFalseWhenRemovingUnknownEntry() {
        assertFalse(
                vault.removeEntry(java.util.UUID.randomUUID())
        );
    }

    @Test
    void shouldRemoveEntryWithoutClearingPassword() {
        PasswordEntry entry = new PasswordEntry(
                "github.com",
                "hicham",
                "secret".toCharArray(),
                ""
        );

        vault.addEntry(entry);

        Optional<PasswordEntry> removed =
                vault.removeEntryWithoutClearing(entry.id());

        assertTrue(removed.isPresent());
        assertEquals(0, vault.size());

        assertArrayEquals(
                "secret".toCharArray(),
                removed.get().password()
        );
    }

    @Test
    void shouldRestorePreviouslyRemovedEntry() {
        PasswordEntry entry = new PasswordEntry(
                "github.com",
                "hicham",
                "secret".toCharArray(),
                ""
        );

        vault.addEntry(entry);

        Optional<PasswordEntry> removed =
                vault.removeEntryWithoutClearing(entry.id());

        assertTrue(removed.isPresent());

        vault.restoreEntry(removed.get());

        assertEquals(1, vault.size());
        assertTrue(vault.findById(entry.id()).isPresent());

        assertArrayEquals(
                "secret".toCharArray(),
                vault.findById(entry.id()).orElseThrow().password()
        );
    }

    @Test
    void shouldRejectRestoringDuplicateEntry() {
        PasswordEntry entry = new PasswordEntry(
                "github.com",
                "hicham",
                "secret".toCharArray(),
                ""
        );

        vault.addEntry(entry);

        assertThrows(
                IllegalArgumentException.class,
                () -> vault.restoreEntry(entry)
        );

        assertEquals(1, vault.size());
    }

    @Test
    void shouldFindBySiteName() {
        vault.addEntry(new PasswordEntry(
                "github.com",
                "hicham",
                "pass".toCharArray(),
                ""
        ));

        vault.addEntry(new PasswordEntry(
                "google.com",
                "hicham",
                "pass".toCharArray(),
                ""
        ));

        Optional<PasswordEntry> found =
                vault.findBySiteName("GitHub.com");

        assertTrue(found.isPresent());
        assertEquals("github.com", found.get().siteName());
    }

    @Test
    void shouldSearchByTerm() {
        vault.addEntry(new PasswordEntry(
                "github.com",
                "hicham",
                "pass".toCharArray(),
                ""
        ));

        vault.addEntry(new PasswordEntry(
                "google.com",
                "admin",
                "pass".toCharArray(),
                ""
        ));

        List<PasswordEntry> results = vault.search("hicham");

        assertEquals(1, results.size());
        assertEquals("github.com", results.get(0).siteName());
    }

    @Test
    void shouldLockAndClearAllPasswords() {
        char[] password = {
                's', 'e', 'c', 'r', 'e', 't'
        };

        PasswordEntry entry = new PasswordEntry(
                "github.com",
                "hicham",
                password,
                ""
        );

        vault.addEntry(entry);

        vault.lockAndClear();

        assertTrue(vault.isEmpty());

        assertArrayEquals(
                new char[password.length],
                entry.password()
        );

        assertArrayEquals(
                new char[]{
                        's', 'e', 'c', 'r', 'e', 't'
                },
                password
        );
    }

    @Test
    void shouldReturnUnmodifiableListOfEntries() {
        vault.addEntry(new PasswordEntry(
                "github.com",
                "hicham",
                "pass".toCharArray(),
                ""
        ));

        assertThrows(
                UnsupportedOperationException.class,
                () -> vault.getEntries().add(
                        new PasswordEntry(
                                "test.com",
                                "test",
                                "pass".toCharArray(),
                                ""
                        )
                )
        );
    }
}
