
package com.hichamzouhair.passwordmanager.model;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class PasswordEntryTest {

    @Test
    void shouldCreatePasswordEntry() {
        char[] password = "secret123".toCharArray();

        PasswordEntry entry = new PasswordEntry(
                "github.com",
                "hicham",
                password,
                "My GitHub account"
        );

        assertNotNull(entry.id());
        assertEquals("github.com", entry.siteName());
        assertEquals("hicham", entry.username());
        assertArrayEquals(password, entry.password());
        assertEquals("My GitHub account", entry.notes());
        assertNotNull(entry.createdAt());
        assertNotNull(entry.updatedAt());
    }

    @Test
    void shouldReturnDefensiveCopyOfPassword() {
        char[] password = "secret123".toCharArray();

        PasswordEntry entry = new PasswordEntry(
                "github.com",
                "hicham",
                password,
                ""
        );

        char[] returnedPassword = entry.password();
        returnedPassword[0] = 'X';

        assertArrayEquals(
                "secret123".toCharArray(),
                entry.password()
        );
    }

    @Test
    void shouldClearPasswordFromMemory() {
        char[] password = "secret".toCharArray();

        PasswordEntry entry = new PasswordEntry(
                "github.com",
                "hicham",
                password,
                ""
        );

        entry.clearPassword();

        assertArrayEquals(
                new char[]{'\0', '\0', '\0', '\0', '\0', '\0'},
                entry.password()
        );

        // Le tableau original reste indépendant.
        assertArrayEquals(
                "secret".toCharArray(),
                password
        );
    }
}
