package com.hichamzouhair.passwordmanager.security;

import org.junit.jupiter.api.Test;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class PasswordGeneratorTest {

    @Test
    void shouldGenerateRequestedLength() {
        char[] pwd = PasswordGenerator.generate(16, true, true, true, true);
        assertEquals(16, pwd.length);
    }

    @Test
    void shouldContainAtLeastOneOfEachActiveType() {
        char[] pwd = PasswordGenerator.generate(12, true, true, true, true);
        String s = new String(pwd);

        assertTrue(s.matches(".*[a-z].*"), "doit contenir une minuscule");
        assertTrue(s.matches(".*[A-Z].*"), "doit contenir une majuscule");
        assertTrue(s.matches(".*[0-9].*"), "doit contenir un chiffre");
        assertTrue(s.matches(".*[^a-zA-Z0-9].*"), "doit contenir un spécial");
    }

    @Test
    void shouldExcludeDisabledTypes() {
        char[] pwd = PasswordGenerator.generate(20, false, true, true, false);
        String s = new String(pwd);

        assertFalse(s.matches(".*[A-Z].*"), "aucune majuscule");
        assertFalse(s.matches(".*[^a-zA-Z0-9].*"), "aucun spécial");
        assertTrue(s.matches(".*[a-z].*"));
        assertTrue(s.matches(".*[0-9].*"));
    }

    @Test
    void shouldGenerateDifferentPasswordsEachTime() {
        char[] first = PasswordGenerator.generateStrong(16);
        char[] second = PasswordGenerator.generateStrong(16);
        assertFalse(Arrays.equals(first, second));
    }

    @Test
    void shouldGenerateStrongByDefault() {
        char[] pwd = PasswordGenerator.generateStrong(20);
        assertEquals(20, pwd.length);
        String s = new String(pwd);
        assertTrue(s.matches(".*[a-z].*"));
        assertTrue(s.matches(".*[A-Z].*"));
        assertTrue(s.matches(".*[0-9].*"));
        assertTrue(s.matches(".*[^a-zA-Z0-9].*"));
    }

    @Test
    void shouldRejectTooShortLength() {
        assertThrows(IllegalArgumentException.class,
                () -> PasswordGenerator.generate(4, true, true, true, true));
    }

    @Test
    void shouldRejectTooLongLength() {
        assertThrows(IllegalArgumentException.class,
                () -> PasswordGenerator.generate(200, true, true, true, true));
    }

    @Test
    void shouldRejectNoActiveType() {
        assertThrows(IllegalArgumentException.class,
                () -> PasswordGenerator.generate(12, false, false, false, false));
    }

    @Test
    void shouldWorkWithSingleType() {
        char[] pwd = PasswordGenerator.generate(10, false, true, false, false);
        String s = new String(pwd);
        assertTrue(s.matches("[a-z]+"), "uniquement des minuscules");
    }
}