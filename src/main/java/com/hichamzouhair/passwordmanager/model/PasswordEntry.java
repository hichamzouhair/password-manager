
package com.hichamzouhair.passwordmanager.model;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Objects;
import java.util.UUID;

public record PasswordEntry(
        UUID id,
        String siteName,
        String username,
        char[] password,
        String notes,
        LocalDateTime createdAt,
        LocalDateTime updatedAt
) {

    public PasswordEntry {
        Objects.requireNonNull(password, "Password cannot be null");
        password = password.clone();
    }

    public PasswordEntry(String siteName, String username, char[] password, String notes) {
        this(
                UUID.randomUUID(),
                siteName,
                username,
                password,
                notes,
                LocalDateTime.now(),
                LocalDateTime.now()
        );
    }

    @Override
    public char[] password() {
        return password.clone();
    }

    public void clearPassword() {
        Arrays.fill(password, '\0');
    }

    public PasswordEntry withUpdatedPassword(char[] newPassword) {
        return new PasswordEntry(
                this.id,
                this.siteName,
                this.username,
                newPassword,
                this.notes,
                this.createdAt,
                LocalDateTime.now()
        );
    }

    public PasswordEntry withUpdatedNotes(String newNotes) {
        return new PasswordEntry(
                this.id,
                this.siteName,
                this.username,
                this.password,
                newNotes,
                this.createdAt,
                LocalDateTime.now()
        );
    }
}
