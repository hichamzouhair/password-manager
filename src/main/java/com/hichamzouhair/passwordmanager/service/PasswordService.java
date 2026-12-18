
package com.hichamzouhair.passwordmanager.service;

import com.hichamzouhair.passwordmanager.model.PasswordEntry;
import com.hichamzouhair.passwordmanager.model.Vault;
import com.hichamzouhair.passwordmanager.security.PasswordGenerator;

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

public class PasswordService {

    private final VaultService vaultService;

    public PasswordService(VaultService vaultService) {
        this.vaultService = Objects.requireNonNull(
                vaultService,
                "VaultService ne peut pas être null"
        );
    }

    /**
     * Ajoute une nouvelle entrée au coffre-fort.
     */
    public PasswordEntry addEntry(
            String siteName,
            String username,
            char[] password,
            String notes
    ) {
        if (siteName == null || siteName.isBlank()) {
            throw new IllegalArgumentException(
                    "Le nom du site ne peut pas être null ou vide"
            );
        }

        if (password == null || password.length == 0) {
            throw new IllegalArgumentException(
                    "Le mot de passe ne peut pas être null ou vide"
            );
        }

        Vault vault = vaultService.getVault();

        PasswordEntry entry = new PasswordEntry(
                siteName.trim(),
                username,
                password,
                notes
        );

        vault.addEntry(entry);

        try {
            vaultService.save();
            return entry;
        } catch (RuntimeException e) {
            vault.removeEntry(entry.id());
            throw e;
        }
    }

    /**
     * Supprime une entrée uniquement après une sauvegarde réussie.
     * En cas d'échec, l'entrée est restaurée en mémoire.
     */
    public boolean removeEntry(UUID id) {
        Objects.requireNonNull(
                id,
                "L'identifiant ne peut pas être null"
        );

        Vault vault = vaultService.getVault();

        Optional<PasswordEntry> removedEntry =
                vault.removeEntryWithoutClearing(id);

        if (removedEntry.isEmpty()) {
            return false;
        }

        PasswordEntry entry = removedEntry.get();

        try {
            vaultService.save();
        } catch (RuntimeException e) {
            vault.restoreEntry(entry);
            throw e;
        }

        entry.clearPassword();

        return true;
    }

    public Optional<PasswordEntry> findBySite(String siteName) {
        Objects.requireNonNull(
                siteName,
                "Le nom du site ne peut pas être null"
        );

        return vaultService.getVault().findBySiteName(siteName);
    }

    public List<PasswordEntry> search(String term) {
        Objects.requireNonNull(
                term,
                "Le terme de recherche ne peut pas être null"
        );

        return vaultService.getVault().search(term);
    }

    public List<PasswordEntry> getAllEntries() {
        return vaultService.getVault().getEntries();
    }

    public char[] generateStrongPassword(int length) {
        return PasswordGenerator.generateStrong(length);
    }

    public char[] generatePassword(
            int length,
            boolean upper,
            boolean lower,
            boolean digits,
            boolean special
    ) {
        return PasswordGenerator.generate(
                length,
                upper,
                lower,
                digits,
                special
        );
    }
}
