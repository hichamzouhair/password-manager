
package com.hichamzouhair.passwordmanager.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

public class Vault {

    private final VaultMetadata metadata;
    private final List<PasswordEntry> entries;

    public Vault(VaultMetadata metadata) {
        this.metadata = Objects.requireNonNull(
                metadata,
                "Les métadonnées ne peuvent pas être nulles"
        );

        this.metadata.validate();
        this.entries = new ArrayList<>();
    }

    public VaultMetadata getMetadata() {
        return metadata;
    }

    public List<PasswordEntry> getEntries() {
        return Collections.unmodifiableList(entries);
    }

    public int size() {
        return entries.size();
    }

    public void addEntry(PasswordEntry entry) {
        if (entry == null) {
            throw new IllegalArgumentException(
                    "L'entrée ne peut pas être nulle"
            );
        }

        entries.add(entry);
    }

    /**
     * Supprime une entrée et efface son mot de passe en mémoire.
     */
    public boolean removeEntry(UUID id) {
        Optional<PasswordEntry> entry = removeEntryWithoutClearing(id);

        if (entry.isEmpty()) {
            return false;
        }

        entry.get().clearPassword();
        return true;
    }

    /**
     * Retire une entrée sans effacer son mot de passe.
     * Permet une restauration si une sauvegarde échoue.
     */
    public Optional<PasswordEntry> removeEntryWithoutClearing(UUID id) {
        if (id == null) {
            throw new IllegalArgumentException(
                    "L'identifiant ne peut pas être nul"
            );
        }

        Optional<PasswordEntry> entry = findById(id);

        entry.ifPresent(entries::remove);

        return entry;
    }

    /**
     * Restaure une entrée précédemment retirée du coffre.
     */
    public void restoreEntry(PasswordEntry entry) {
        Objects.requireNonNull(
                entry,
                "L'entrée ne peut pas être nulle"
        );

        if (findById(entry.id()).isPresent()) {
            throw new IllegalArgumentException(
                    "Une entrée avec cet identifiant existe déjà"
            );
        }

        entries.add(entry);
    }

    public Optional<PasswordEntry> findBySiteName(String siteName) {
        if (siteName == null) {
            return Optional.empty();
        }

        return entries.stream()
                .filter(e -> e.siteName().equalsIgnoreCase(siteName))
                .findFirst();
    }

    public List<PasswordEntry> search(String term) {
        if (term == null || term.isBlank()) {
            return List.of();
        }

        String lowerTerm = term.toLowerCase();

        return entries.stream()
                .filter(e ->
                        e.siteName().toLowerCase().contains(lowerTerm)
                        || e.username().toLowerCase().contains(lowerTerm)
                )
                .toList();
    }

    public Optional<PasswordEntry> findById(UUID id) {
        if (id == null) {
            return Optional.empty();
        }

        return entries.stream()
                .filter(e -> e.id().equals(id))
                .findFirst();
    }

    public void lockAndClear() {
        for (PasswordEntry entry : entries) {
            entry.clearPassword();
        }

        entries.clear();
    }

    public boolean isEmpty() {
        return entries.isEmpty();
    }
}
