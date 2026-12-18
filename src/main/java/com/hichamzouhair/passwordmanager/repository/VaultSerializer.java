
package com.hichamzouhair.passwordmanager.repository;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.hichamzouhair.passwordmanager.model.PasswordEntry;
import com.hichamzouhair.passwordmanager.model.Vault;
import com.hichamzouhair.passwordmanager.model.VaultMetadata;

import java.io.IOException;
import java.time.LocalDateTime;
import java.time.format.DateTimeParseException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

/**
 * Gère la sérialisation et la désérialisation des coffres.
 */
public final class VaultSerializer {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private VaultSerializer() {
        throw new UnsupportedOperationException(
                "Classe utilitaire non instanciable"
        );
    }

    /**
     * Convertit un Vault en JSON.
     */
    public static String toJson(Vault vault) throws IOException {

        if (vault == null) {
            throw new IllegalArgumentException(
                    "Le coffre ne peut pas être null"
            );
        }

        ObjectNode root = MAPPER.createObjectNode();
        ArrayNode entriesArray = root.putArray("entries");

        for (PasswordEntry entry : vault.getEntries()) {

            if (entry == null) {
                throw new IllegalArgumentException(
                        "Le coffre contient une entrée null"
                );
            }

            ObjectNode entryNode = entriesArray.addObject();

            entryNode.put("id", entry.id().toString());
            entryNode.put("siteName", entry.siteName());
            entryNode.put("username", entry.username());

            char[] passwordChars = entry.password();

            try {
                entryNode.put(
                        "password",
                        new String(passwordChars)
                );
            } finally {
                Arrays.fill(passwordChars, '\0');
            }

            entryNode.put("notes", entry.notes());
            entryNode.put("createdAt", entry.createdAt().toString());
            entryNode.put("updatedAt", entry.updatedAt().toString());
        }

        return MAPPER.writerWithDefaultPrettyPrinter()
                .writeValueAsString(root);
    }

    /**
     * Reconstruit un Vault à partir d'un JSON.
     */
    public static Vault fromJson(
            String json,
            VaultMetadata metadata
    ) throws IOException {

        if (json == null || json.isBlank()) {
            throw new IOException("Le JSON est vide ou null");
        }

        if (metadata == null) {
            throw new IllegalArgumentException(
                    "Les métadonnées ne peuvent pas être nulles"
            );
        }

        JsonNode rootNode = MAPPER.readTree(json);

        if (rootNode == null || !rootNode.isObject()) {
            throw new IOException(
                    "Format JSON invalide : objet racine attendu"
            );
        }

        JsonNode entriesNode = rootNode.get("entries");

        if (entriesNode == null || !entriesNode.isArray()) {
            throw new IOException(
                    "Format JSON invalide : tableau entries attendu"
            );
        }

        Vault vault = new Vault(metadata);
        Set<UUID> existingIds = new HashSet<>();

        try {
            for (JsonNode node : entriesNode) {

                if (!node.isObject()) {
                    throw new IOException(
                            "Une entrée du coffre n'est pas un objet JSON"
                    );
                }

                UUID id = parseUUID(node, "id");

                if (!existingIds.add(id)) {
                    throw new IOException(
                            "Identifiant d'entrée dupliqué : " + id
                    );
                }

                String siteName = requireText(node, "siteName");
                String username = requireText(node, "username");
                String passwordText = requireText(node, "password");

                String notes = optionalText(node, "notes", "");

                LocalDateTime createdAt = parseDateTime(
                        node,
                        "createdAt"
                );

                LocalDateTime updatedAt = parseDateTime(
                        node,
                        "updatedAt"
                );

                char[] password = passwordText.toCharArray();

                try {
                    PasswordEntry entry = new PasswordEntry(
                            id,
                            siteName,
                            username,
                            password,
                            notes,
                            createdAt,
                            updatedAt
                    );

                    vault.addEntry(entry);

                } finally {
                    Arrays.fill(password, '\0');
                }
            }

            return vault;

        } catch (IOException | RuntimeException e) {

            // Effacer les mots de passe des entrées déjà créées.
            vault.lockAndClear();

            if (e instanceof IOException ioException) {
                throw ioException;
            }

            throw new IOException(
                    "Impossible de désérialiser le coffre : données invalides",
                    e
            );
        }
    }

    private static String requireText(
            JsonNode node,
            String field
    ) throws IOException {

        JsonNode value = node.get(field);

        if (value == null || !value.isTextual()) {
            throw new IOException(
                    "Champ manquant ou invalide : " + field
            );
        }

        return value.asText();
    }

    private static String optionalText(
            JsonNode node,
            String field,
            String defaultValue
    ) throws IOException {

        JsonNode value = node.get(field);

        if (value == null) {
            return defaultValue;
        }

        if (!value.isTextual()) {
            throw new IOException(
                    "Champ invalide : " + field
            );
        }

        return value.asText();
    }

    private static UUID parseUUID(
            JsonNode node,
            String field
    ) throws IOException {

        String value = requireText(node, field);

        try {
            return UUID.fromString(value);
        } catch (IllegalArgumentException e) {
            throw new IOException(
                    "UUID invalide dans le champ : " + field,
                    e
            );
        }
    }

    private static LocalDateTime parseDateTime(
            JsonNode node,
            String field
    ) throws IOException {

        String value = requireText(node, field);

        try {
            return LocalDateTime.parse(value);
        } catch (DateTimeParseException e) {
            throw new IOException(
                    "Date invalide dans le champ : " + field,
                    e
            );
        }
    }
}
