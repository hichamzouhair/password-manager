
package com.hichamzouhair.passwordmanager.repository;

import com.hichamzouhair.passwordmanager.model.Vault;
import com.hichamzouhair.passwordmanager.model.VaultMetadata;
import com.hichamzouhair.passwordmanager.security.EncryptionService;
import com.hichamzouhair.passwordmanager.security.KeyDerivationService;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;

public class FileVaultRepository implements VaultRepository {

    private static final int SALT_LENGTH = 16;
    private static final int HASH_LENGTH = 32;

    private static final int LEGACY_HEADER_SIZE =
            SALT_LENGTH + Integer.BYTES + HASH_LENGTH;

    private static final byte[] MAGIC = {
            'P', 'M', 'G', 'R'
    };

    private static final byte FORMAT_VERSION = 1;

    private static final int VERSION_HEADER_SIZE =
            MAGIC.length + 1 + LEGACY_HEADER_SIZE;

    private static final int GCM_NONCE_LENGTH = 12;
    private static final int GCM_TAG_LENGTH = 16;

    private static final int MIN_CIPHERTEXT_SIZE =
            GCM_NONCE_LENGTH + GCM_TAG_LENGTH;

    @Override
    public void save(Vault vault, SecretKey key, Path path)
            throws IOException {

        if (vault == null || key == null || path == null) {
            throw new IllegalArgumentException(
                    "Le coffre, la clé et le chemin sont obligatoires"
            );
        }

        VaultMetadata metadata = vault.getMetadata();
        metadata.validate();

        validateIterations(metadata.iterations());

        byte[] salt = null;
        byte[] masterKeyHash = null;
        byte[] header = null;
        byte[] plaintext = null;
        byte[] ciphertext = null;
        byte[] fileContent = null;

        Path temporaryFile = null;

        try {
            salt = metadata.salt();
            masterKeyHash = metadata.masterKeyHash();

            header = ByteBuffer.allocate(VERSION_HEADER_SIZE)
                    .order(ByteOrder.BIG_ENDIAN)
                    .put(MAGIC)
                    .put(FORMAT_VERSION)
                    .put(salt)
                    .putInt(metadata.iterations())
                    .put(masterKeyHash)
                    .array();

            // Sérialisation
            String json = VaultSerializer.toJson(vault);
            plaintext = json.getBytes(StandardCharsets.UTF_8);

            if (plaintext.length == 0) {
                throw new IOException(
                        "Les données du coffre sont vides"
                );
            }

            // Chiffrement avec authentification de l'en-tête
            ciphertext = EncryptionService.encrypt(
                    plaintext,
                    key,
                    header
            );

            // Construction du fichier
            fileContent = new byte[
                    header.length + ciphertext.length
            ];

            System.arraycopy(
                    header, 0,
                    fileContent, 0,
                    header.length
            );

            System.arraycopy(
                    ciphertext, 0,
                    fileContent, header.length,
                    ciphertext.length
            );

            // Préparation du dossier de destination
            Path absolutePath = path.toAbsolutePath();
            Path parent = absolutePath.getParent();

            if (parent == null) {
                throw new IOException(
                        "Dossier de destination invalide"
                );
            }

            Files.createDirectories(parent);

            // Écriture dans un fichier temporaire
            temporaryFile = Files.createTempFile(
                    parent,
                    "vault_",
                    ".tmp"
            );

            Files.write(temporaryFile, fileContent);

            // Remplacement atomique si possible
            try {
                Files.move(
                        temporaryFile,
                        absolutePath,
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE
                );

            } catch (AtomicMoveNotSupportedException e) {
                Files.move(
                        temporaryFile,
                        absolutePath,
                        StandardCopyOption.REPLACE_EXISTING
                );
            }

            temporaryFile = null;

        } finally {
            clear(salt);
            clear(masterKeyHash);
            clear(header);
            clear(plaintext);
            clear(ciphertext);
            clear(fileContent);

            if (temporaryFile != null) {
                try {
                    Files.deleteIfExists(temporaryFile);
                } catch (IOException ignored) {
                    // La suppression sera retentée par le système
                    // lors du nettoyage du dossier temporaire.
                }
            }
        }
    }

    @Override
    public Vault load(Path path, SecretKey key) throws IOException {

        if (path == null || key == null) {
            throw new IllegalArgumentException(
                    "Le chemin et la clé sont obligatoires"
            );
        }

        if (!Files.exists(path)) {
            throw new IOException(
                    "Fichier de coffre-fort introuvable : " + path
            );
        }

        byte[] fileContent = null;
        byte[] header = null;
        byte[] salt = null;
        byte[] masterKeyHash = null;
        byte[] ciphertext = null;
        byte[] plaintext = null;

        try {
            fileContent = Files.readAllBytes(path);

            if (fileContent.length <
                    LEGACY_HEADER_SIZE + MIN_CIPHERTEXT_SIZE) {
                throw new IOException(
                        "Fichier de coffre-fort corrompu ou invalide"
                );
            }

            boolean versioned = hasMagic(fileContent);

            int headerSize;

            if (versioned) {
                if (fileContent.length <
                        VERSION_HEADER_SIZE + MIN_CIPHERTEXT_SIZE) {
                    throw new IOException(
                            "Fichier de coffre-fort incomplet"
                    );
                }

                byte version = fileContent[MAGIC.length];

                if (version != FORMAT_VERSION) {
                    throw new IOException(
                            "Version du coffre non prise en charge : "
                                    + version
                    );
                }

                headerSize = VERSION_HEADER_SIZE;

            } else {
                headerSize = LEGACY_HEADER_SIZE;
            }

            header = Arrays.copyOfRange(
                    fileContent,
                    0,
                    headerSize
            );

            // Extraction des métadonnées
            ByteBuffer buffer = ByteBuffer.wrap(header)
                    .order(ByteOrder.BIG_ENDIAN);

            if (versioned) {
                buffer.position(MAGIC.length + 1);
            }

            salt = new byte[SALT_LENGTH];
            buffer.get(salt);

            int iterations = buffer.getInt();

            masterKeyHash = new byte[HASH_LENGTH];
            buffer.get(masterKeyHash);

            validateIterations(iterations);

            VaultMetadata metadata = new VaultMetadata(
                    salt,
                    iterations,
                    masterKeyHash
            );

            // Extraction du contenu chiffré
            ciphertext = Arrays.copyOfRange(
                    fileContent,
                    headerSize,
                    fileContent.length
            );

            // Déchiffrement
            if (versioned) {
                plaintext = EncryptionService.decrypt(
                        ciphertext,
                        key,
                        header
                );
            } else {
                // Compatibilité avec les anciens coffres
                plaintext = EncryptionService.decrypt(
                        ciphertext,
                        key
                );
            }

            String json = new String(
                    plaintext,
                    StandardCharsets.UTF_8
            );

            return VaultSerializer.fromJson(json, metadata);

        } finally {
            clear(fileContent);
            clear(header);
            clear(salt);
            clear(masterKeyHash);
            clear(ciphertext);
            clear(plaintext);
        }
    }

    private static void validateIterations(int iterations) {
        if (iterations < KeyDerivationService.MIN_ITERATIONS ||
                iterations > KeyDerivationService.MAX_ITERATIONS) {
            throw new IllegalArgumentException(
                    "Nombre d'itérations PBKDF2 invalide"
            );
        }
    }

    private static boolean hasMagic(byte[] fileContent) {
        if (fileContent.length < MAGIC.length) {
            return false;
        }

        for (int i = 0; i < MAGIC.length; i++) {
            if (fileContent[i] != MAGIC[i]) {
                return false;
            }
        }

        return true;
    }

    private static void clear(byte[] data) {
        if (data != null) {
            Arrays.fill(data, (byte) 0);
        }
    }
}
