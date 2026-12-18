
package com.hichamzouhair.passwordmanager.service;

import com.hichamzouhair.passwordmanager.exception.InvalidMasterPasswordException;
import com.hichamzouhair.passwordmanager.exception.VaultNotFoundException;
import com.hichamzouhair.passwordmanager.model.Vault;
import com.hichamzouhair.passwordmanager.model.VaultMetadata;
import com.hichamzouhair.passwordmanager.repository.FileVaultRepository;
import com.hichamzouhair.passwordmanager.repository.VaultRepository;
import com.hichamzouhair.passwordmanager.security.KeyDerivationService;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Objects;

/**
 * Gère le cycle de vie du coffre-fort :
 * création, ouverture, sauvegarde et verrouillage.
 */
public class VaultService {

    private static final byte[] MAGIC = {'P', 'M', 'G', 'R'};
    private static final byte FORMAT_VERSION = 1;

    private static final int SALT_LENGTH = VaultMetadata.SALT_LENGTH;
    private static final int HASH_LENGTH = VaultMetadata.HASH_LENGTH;

    private static final int LEGACY_HEADER_LENGTH =
            SALT_LENGTH + Integer.BYTES + HASH_LENGTH;

    private static final int VERSIONED_HEADER_LENGTH =
            MAGIC.length + 1 + LEGACY_HEADER_LENGTH;

    private final VaultRepository repository;

    private Vault vault;
    private SecretKey currentKey;
    private Path currentPath;
    private boolean locked = true;

    public VaultService() {
        this(new FileVaultRepository());
    }

    public VaultService(VaultRepository repository) {
        this.repository = Objects.requireNonNull(
                repository,
                "Le repository ne peut pas être null"
        );
    }

    /**
     * Crée un nouveau coffre et le sauvegarde immédiatement.
     */
    public void createVault(char[] masterPassword, Path path) {

        validateMasterPassword(masterPassword);
        Objects.requireNonNull(path, "Le chemin ne peut pas être null");

        VaultMetadata metadata =
                MasterPasswordService.createMetadata(masterPassword);

        byte[] salt = metadata.salt();
        SecretKey newKey = null;
        Vault newVault = null;

        try {
            newKey = KeyDerivationService.deriveKey(
                    masterPassword,
                    salt,
                    metadata.iterations()
            );

            newVault = new Vault(metadata);

            // Sauvegarder avant de remplacer l'état actuel.
            repository.save(newVault, newKey, path);

            replaceCurrentVault(newVault, newKey, path);

            // Les références locales ne sont plus nécessaires.
            newVault = null;
            newKey = null;

        } catch (IOException e) {

            if (newVault != null) {
                newVault.lockAndClear();
            }

            throw new RuntimeException(
                    "Erreur lors de la création du coffre-fort",
                    e
            );

        } catch (RuntimeException e) {

            if (newVault != null) {
                newVault.lockAndClear();
            }

            throw e;

        } finally {
            Arrays.fill(salt, (byte) 0);
        }
    }

    /**
     * Ouvre un coffre existant.
     */
    public void openVault(char[] masterPassword, Path path) {

        validateMasterPassword(masterPassword);
        Objects.requireNonNull(path, "Le chemin ne peut pas être null");

        if (!Files.exists(path) || !Files.isRegularFile(path)) {
            throw new VaultNotFoundException(path);
        }

        byte[] fileContent = null;
        byte[] salt = null;
        byte[] hash = null;
        SecretKey newKey = null;

        try {
            fileContent = Files.readAllBytes(path);

            boolean versioned = hasMagic(fileContent);

            int metadataOffset;

            if (versioned) {

                if (fileContent.length < VERSIONED_HEADER_LENGTH) {
                    throw new IOException(
                            "Fichier de coffre incomplet"
                    );
                }

                byte version = fileContent[MAGIC.length];

                if (version != FORMAT_VERSION) {
                    throw new IOException(
                            "Version du coffre non prise en charge : "
                                    + Byte.toUnsignedInt(version)
                    );
                }

                metadataOffset = MAGIC.length + 1;

            } else {

                // Compatibilité avec les anciens coffres.
                metadataOffset = 0;

                if (fileContent.length < LEGACY_HEADER_LENGTH) {
                    throw new IOException(
                            "Fichier de coffre corrompu ou incomplet"
                    );
                }
            }

            ByteBuffer buffer = ByteBuffer.wrap(fileContent)
                    .order(ByteOrder.BIG_ENDIAN);

            buffer.position(metadataOffset);

            salt = new byte[SALT_LENGTH];
            buffer.get(salt);

            int iterations = buffer.getInt();

            hash = new byte[HASH_LENGTH];
            buffer.get(hash);

            VaultMetadata metadata = new VaultMetadata(
                    salt,
                    iterations,
                    hash
            );

            // Vérifier le mot de passe avant de charger le coffre.
            MasterPasswordService.verifyOrThrow(
                    masterPassword,
                    metadata
            );

            newKey = KeyDerivationService.deriveKey(
                    masterPassword,
                    salt,
                    iterations
            );

            Vault loadedVault = repository.load(path, newKey);

            if (loadedVault == null) {
                throw new IOException(
                        "Le repository a retourné un coffre null"
                );
            }

            // Remplacer l'ancien coffre uniquement après un chargement réussi.
            replaceCurrentVault(loadedVault, newKey, path);

            newKey = null;

        } catch (InvalidMasterPasswordException e) {

            throw e;

        } catch (IOException e) {

            throw new RuntimeException(
                    "Erreur lors de l'ouverture du coffre-fort",
                    e
            );

        } finally {

            if (fileContent != null) {
                Arrays.fill(fileContent, (byte) 0);
            }

            if (salt != null) {
                Arrays.fill(salt, (byte) 0);
            }

            if (hash != null) {
                Arrays.fill(hash, (byte) 0);
            }

            // La clé locale n'est plus conservée par le service en cas d'échec.
            newKey = null;
        }
    }

    /**
     * Sauvegarde le coffre actuellement ouvert.
     */
    public void save() {

        checkUnlocked();

        try {
            repository.save(vault, currentKey, currentPath);

        } catch (IOException e) {

            throw new RuntimeException(
                    "Erreur lors de la sauvegarde du coffre-fort",
                    e
            );
        }
    }

    /**
     * Verrouille le coffre et efface les mots de passe en mémoire.
     */
    public void lock() {

        if (vault != null) {
            vault.lockAndClear();
        }

        vault = null;
        currentKey = null;
        currentPath = null;
        locked = true;
    }

    /**
     * Retourne le coffre actuellement ouvert.
     */
    public Vault getVault() {
        checkUnlocked();
        return vault;
    }

    public boolean isLocked() {
        return locked;
    }

    /**
     * Retourne le chemin du coffre ouvert.
     * Retourne null lorsque le service est verrouillé.
     */
    public Path getCurrentPath() {
        return currentPath;
    }

    private void checkUnlocked() {

        if (locked
                || vault == null
                || currentKey == null
                || currentPath == null) {

            throw new IllegalStateException(
                    "Le coffre-fort est verrouillé"
            );
        }
    }

    private void validateMasterPassword(char[] masterPassword) {

        if (masterPassword == null || masterPassword.length == 0) {
            throw new IllegalArgumentException(
                    "Le mot de passe maître ne peut pas être null ou vide"
            );
        }
    }

    /**
     * Remplace l'état courant après une opération réussie.
     */
    private void replaceCurrentVault(
            Vault newVault,
            SecretKey newKey,
            Path newPath
    ) {

        Vault previousVault = this.vault;

        this.vault = newVault;
        this.currentKey = newKey;
        this.currentPath = newPath;
        this.locked = false;

        if (previousVault != null && previousVault != newVault) {
            previousVault.lockAndClear();
        }
    }

    /**
     * Vérifie la signature des fichiers au format versionné.
     */
    private boolean hasMagic(byte[] fileContent) {

        if (fileContent == null || fileContent.length < MAGIC.length) {
            return false;
        }

        for (int i = 0; i < MAGIC.length; i++) {

            if (fileContent[i] != MAGIC[i]) {
                return false;
            }
        }

        return true;
    }
}
