package com.hichamzouhair.passwordmanager.repository;

import com.hichamzouhair.passwordmanager.model.Vault;
import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.file.Path;

/**
 * Interface pour la persistance du coffre-fort.
 */
public interface VaultRepository {

    /**
     * Sauvegarde le coffre-fort sur le disque.
     *
     * @param vault le coffre-fort à sauvegarder
     * @param key   la clé AES pour chiffrer les données
     * @param path  le chemin du fichier de destination
     */
    void save(Vault vault, SecretKey key, Path path) throws IOException;

    /**
     * Charge un coffre-fort depuis le disque.
     *
     * @param path le chemin du fichier source
     * @param key  la clé AES pour déchiffrer les données
     * @return le coffre-fort chargé
     */
    Vault load(Path path, SecretKey key) throws IOException;
}