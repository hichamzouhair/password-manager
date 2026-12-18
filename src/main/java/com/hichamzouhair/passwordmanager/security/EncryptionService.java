
package com.hichamzouhair.passwordmanager.security;

import com.hichamzouhair.passwordmanager.exception.EncryptionException;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.security.GeneralSecurityException;
import java.util.Arrays;

public final class EncryptionService {

    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final int GCM_TAG_LENGTH_BYTES = 16;
    private static final int GCM_NONCE_LENGTH_BYTES = 12;

    private EncryptionService() {
        throw new UnsupportedOperationException(
                "Classe utilitaire non instanciable"
        );
    }

    /**
     * Chiffrement AES-GCM sans AAD.
     * Conservé pour assurer la compatibilité avec les appels existants.
     */
    public static byte[] encrypt(byte[] plaintext, SecretKey key) {
        return encryptInternal(plaintext, key, new byte[0]);
    }

    /**
     * Chiffrement AES-GCM avec données associées authentifiées (AAD).
     */
    public static byte[] encrypt(
            byte[] plaintext,
            SecretKey key,
            byte[] associatedData
    ) {
        if (associatedData == null) {
            throw new IllegalArgumentException(
                    "Les données associées ne peuvent pas être nulles"
            );
        }

        return encryptInternal(plaintext, key, associatedData);
    }

    private static byte[] encryptInternal(
            byte[] plaintext,
            SecretKey key,
            byte[] associatedData
    ) {
        if (plaintext == null || plaintext.length == 0) {
            throw new IllegalArgumentException(
                    "Les données à chiffrer ne peuvent pas être vides"
            );
        }

        if (key == null) {
            throw new IllegalArgumentException(
                    "La clé ne peut pas être nulle"
            );
        }

        byte[] nonce = null;
        byte[] encryptedData = null;

        try {
            nonce = SecureRandomProvider.generateRandomBytes(
                    GCM_NONCE_LENGTH_BYTES
            );

            Cipher cipher = Cipher.getInstance(ALGORITHM);

            GCMParameterSpec spec = new GCMParameterSpec(
                    GCM_TAG_LENGTH_BITS,
                    nonce
            );

            cipher.init(Cipher.ENCRYPT_MODE, key, spec);

            if (associatedData.length > 0) {
                cipher.updateAAD(associatedData);
            }

            encryptedData = cipher.doFinal(plaintext);

            byte[] result = new byte[
                    nonce.length + encryptedData.length
            ];

            System.arraycopy(
                    nonce, 0,
                    result, 0,
                    nonce.length
            );

            System.arraycopy(
                    encryptedData, 0,
                    result, nonce.length,
                    encryptedData.length
            );

            return result;

        } catch (GeneralSecurityException e) {
            throw new EncryptionException(
                    "Erreur lors du chiffrement AES-GCM",
                    e
            );
        } finally {
            if (nonce != null) {
                Arrays.fill(nonce, (byte) 0);
            }

            if (encryptedData != null) {
                Arrays.fill(encryptedData, (byte) 0);
            }
        }
    }

    /**
     * Déchiffrement AES-GCM sans AAD.
     * Conservé pour les appels existants.
     */
    public static byte[] decrypt(byte[] ciphertext, SecretKey key) {
        return decryptInternal(ciphertext, key, new byte[0]);
    }

    /**
     * Déchiffrement AES-GCM avec AAD.
     */
    public static byte[] decrypt(
            byte[] ciphertext,
            SecretKey key,
            byte[] associatedData
    ) {
        if (associatedData == null) {
            throw new IllegalArgumentException(
                    "Les données associées ne peuvent pas être nulles"
            );
        }

        return decryptInternal(ciphertext, key, associatedData);
    }

    private static byte[] decryptInternal(
            byte[] ciphertext,
            SecretKey key,
            byte[] associatedData
    ) {
        if (ciphertext == null ||
                ciphertext.length <= GCM_NONCE_LENGTH_BYTES
                        + GCM_TAG_LENGTH_BYTES) {
            throw new IllegalArgumentException(
                    "Ciphertext invalide : trop court"
            );
        }

        if (key == null) {
            throw new IllegalArgumentException(
                    "La clé ne peut pas être nulle"
            );
        }

        byte[] nonce = null;
        byte[] encryptedData = null;

        try {
            nonce = Arrays.copyOfRange(
                    ciphertext,
                    0,
                    GCM_NONCE_LENGTH_BYTES
            );

            encryptedData = Arrays.copyOfRange(
                    ciphertext,
                    GCM_NONCE_LENGTH_BYTES,
                    ciphertext.length
            );

            Cipher cipher = Cipher.getInstance(ALGORITHM);

            GCMParameterSpec spec = new GCMParameterSpec(
                    GCM_TAG_LENGTH_BITS,
                    nonce
            );

            cipher.init(Cipher.DECRYPT_MODE, key, spec);

            if (associatedData.length > 0) {
                cipher.updateAAD(associatedData);
            }

            return cipher.doFinal(encryptedData);

        } catch (AEADBadTagException e) {
            throw new SecurityException(
                    "Échec de l'authentification : données corrompues, "
                            + "AAD incorrectes ou clé incorrecte",
                    e
            );
        } catch (GeneralSecurityException e) {
            throw new EncryptionException(
                    "Erreur lors du déchiffrement AES-GCM",
                    e
            );
        } finally {
            if (nonce != null) {
                Arrays.fill(nonce, (byte) 0);
            }

            if (encryptedData != null) {
                Arrays.fill(encryptedData, (byte) 0);
            }
        }
    }
}
