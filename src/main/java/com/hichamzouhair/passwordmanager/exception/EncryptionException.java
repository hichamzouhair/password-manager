package com.hichamzouhair.passwordmanager.exception;

/**
 * Levée quand une opération de chiffrement/déchiffrement échoue.
 */
public class EncryptionException extends VaultException {

    public EncryptionException(String message) {
        super(message);
    }

    public EncryptionException(String message, Throwable cause) {
        super(message, cause);
    }
}