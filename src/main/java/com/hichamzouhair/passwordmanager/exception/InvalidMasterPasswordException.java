
package com.hichamzouhair.passwordmanager.exception;

/**
 * Levée quand le mot de passe maître fourni est incorrect.
 */
public class InvalidMasterPasswordException extends VaultException {

    private static final long serialVersionUID = 1L;

    public InvalidMasterPasswordException() {
        super("Mot de passe maître incorrect");
    }

    public InvalidMasterPasswordException(String message) {
        super(message);
    }
}
