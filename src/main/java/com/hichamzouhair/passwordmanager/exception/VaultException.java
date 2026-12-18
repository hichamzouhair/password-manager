
package com.hichamzouhair.passwordmanager.exception;

/**
 * Exception de base pour toutes les erreurs liées au coffre-fort.
 */
public class VaultException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public VaultException(String message) {
        super(message);
    }

    public VaultException(String message, Throwable cause) {
        super(message, cause);
    }
}
