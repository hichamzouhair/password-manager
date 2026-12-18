package com.hichamzouhair.passwordmanager.exception;

/**
 * Levée quand le mot de passe maître ne respecte pas les critères de force.
 */
public class WeakPasswordException extends VaultException {

    public WeakPasswordException(String message) {
        super(message);
    }
}