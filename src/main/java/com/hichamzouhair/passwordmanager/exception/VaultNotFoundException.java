
package com.hichamzouhair.passwordmanager.exception;

import java.nio.file.Path;
import java.util.Objects;

/**
 * Levée quand on tente d'ouvrir un coffre-fort qui n'existe pas.
 */
public class VaultNotFoundException extends VaultException {

    private static final long serialVersionUID = 1L;

    public VaultNotFoundException(Path path) {
        super("Coffre-fort introuvable : " +
                Objects.requireNonNull(path, "Le chemin ne peut pas être null"));
    }
}
