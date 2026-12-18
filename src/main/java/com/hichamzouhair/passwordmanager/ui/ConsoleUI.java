
package com.hichamzouhair.passwordmanager.ui;

import com.hichamzouhair.passwordmanager.model.PasswordEntry;

import java.util.List;
import java.util.Objects;

/**
 * Gère l'affichage console (sorties).
 */
public final class ConsoleUI {

    private ConsoleUI() {
        throw new UnsupportedOperationException(
                "Classe utilitaire non instanciable"
        );
    }

    public static void printHeader(String title) {
        Objects.requireNonNull(title, "Le titre ne peut pas être null");

        System.out.println();
        System.out.println("========================================");
        System.out.println("  " + title);
        System.out.println("========================================");
    }

    public static void printMenu(String title, String[] options) {
        Objects.requireNonNull(options, "Les options ne peuvent pas être null");

        printHeader(title);

        for (int i = 0; i < options.length; i++) {
            System.out.println("  [" + (i + 1) + "] " + options[i]);
        }

        System.out.println("  [0] Quitter / Retour");
        System.out.println("----------------------------------------");
    }

    public static void printSuccess(String message) {
        Objects.requireNonNull(message, "Le message ne peut pas être null");
        System.out.println("[OK] " + message);
    }

    public static void printError(String message) {
        Objects.requireNonNull(message, "Le message ne peut pas être null");
        System.out.println("[ERREUR] " + message);
    }

    public static void printInfo(String message) {
        Objects.requireNonNull(message, "Le message ne peut pas être null");
        System.out.println("[INFO] " + message);
    }

    /**
     * Affiche les entrées sans révéler leurs mots de passe.
     */
    public static void printEntries(List<PasswordEntry> entries) {
        Objects.requireNonNull(
                entries,
                "La liste des entrées ne peut pas être null"
        );

        if (entries.isEmpty()) {
            printInfo("Aucun identifiant trouvé.");
            return;
        }

        System.out.println();
        System.out.println("--- Liste des identifiants ---");

        for (PasswordEntry entry : entries) {
            Objects.requireNonNull(
                    entry,
                    "Une entrée ne peut pas être null"
            );

            System.out.println("* Site : " + entry.siteName());
            System.out.println("  User : " + entry.username());
            System.out.println("  Pass : ******** (masqué)");

            if (entry.notes() != null && !entry.notes().isEmpty()) {
                System.out.println("  Notes: " + entry.notes());
            }

            System.out.println("  ID   : " + entry.id());
            System.out.println("  --------------------------------");
        }
    }
}
