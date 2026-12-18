
package com.hichamzouhair.passwordmanager.ui;

import java.io.Console;
import java.util.Objects;
import java.util.Scanner;

/**
 * Gère les entrées utilisateur.
 * Masque les mots de passe lorsque l'environnement le permet.
 */
public final class InputHandler implements AutoCloseable {

    private final Scanner scanner;
    private boolean closed;

    public InputHandler() {
        this.scanner = new Scanner(System.in);
    }

    /**
     * Lit une ligne saisie par l'utilisateur.
     */
    public String readLine(String prompt) {
        ensureOpen();

        System.out.print(Objects.requireNonNull(prompt));

        if (!scanner.hasNextLine()) {
            throw new IllegalStateException(
                    "Aucune entrée disponible (fin du flux standard)"
            );
        }

        return scanner.nextLine().trim();
    }

    /**
     * Lit un entier valide.
     */
    public int readInt(String prompt) {
        while (true) {
            String input = readLine(prompt);

            try {
                return Integer.parseInt(input);
            } catch (NumberFormatException e) {
                System.out.println(
                        "[ATTENTION] Veuillez entrer un nombre valide."
                );
            }
        }
    }

    /**
     * Lit un mot de passe sans l'afficher lorsque possible.
     */
    public char[] readPassword(String prompt) {
        ensureOpen();
        Objects.requireNonNull(prompt, "Le prompt ne peut pas être null");

        Console console = System.console();

        if (console != null) {
            char[] password = console.readPassword("%s", prompt);

            if (password == null) {
                throw new IllegalStateException(
                        "Impossible de lire le mot de passe"
                );
            }

            return password;
        }

        System.out.println(
                "[ATTENTION] Mode dégradé : le mot de passe sera visible à l'écran."
        );

        System.out.print(prompt);

        if (!scanner.hasNextLine()) {
            throw new IllegalStateException(
                    "Aucune entrée disponible pour le mot de passe"
            );
        }

        return scanner.nextLine().toCharArray();
    }

    /**
     * Vérifie que le gestionnaire est toujours utilisable.
     */
    private void ensureOpen() {
        if (closed) {
            throw new IllegalStateException(
                    "InputHandler est déjà fermé"
            );
        }
    }

    /**
     * Empêche de fermer System.in.
     */
    @Override
    public void close() {
        closed = true;
    }
}
