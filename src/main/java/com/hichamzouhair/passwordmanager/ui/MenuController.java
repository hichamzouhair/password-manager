
package com.hichamzouhair.passwordmanager.ui;

import com.hichamzouhair.passwordmanager.model.PasswordEntry;
import com.hichamzouhair.passwordmanager.service.PasswordService;
import com.hichamzouhair.passwordmanager.service.VaultService;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

public class MenuController {

    private final InputHandler inputHandler;
    private final VaultService vaultService;
    private final PasswordService passwordService;

    public MenuController() {
        this.inputHandler = new InputHandler();
        this.vaultService = new VaultService();
        this.passwordService = new PasswordService(vaultService);
    }

    public void start() {
        ConsoleUI.printHeader("PASSWORD MANAGER");

        while (true) {
            try {
                if (vaultService.isLocked()) {
                    showVaultMenu();
                } else {
                    enterMainMenu();
                }
            } catch (RuntimeException e) {
                ConsoleUI.printError(
                        e.getMessage() != null
                                ? e.getMessage()
                                : "Une erreur est survenue."
                );
            }
        }
    }

    private void showVaultMenu() {
        ConsoleUI.printMenu(
                "GESTION DU COFFRE-FORT",
                new String[]{
                        "Créer un nouveau coffre-fort",
                        "Ouvrir un coffre-fort existant"
                }
        );

        int choice = inputHandler.readInt("Votre choix : ");

        switch (choice) {
            case 1 -> createVaultFlow();
            case 2 -> openVaultFlow();
            case 0 -> exitApplication();
            default -> ConsoleUI.printError("Choix invalide.");
        }
    }

    private void createVaultFlow() {
        String pathInput = inputHandler.readLine(
                "Chemin du nouveau coffre-fort : "
        );

        char[] masterPassword = inputHandler.readPassword(
                "Mot de passe maître : "
        );

        char[] confirmation = inputHandler.readPassword(
                "Confirmer le mot de passe maître : "
        );

        try {
            if (!Arrays.equals(masterPassword, confirmation)) {
                ConsoleUI.printError(
                        "Les mots de passe ne correspondent pas."
                );
                return;
            }

            vaultService.createVault(
                    masterPassword,
                    Path.of(pathInput)
            );

            ConsoleUI.printSuccess(
                    "Coffre-fort créé avec succès."
            );

        } finally {
            Arrays.fill(masterPassword, '\0');
            Arrays.fill(confirmation, '\0');
        }
    }

    private void openVaultFlow() {
        String pathInput = inputHandler.readLine(
                "Chemin du coffre-fort : "
        );

        char[] masterPassword = inputHandler.readPassword(
                "Mot de passe maître : "
        );

        try {
            vaultService.openVault(
                    masterPassword,
                    Path.of(pathInput)
            );

            ConsoleUI.printSuccess(
                    "Coffre-fort ouvert avec succès."
            );

        } finally {
            Arrays.fill(masterPassword, '\0');
        }
    }

    private void enterMainMenu() {
        boolean running = true;

        while (running && !vaultService.isLocked()) {
            ConsoleUI.printMenu(
                    "MENU PRINCIPAL",
                    new String[]{
                            "Afficher tous les identifiants",
                            "Ajouter un identifiant",
                            "Rechercher un identifiant",
                            "Générer un mot de passe",
                            "Supprimer un identifiant",
                            "Verrouiller le coffre-fort"
                    }
            );

            int choice = inputHandler.readInt("Votre choix : ");

            switch (choice) {
                case 1 -> displayEntriesFlow();
                case 2 -> addEntryFlow();
                case 3 -> searchEntryFlow();
                case 4 -> generatePasswordFlow();
                case 5 -> removeEntryFlow();

                case 6 -> {
                    vaultService.lock();
                    ConsoleUI.printSuccess(
                            "Coffre-fort verrouillé."
                    );
                    running = false;
                }

                case 0 -> {
                    vaultService.lock();
                    ConsoleUI.printInfo(
                            "Coffre-fort verrouillé."
                    );
                    running = false;
                }

                default -> ConsoleUI.printError("Choix invalide.");
            }
        }
    }

    private void displayEntriesFlow() {
        List<PasswordEntry> entries =
                passwordService.getAllEntries();

        ConsoleUI.printEntries(entries);
    }

    private void addEntryFlow() {
        String siteName = inputHandler.readLine("Site web : ");

        String username = inputHandler.readLine(
                "Nom d'utilisateur : "
        );

        char[] password = inputHandler.readPassword(
                "Mot de passe : "
        );

        String notes = inputHandler.readLine(
                "Notes (facultatif) : "
        );

        try {
            passwordService.addEntry(
                    siteName,
                    username,
                    password,
                    notes
            );

            ConsoleUI.printSuccess(
                    "Identifiant ajouté avec succès."
            );

        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private void searchEntryFlow() {
        String query = inputHandler.readLine(
                "Terme de recherche : "
        );

        List<PasswordEntry> results =
                passwordService.search(query);

        ConsoleUI.printEntries(results);
    }

    private void generatePasswordFlow() {
        int length = inputHandler.readInt(
                "Longueur du mot de passe : "
        );

        boolean upper = readYesNo(
                "Inclure les majuscules ? (O/N) : "
        );

        boolean lower = readYesNo(
                "Inclure les minuscules ? (O/N) : "
        );

        boolean digits = readYesNo(
                "Inclure les chiffres ? (O/N) : "
        );

        boolean special = readYesNo(
                "Inclure les caractères spéciaux ? (O/N) : "
        );

        char[] password = passwordService.generatePassword(
                length,
                upper,
                lower,
                digits,
                special
        );

        try {
            ConsoleUI.printHeader("MOT DE PASSE GÉNÉRÉ");
            System.out.println(password);
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private void removeEntryFlow() {
        List<PasswordEntry> entries =
                passwordService.getAllEntries();

        if (entries.isEmpty()) {
            ConsoleUI.printInfo(
                    "Aucun identifiant à supprimer."
            );
            return;
        }

        ConsoleUI.printEntries(entries);

        String idInput = inputHandler.readLine(
                "UUID de l'identifiant à supprimer : "
        );

        UUID id;

        try {
            id = UUID.fromString(idInput);
        } catch (IllegalArgumentException e) {
            ConsoleUI.printError("UUID invalide.");
            return;
        }

        boolean exists = passwordService.getAllEntries()
                .stream()
                .anyMatch(entry -> entry.id().equals(id));

        if (!exists) {
            ConsoleUI.printError(
                    "Identifiant introuvable."
            );
            return;
        }

        String confirmation = inputHandler.readLine(
                "Confirmer la suppression ? (Y/N) : "
        );

        if (!confirmation.equalsIgnoreCase("Y")) {
            ConsoleUI.printInfo(
                    "Suppression annulée."
            );
            return;
        }

        boolean deleted = passwordService.removeEntry(id);

        if (deleted) {
            ConsoleUI.printSuccess(
                    "Identifiant supprimé avec succès."
            );
        } else {
            ConsoleUI.printError(
                    "Impossible de supprimer l'identifiant."
            );
        }
    }

    private boolean readYesNo(String prompt) {
        while (true) {
            String answer = inputHandler.readLine(prompt);

            if (answer.equalsIgnoreCase("O")
                    || answer.equalsIgnoreCase("Y")) {
                return true;
            }

            if (answer.equalsIgnoreCase("N")) {
                return false;
            }

            ConsoleUI.printError(
                    "Veuillez répondre par O/Y ou N."
            );
        }
    }

    private void exitApplication() {
        if (!vaultService.isLocked()) {
            vaultService.lock();
        }

        inputHandler.close();

        ConsoleUI.printInfo("Au revoir.");
        System.exit(0);
    }
}
