package com.hichamzouhair.passwordmanager;

import com.hichamzouhair.passwordmanager.ui.MenuController;

/**
 * Point d'entrée de l'application Password Manager.
 */
public class Main {
    public static void main(String[] args) {
        MenuController controller = new MenuController();
        controller.start();
    }
}