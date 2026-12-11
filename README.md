# Password Manager

Un gestionnaire de mots de passe sécurisé développé en Java dans le cadre d'un projet personnel orienté cybersécurité et développement logiciel.

## Présentation du projet

Password Manager est une application Java conçue pour stocker et gérer des mots de passe dans un coffre-fort numérique chiffré, protégé par un mot de passe maître.

Ce projet a pour objectif de mettre en pratique les concepts de programmation orientée objet, d'architecture logicielle et de cryptographie appliquée à la sécurité des données.

**État du projet :** En cours de développement.

## Fonctionnalités prévues

- Protection du coffre-fort par un mot de passe maître.
- Chiffrement des données avec AES-256-GCM.
- Dérivation de clé cryptographique avec PBKDF2-HMAC-SHA256.
- Génération de mots de passe aléatoires sécurisés.
- Stockage local du coffre-fort sous forme chiffrée.
- Gestion des identifiants : ajout, consultation, modification et suppression.
- Tests unitaires avec JUnit 5.

## Technologies utilisées

- **Langage :** Java
- **Gestion de projet :** Apache Maven
- **Tests :** JUnit 5
- **Cryptographie :** AES-256-GCM et PBKDF2-HMAC-SHA256
- **Outils :** Git et GitHub

## Architecture du projet

```text
src/
├── main/
│   └── java/
│       └── com/
│           └── hichamzouhair/
│               └── passwordmanager/
│                   ├── Main.java
│                   ├── model/
│                   ├── security/
│                   ├── service/
│                   ├── repository/
│                   └── ui/
└── test/
    └── java/
```

## Installation et exécution

Le projet est actuellement en cours de développement. Les instructions d'installation, de configuration et d'exécution seront ajoutées lorsque la première version fonctionnelle sera disponible.

## Objectifs pédagogiques

- Approfondir la programmation orientée objet en Java.
- Comprendre et appliquer les mécanismes de chiffrement symétrique.
- Mettre en œuvre une gestion sécurisée des clés cryptographiques.
- Concevoir une architecture logicielle modulaire.
- Appliquer les bonnes pratiques de développement et de tests.

## Auteur

**Hicham Zouhair**