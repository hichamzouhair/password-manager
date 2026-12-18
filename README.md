# Password Manager

Un gestionnaire de mots de passe en Java, développé comme projet personnel dans le cadre de l'apprentissage de la cybersécurité, de la cryptographie appliquée et du développement logiciel.

**Version :** V1.0 — Version pédagogique et expérimentale.

## Présentation

Password Manager est une application Java en ligne de commande permettant de gérer des identifiants dans un coffre-fort local.

Le projet met en pratique la programmation orientée objet, l'architecture logicielle modulaire, la persistance des données et différents mécanismes cryptographiques.

## Fonctionnalités

- Création et ouverture d'un coffre-fort.
- Protection par mot de passe maître.
- Chiffrement AES-256-GCM.
- Dérivation de clés avec PBKDF2-HMAC-SHA256.
- Génération de mots de passe aléatoires.
- Ajout, affichage, recherche et suppression d'identifiants.
- Verrouillage du coffre-fort.
- Stockage local au format JSON chiffré.
- Tests automatisés avec JUnit 5.

## Technologies utilisées

| Technologie | Utilisation |
|---|---|
| Java 25 | Langage de programmation |
| Apache Maven | Gestion du projet et des dépendances |
| JUnit 5 | Tests automatisés |
| Jackson | Sérialisation JSON |
| AES-256-GCM | Chiffrement authentifié |
| PBKDF2-HMAC-SHA256 | Dérivation de clés |
| Git et GitHub | Gestion de versions |

## Architecture

```text
src/
├── main/
│   └── java/
│       └── com/hichamzouhair/passwordmanager/
│           ├── Main.java
│           ├── exception/
│           ├── model/
│           ├── repository/
│           ├── security/
│           ├── service/
│           └── ui/
└── test/
    └── java/
        └── com/hichamzouhair/passwordmanager/
            ├── model/
            ├── repository/
            ├── security/
            └── service/
```

### Responsabilités des packages

- **model :** représentation des données et des entités.
- **repository :** stockage et persistance du coffre-fort.
- **security :** chiffrement, dérivation de clés et génération de mots de passe.
- **service :** logique métier et gestion du coffre-fort.
- **exception :** exceptions personnalisées.
- **ui :** interface utilisateur en ligne de commande.

## Prérequis

- JDK 25 ou version compatible.
- Apache Maven 3.9 ou version ultérieure.
- Git (facultatif).

## Installation

Cloner le dépôt :

```bash
git clone https://github.com/hichamzouhair/password-manager.git
cd password-manager
```

## Compilation et tests

Exécuter les tests automatisés :

```bash
mvn clean verify
```

## Exécution

Ouvrir le projet dans un environnement de développement compatible avec Java, par exemple Visual Studio Code, puis exécuter la classe :

```text
src/main/java/com/hichamzouhair/passwordmanager/Main.java
```

## Sécurité — Avertissement important

**Cette V1 est exclusivement pédagogique et expérimentale. Elle ne doit pas être utilisée pour stocker de vrais mots de passe ou des informations confidentielles.**

Bien que cette version implémente AES-256-GCM et PBKDF2-HMAC-SHA256, elle présente une vulnérabilité critique dans la gestion des clés :

La valeur dérivée par PBKDF2 utilisée comme clé AES est également enregistrée dans l'en-tête du fichier coffre-fort. Une personne ayant accès au fichier peut donc récupérer directement la clé de chiffrement, sans connaître le mot de passe maître.

Par conséquent, le chiffrement actuel ne garantit pas la confidentialité des données contre une personne ayant accès au fichier du coffre-fort.

Cette version n'a pas fait l'objet d'un audit de sécurité indépendant. Une future version devra notamment corriger la séparation entre la clé de chiffrement et le vérificateur du mot de passe maître.

## Objectifs pédagogiques

- Approfondir la programmation orientée objet en Java.
- Comprendre le fonctionnement du chiffrement symétrique.
- Étudier la dérivation et la gestion des clés cryptographiques.
- Concevoir une architecture logicielle modulaire.
- Mettre en œuvre la persistance des données.
- Appliquer les bonnes pratiques de programmation et de tests.

## Auteur

**Hicham Zouhair**