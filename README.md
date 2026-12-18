# Gestionnaire de mots de passe

L'application permet de gérer des identifiants dans un coffre-fort local, protégé par un mot de passe maître. Elle met en pratique plusieurs notions de programmation orientée objet, de conception logicielle, de chiffrement et de tests automatisés.

Ce projet constitue une démarche d'apprentissage et d'expérimentation. Il ne s'agit pas d'un produit destiné à une utilisation en production.

## Fonctionnalités

- Création et ouverture d'un coffre-fort.
- Protection par mot de passe maître.
- Ajout et gestion d'identifiants.
- Consultation, recherche et suppression d'entrées.
- Génération de mots de passe aléatoires.
- Verrouillage du coffre-fort.
- Stockage local des données au format JSON chiffré.
- Tests automatisés des principales fonctionnalités.

## Technologies et mécanismes utilisés

| Technologie        | Utilisation                           |
| ------------------ | ------------------------------------- |
| Java 25            | Développement de l'application        |
| Apache Maven       | Gestion du projet et des dépendances |
| JUnit 5            | Tests automatisés                    |
| Jackson            | Sérialisation et désérialisation JSON |
| AES-256-GCM        | Chiffrement authentifié               |
| PBKDF2-HMAC-SHA256 | Dérivation de clés cryptographiques   |

## Architecture du projet

Le projet adopte une architecture organisée en plusieurs packages afin de séparer les responsabilités :

- **model :** représentation des données et des entités.
- **repository :** stockage et persistance du coffre-fort.
- **security :** mécanismes cryptographiques et génération de mots de passe.
- **service :** logique métier et gestion du coffre-fort.
- **exception :** gestion des exceptions personnalisées.
- **ui :** interface utilisateur en ligne de commande.

## Structure du projet

```text
password-manager/
│
├── src/
│   ├── main/
│   │   └── java/
│   │       └── com/hichamzouhair/passwordmanager/
│   │           ├── Main.java
│   │           │
│   │           ├── exception/
│   │           │   ├── EncryptionException.java
│   │           │   ├── InvalidMasterPasswordException.java
│   │           │   ├── VaultException.java
│   │           │   ├── VaultNotFoundException.java
│   │           │   └── WeakPasswordException.java
│   │           │
│   │           ├── model/
│   │           │   ├── PasswordEntry.java
│   │           │   ├── Vault.java
│   │           │   └── VaultMetadata.java
│   │           │
│   │           ├── repository/
│   │           │   ├── FileVaultRepository.java
│   │           │   ├── VaultRepository.java
│   │           │   └── VaultSerializer.java
│   │           │
│   │           ├── security/
│   │           │   ├── EncryptionService.java
│   │           │   ├── KeyDerivationService.java
│   │           │   ├── PasswordGenerator.java
│   │           │   └── SecureRandomProvider.java
│   │           │
│   │           ├── service/
│   │           │   ├── MasterPasswordService.java
│   │           │   ├── PasswordService.java
│   │           │   └── VaultService.java
│   │           │
│   │           └── ui/
│   │               ├── ConsoleUI.java
│   │               ├── InputHandler.java
│   │               └── MenuController.java
│   │
│   └── test/
│       └── java/
│           └── com/hichamzouhair/passwordmanager/
│               ├── model/
│               │   ├── PasswordEntryTest.java
│               │   ├── VaultMetadataTest.java
│               │   └── VaultTest.java
│               │
│               ├── repository/
│               │   ├── FileVaultRepositoryTest.java
│               │   └── VaultSerializerTest.java
│               │
│               ├── security/
│               │   ├── EncryptionServiceTest.java
│               │   ├── KeyDerivationServiceTest.java
│               │   ├── PasswordGeneratorTest.java
│               │   └── SecureRandomProviderTest.java
│               │
│               └── service/
│                   ├── MasterPasswordServiceTest.java
│                   ├── PasswordServiceTest.java
│                   └── VaultServiceTest.java
│
├── .gitignore
├── pom.xml
└── README.md
```

## Installation et exécution

### Prérequis

- JDK 25 ou version compatible.
- Apache Maven 3.9 ou version ultérieure.
- Git.

### Cloner le dépôt

```bash
git clone https://github.com/hichamzouhair/password-manager.git
cd password-manager
```

### Compiler et exécuter les tests

```bash
mvn clean verify
```

### Lancer l'application

Ouvrir le projet dans un environnement de développement compatible avec Java, puis exécuter la classe principale :

`src/main/java/com/hichamzouhair/passwordmanager/Main.java`

## Tests

Le projet intègre 12 classes de tests automatisés avec JUnit 5, organisées selon les packages de l'application. Elles couvrent notamment les modèles, la persistance, les mécanismes cryptographiques et les services métier.

## Auteur

**Hicham Zouhair**
