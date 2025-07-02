# Bastion Zero - Extension Chrome

## Description

L'extension Chrome Bastion Zero fait partie du système immunitaire numérique collaboratif qui protège les utilisateurs contre les cybermenaces en temps réel. Cette extension agit comme un capteur de première ligne, analysant les pages web visitées et communiquant avec le réseau global pour détecter et bloquer les menaces.

## Fonctionnalités

### Protection en Temps Réel
- **Analyse automatique des URLs** : Vérification de chaque page visitée contre la base de données des menaces
- **Détection locale** : Analyse des éléments suspects directement dans le navigateur
- **Blocage automatique** : Protection immédiate contre les sites dangereux identifiés

### Détection Avancée
- **Phishing** : Détection des tentatives d'hameçonnage et d'usurpation d'identité
- **Malware** : Identification des sites distribuant des logiciels malveillants
- **Formulaires suspects** : Analyse des champs de saisie sensibles
- **Scripts malveillants** : Détection de code JavaScript suspect

### Interface Utilisateur
- **Popup informatif** : État de protection et détails des menaces en temps réel
- **Indicateurs visuels** : Icônes et badges indiquant le niveau de sécurité
- **Contrôles utilisateur** : Activation/désactivation des fonctionnalités de protection
- **Signalement communautaire** : Possibilité de signaler de nouvelles menaces

### Confidentialité et Anonymat
- **Données anonymisées** : Aucune information personnelle n'est transmise
- **Hachage cryptographique** : Protection de l'identité utilisateur
- **Stockage local** : Cache des menaces pour réduire les requêtes réseau

## Installation

### Depuis le Chrome Web Store (Recommandé)
1. Visitez le Chrome Web Store
2. Recherchez "Bastion Zero"
3. Cliquez sur "Ajouter à Chrome"
4. Confirmez l'installation

### Installation Manuelle (Développement)
1. Téléchargez ou clonez ce repository
2. Ouvrez Chrome et allez dans `chrome://extensions/`
3. Activez le "Mode développeur" en haut à droite
4. Cliquez sur "Charger l'extension non empaquetée"
5. Sélectionnez le dossier `client-sentinelle`

## Configuration

### Paramètres de Base
- **Protection active** : Active/désactive la protection globale
- **Blocage automatique** : Bloque automatiquement les sites dangereux
- **Notifications** : Affiche les alertes de sécurité
- **Niveau de protection** : Standard, Élevé, ou Personnalisé

### Paramètres Avancés
- **Partage de données** : Contribution aux données communautaires
- **Cache local** : Gestion du stockage des signatures de menaces
- **Fréquence de synchronisation** : Mise à jour des bases de données

## Utilisation

### Interface Popup
Cliquez sur l'icône Bastion Zero dans la barre d'outils pour accéder à :
- **État de protection** de la page actuelle
- **Détails des menaces** détectées
- **Statistiques communautaires** en temps réel
- **Contrôles de protection** rapides

### Signalement de Menaces
1. Cliquez sur "Signaler cette page" dans le popup
2. Sélectionnez le type de menace
3. Ajoutez une description (optionnel)
4. Soumettez le signalement

### Gestion des Faux Positifs
Si un site légitime est bloqué par erreur :
1. Cliquez sur "Signaler erreur" sur la page de blocage
2. Fournissez des détails sur pourquoi le site est légitime
3. Le signalement sera examiné par la communauté

## Architecture Technique

### Composants Principaux
- **background.js** : Service worker gérant la logique de protection
- **content.js** : Script d'analyse injecté dans les pages web
- **popup.html/js/css** : Interface utilisateur de l'extension
- **blocked.html** : Page de blocage des menaces

### Communication
- **API REST** : Communication avec le serveur Bastion Zero
- **Messages Chrome** : Communication entre composants de l'extension
- **Stockage Chrome** : Persistance des paramètres et cache

### Sécurité
- **Manifest V3** : Utilisation de la dernière version sécurisée
- **CSP strict** : Politique de sécurité du contenu restrictive
- **Permissions minimales** : Accès limité aux fonctionnalités nécessaires

## Développement

### Prérequis
- Chrome 88+ ou navigateur compatible
- Connaissances en JavaScript ES6+
- Familiarité avec les APIs Chrome Extensions

### Structure du Projet
```
client-sentinelle/
├── manifest.json          # Configuration de l'extension
├── background.js          # Service worker principal
├── content.js            # Script d'analyse des pages
├── popup.html            # Interface utilisateur
├── popup.js              # Logique de l'interface
├── popup.css             # Styles de l'interface
├── blocked.html          # Page de blocage
├── options.html          # Page de paramètres
├── icons/                # Icônes de l'extension
└── README.md            # Documentation
```

### Tests
```bash
# Charger l'extension en mode développement
# Tester sur des sites de test de phishing
# Vérifier les performances et la mémoire
# Valider la compatibilité multi-navigateurs
```

### Contribution
1. Fork le repository
2. Créez une branche pour votre fonctionnalité
3. Implémentez vos modifications
4. Testez thoroughly
5. Soumettez une pull request

## Compatibilité

### Navigateurs Supportés
- **Chrome** 88+ (recommandé)
- **Edge** 88+ (Chromium)
- **Opera** 74+
- **Brave** 1.20+

### Systèmes d'Exploitation
- Windows 10/11
- macOS 10.14+
- Linux (distributions principales)
- Chrome OS

## Confidentialité

### Données Collectées
- **URLs visitées** (hachées et anonymisées)
- **Signatures de menaces** détectées
- **Statistiques d'utilisation** agrégées
- **Signalements de menaces** (anonymes)

### Données NON Collectées
- Informations personnelles identifiables
- Historique de navigation complet
- Contenu des pages visitées
- Données de formulaires

### Stockage des Données
- **Local** : Cache temporaire des signatures
- **Serveur** : Données anonymisées uniquement
- **Rétention** : 90 jours maximum

## Support

### Documentation
- [Guide utilisateur complet](https://help.bastionzero.org)
- [FAQ](https://help.bastionzero.org/faq)
- [Tutoriels vidéo](https://help.bastionzero.org/videos)

### Contact
- **Email** : support@bastionzero.org
- **Forum** : https://community.bastionzero.org
- **GitHub Issues** : https://github.com/bastionzero/client-extension

## Licence

Ce projet est sous licence MIT. Voir le fichier [LICENSE](LICENSE) pour plus de détails.

## Remerciements

Merci à la communauté Bastion Zero pour ses contributions continues à la sécurité numérique mondiale. Ensemble, nous créons un Internet plus sûr pour tous.

---

**Bastion Zero** - Système immunitaire numérique collaboratif  
Version 1.0.0 | Juillet 2025

