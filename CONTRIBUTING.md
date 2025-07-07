# Comment Contribuer à Bastion Zero

Nous sommes ravis que vous souhaitiez contribuer à la construction d'un Internet plus sûr ! Toute contribution est la bienvenue.

## 🌟 Types de Contributions

* **Rapports de bugs :** Si vous trouvez un bug, veuillez ouvrir une "Issue" détaillée.
* **Suggestions de fonctionnalités :** Ouvrez une "Issue" pour discuter de votre idée.
* **Développement :** Forkez le projet, créez une branche pour votre fonctionnalité, et soumettez une Pull Request.
* **Documentation :** Aidez-nous à améliorer la documentation et les guides.
* **Traduction :** Aidez-nous à rendre Bastion Zero accessible dans votre langue.

## 🛠️ Standards de Code

### Python (Noyau IA)
* Suivez la norme PEP 8
* Utilisez des type hints
* Documentez vos fonctions avec des docstrings
* Tests obligatoires pour toute nouvelle fonctionnalité

### JavaScript (Extension Chrome)
* Utilisez le formatage Prettier
* Suivez les standards ES6+
* Commentaires JSDoc pour les fonctions complexes

### Commits
Suivez la convention "Conventional Commits" :
* `feat:` Nouvelle fonctionnalité
* `fix:` Correction de bug
* `docs:` Documentation
* `style:` Formatage, points-virgules manquants, etc.
* `refactor:` Refactoring du code
* `test:` Ajout ou modification de tests
* `chore:` Mise à jour des tâches de build, etc.

Exemple : `feat: add phishing detection with transformer model`

## 🔄 Processus de Pull Request

1. **Forkez le projet** et clonez votre fork localement
2. **Créez une branche** pour votre fonctionnalité : `git checkout -b feature/ma-nouvelle-fonctionnalite`
3. **Développez** votre fonctionnalité en suivant les standards de code
4. **Testez** votre code :
   ```bash
   # Tests backend
   cd noyau-ia
   pytest tests/ -v
   
   # Qualité du code
   black --check .
   isort --check-only .
   flake8 .
   mypy . --ignore-missing-imports
   ```
5. **Commitez** vos changements avec des messages clairs
6. **Poussez** vers votre fork
7. **Ouvrez une Pull Request** avec une description détaillée
8. **Attendez la revue** et répondez aux commentaires

## 🧪 Tests

Toute nouvelle fonctionnalité doit être accompagnée de tests. Nos tests couvrent :
* Tests unitaires pour les fonctions individuelles
* Tests d'intégration pour les endpoints API
* Tests de sécurité pour les nouvelles fonctionnalités

## 📚 Documentation

Si vous ajoutez une nouvelle fonctionnalité, mettez à jour :
* Le README.md si nécessaire
* La documentation technique dans `docs/`
* Les docstrings des fonctions

## 🚀 Premiers Pas

1. **Lisez** l'architecture complète dans `docs/architecture-complete.md`
2. **Explorez** le code existant pour comprendre la structure
3. **Regardez** les issues étiquetées "good first issue" ou "help wanted"
4. **Rejoignez** notre Discord pour discuter de vos idées

## 🎯 Domaines de Contribution

### Priorité Haute
* Amélioration des modèles de détection d'IA
* Optimisation des performances
* Tests de sécurité automatisés
* Documentation technique

### Priorité Moyenne
* Nouvelles extensions navigateur (Firefox, Safari)
* Applications mobiles
* Interface d'administration
* Intégrations tierces

### Priorité Basse
* Traductions
* Améliorations UI/UX
* Outils de développement

## 🤝 Code de Conduite

Nous nous engageons à maintenir un environnement accueillant et respectueux. Tout comportement inapproprié ne sera pas toléré.

## 📞 Besoin d'Aide ?

* **Discussions GitHub** : Pour les questions générales
* **Issues** : Pour les bugs et suggestions
* **Discord** : Pour les discussions en temps réel
* **Email** : contact@bastionzero.org (à venir)

## 🙏 Remerciements

Merci de contribuer à la sécurité d'Internet ! Chaque contribution, même petite, fait une différence.

---

**Ensemble, construisons un Internet plus sûr ! 🌐🛡️** 