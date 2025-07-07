# Bastion Zero - Pipeline CI/CD

Ce dossier contient les workflows GitHub Actions pour l'intégration continue et le déploiement automatique du projet Bastion Zero.

## Workflows disponibles

### 1. CI Pipeline (`ci.yml`)

Le pipeline d'intégration continue qui s'exécute à chaque push et pull request.

**Déclencheurs :**
- Push sur les branches `main` ou `master`
- Pull request vers les branches `main` ou `master`

**Tâches exécutées :**

#### Test Backend
- Installation de Python 3.11
- Installation des dépendances avec cache
- Exécution des tests pytest avec couverture de code
- Upload des résultats de couverture vers Codecov

#### Test Extension
- Installation de Node.js 18
- Installation des dépendances de l'extension
- Exécution des tests de l'extension Chrome

#### Qualité du Code
- Vérification du formatage avec Black
- Vérification de l'ordre des imports avec isort
- Analyse statique avec flake8
- Vérification des types avec mypy

#### Test Docker
- Construction de l'image Docker
- Test de l'import du module principal

## Utilisation

### Développement local

Avant de pousser du code, il est recommandé de tester localement :

```bash
# Dans le dossier noyau-ia/
pip install pytest pytest-cov black isort flake8 mypy
pytest tests/ -v --cov=.
black --check .
isort --check-only .
flake8 .
mypy . --ignore-missing-imports
```

### Monitoring

1. Allez sur votre dépôt GitHub
2. Cliquez sur l'onglet "Actions"
3. Suivez l'exécution du workflow "Bastion Zero - CI Pipeline"

### Statuts

- ✅ **Vert** : Tous les tests passent, le code est de qualité
- ❌ **Rouge** : Au moins un test échoue, correction nécessaire
- 🟡 **Jaune** : Workflow en cours d'exécution

## Configuration

### Seuils de qualité

- **Couverture de code** : Minimum 70%
- **Longueur de ligne** : Maximum 127 caractères
- **Complexité cyclomatique** : Maximum 10

### Cache

Les dépendances pip sont mises en cache pour accélérer les builds. Le cache est invalidé automatiquement quand `requirements.txt` change.

## Dépannage

### Tests qui échouent

1. Vérifiez les logs dans l'onglet Actions
2. Reproduisez l'erreur localement
3. Corrigez le problème
4. Poussez la correction

### Problèmes de cache

Si le cache pose problème, vous pouvez le forcer à se reconstruire en modifiant légèrement `requirements.txt`.

## Évolution

Ce pipeline peut être étendu avec :

- Tests de performance
- Tests de sécurité automatisés
- Déploiement automatique
- Notifications Slack/Discord
- Tests de compatibilité navigateur 