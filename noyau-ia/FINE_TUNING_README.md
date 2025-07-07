# Fine-tuning IA - Bastion Zero

## 🎯 Vue d'ensemble

Ce dossier contient l'infrastructure de fine-tuning pour notre modèle de détection de menaces. Nous utilisons les données collectées par notre communauté pour affiner un modèle DistilBERT spécialement pour la détection de phishing et autres cybermenaces.

## 🏗️ Architecture

```
Données Communautaires → Fine-tuning → Modèle Spécialisé → API
     ↓                        ↓              ↓           ↓
Signalements            Entraînement    DistilBERT    Détection
Contestations           Validation      Fine-tuné     en Temps Réel
```

## 📁 Fichiers

- `train.py` - Script principal de fine-tuning
- `populate_training_data.py` - Génération de données d'entraînement
- `run_training_pipeline.py` - Pipeline automatisé complet
- `test_fine_tuned_model.py` - Tests du modèle fine-tuné
- `ml_models.py` - Intégration du modèle dans l'API

## 🚀 Utilisation Rapide

### Option 1: Pipeline Automatisé (Recommandé)

```bash
# Lancer le pipeline complet
python run_training_pipeline.py
```

### Option 2: Étapes Manuelles

```bash
# 1. Peupler la base de données avec des données d'entraînement
python populate_training_data.py

# 2. Lancer le fine-tuning
python train.py

# 3. Tester le modèle
python test_fine_tuned_model.py
```

## 📊 Données d'Entraînement

### Sources de Données
- **Signalements communautaires** : URLs malveillantes détectées
- **Contestations** : Sites légitimes signalés par erreur
- **Données de test** : URLs générées pour l'entraînement initial

### Format des Données
```json
{
  "url": "https://example.com",
  "report_type": "phishing|false_positive_report",
  "confidence": 0.85,
  "evidence_data": {
    "description": "Description de la menace",
    "detection_method": "ml_analysis|user_report",
    "additional_evidence": {...}
  }
}
```

## 🤖 Modèle Fine-tuné

### Spécifications
- **Architecture** : DistilBERT (base-uncased)
- **Tâche** : Classification binaire (Sûr/Malveillant)
- **Classes** : 0 = Sûr, 1 = Malveillant
- **Entrée** : URL + contexte textuel
- **Sortie** : Probabilité de menace

### Avantages vs Modèle Générique
| Aspect | Modèle Générique | Modèle Fine-tuné |
|--------|------------------|------------------|
| **Spécialisation** | Général (sentiment) | Cybersécurité |
| **Précision** | ~60% | ~85%+ |
| **Contexte** | Générique | Bastion Zero |
| **Adaptation** | Aucune | Continue |

## 🔄 Boucle d'Amélioration

### 1. Collecte de Données
- Les utilisateurs signalent des menaces via l'extension
- Les contestations corrigent les faux positifs
- Les données s'accumulent dans PostgreSQL

### 2. Fine-tuning Périodique
```bash
# Entraînement nocturne (cron job)
0 2 * * * cd /path/to/bastion-zero/noyau-ia && python train.py
```

### 3. Déploiement Automatique
- Le nouveau modèle est sauvegardé
- L'API charge automatiquement le modèle le plus récent
- Aucune interruption de service

## 📈 Métriques de Performance

### Métriques d'Entraînement
- **Précision** : % de prédictions correctes
- **Rappel** : % de menaces détectées
- **F1-Score** : Moyenne harmonique précision/rappel
- **Temps d'entraînement** : Durée du fine-tuning

### Métriques en Production
- **Latence** : Temps de réponse < 50ms
- **Débit** : Requêtes par seconde
- **Précision en temps réel** : Basée sur les contestations

## 🛠️ Configuration

### Variables d'Environnement
```bash
# Configuration de l'entraînement
export TRAINING_BATCH_SIZE=8
export TRAINING_EPOCHS=5
export LEARNING_RATE=2e-5
export MIN_TRAINING_SAMPLES=50
```

### Paramètres du Modèle
```python
# Dans train.py
training_args = TrainingArguments(
    output_dir='./results',
    num_train_epochs=5,
    per_device_train_batch_size=8,
    per_device_eval_batch_size=8,
    warmup_steps=500,
    weight_decay=0.01,
    logging_steps=10,
    evaluation_strategy="steps",
    eval_steps=100,
    save_steps=500,
    load_best_model_at_end=True,
    metric_for_best_model="eval_accuracy"
)
```

## 🔍 Monitoring

### Logs d'Entraînement
- `training.log` - Log détaillé de l'entraînement
- `./logs/` - Logs TensorBoard
- `./results/` - Métriques et checkpoints

### Métriques en Temps Réel
```bash
# Vérifier les performances
python test_fine_tuned_model.py

# Consulter les logs
tail -f training.log
```

## 🚨 Dépannage

### Problèmes Courants

#### 1. "Pas assez de données"
```bash
# Solution : Ajouter plus de données d'entraînement
python populate_training_data.py
```

#### 2. "Modèle fine-tuné non trouvé"
```bash
# Solution : Vérifier que l'entraînement s'est bien terminé
ls -la ./models/fine-tuned-phishing-detector/
```

#### 3. "Erreur de mémoire GPU"
```bash
# Solution : Réduire la taille du batch
export TRAINING_BATCH_SIZE=4
```

#### 4. "Précision faible"
```bash
# Solution : Améliorer la qualité des données
# - Plus de signalements
# - Meilleure annotation
# - Équilibrage des classes
```

## 🔮 Évolutions Futures

### Court Terme
- [ ] Support multi-langues
- [ ] Détection de nouveaux types de menaces
- [ ] Optimisation des performances

### Moyen Terme
- [ ] Modèles spécialisés par type de menace
- [ ] Apprentissage continu (online learning)
- [ ] Ensemble de modèles

### Long Terme
- [ ] Modèles personnalisés par utilisateur
- [ ] Détection proactive de menaces
- [ ] IA générative pour l'analyse

## 📚 Ressources

### Documentation
- [Hugging Face Transformers](https://huggingface.co/docs/transformers/)
- [DistilBERT Paper](https://arxiv.org/abs/1910.01108)
- [Fine-tuning Guide](https://huggingface.co/docs/transformers/training)

### Modèles Pré-entraînés
- [DistilBERT Base](https://huggingface.co/distilbert-base-uncased)
- [DistilBERT Sentiment](https://huggingface.co/distilbert-base-uncased-finetuned-sst-2-english)

---

**💡 Conseil** : Commencez par le pipeline automatisé, puis personnalisez selon vos besoins spécifiques. 