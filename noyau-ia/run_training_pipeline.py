#!/usr/bin/env python3
"""
Bastion Zero - Pipeline Complet de Fine-tuning
Automatise tout le processus : données → entraînement → test → déploiement
"""

import os
import sys
import subprocess
import logging
import time
from datetime import datetime

# Configuration du logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def run_command(command: str, description: str) -> bool:
    """Exécute une commande et retourne True si succès"""
    logger.info(f"🔄 {description}...")
    logger.info(f"   Commande: {command}")
    
    try:
        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            cwd=os.path.dirname(os.path.abspath(__file__))
        )
        
        if result.returncode == 0:
            logger.info(f"✅ {description} - Succès")
            if result.stdout:
                logger.info(f"   Sortie: {result.stdout.strip()}")
            return True
        else:
            logger.error(f"❌ {description} - Échec")
            logger.error(f"   Erreur: {result.stderr.strip()}")
            return False
            
    except Exception as e:
        logger.error(f"❌ {description} - Exception: {e}")
        return False

def check_prerequisites() -> bool:
    """Vérifie que tous les prérequis sont installés"""
    logger.info("🔍 Vérification des prérequis...")
    
    required_packages = [
        "torch",
        "transformers",
        "scikit-learn",
        "pandas",
        "numpy"
    ]
    
    missing_packages = []
    
    for package in required_packages:
        try:
            __import__(package)
            logger.info(f"   ✅ {package}")
        except ImportError:
            missing_packages.append(package)
            logger.error(f"   ❌ {package} - Manquant")
    
    if missing_packages:
        logger.error(f"❌ Packages manquants: {', '.join(missing_packages)}")
        logger.info("💡 Installez-les avec: pip install " + " ".join(missing_packages))
        return False
    
    logger.info("✅ Tous les prérequis sont installés")
    return True

def create_directories():
    """Crée les dossiers nécessaires"""
    logger.info("📁 Création des dossiers...")
    
    directories = [
        "./models",
        "./results", 
        "./logs",
        "./models/fine-tuned-phishing-detector"
    ]
    
    for directory in directories:
        os.makedirs(directory, exist_ok=True)
        logger.info(f"   ✅ {directory}")

def run_training_pipeline():
    """Exécute le pipeline complet de fine-tuning"""
    logger.info("🚀 Démarrage du pipeline de fine-tuning Bastion Zero")
    logger.info("=" * 60)
    
    start_time = time.time()
    
    # Étape 1: Vérification des prérequis
    if not check_prerequisites():
        logger.error("❌ Prérequis non satisfaits. Arrêt du pipeline.")
        return False
    
    # Étape 2: Création des dossiers
    create_directories()
    
    # Étape 3: Population des données d'entraînement
    if not run_command(
        "python populate_training_data.py",
        "Population des données d'entraînement"
    ):
        logger.error("❌ Échec de la population des données")
        return False
    
    # Étape 4: Fine-tuning du modèle
    if not run_command(
        "python train.py",
        "Fine-tuning du modèle DistilBERT"
    ):
        logger.error("❌ Échec du fine-tuning")
        return False
    
    # Étape 5: Test du modèle
    if not run_command(
        "python -c \"from ml_models import PhishingDetector; detector = PhishingDetector(); print('Modèle chargé:', detector.is_fine_tuned)\"",
        "Test du modèle fine-tuné"
    ):
        logger.error("❌ Échec du test du modèle")
        return False
    
    # Calcul du temps total
    total_time = time.time() - start_time
    logger.info(f"⏱️  Temps total: {total_time:.2f} secondes")
    
    return True

def generate_report():
    """Génère un rapport de l'entraînement"""
    logger.info("📊 Génération du rapport...")
    
    report = f"""
# Rapport de Fine-tuning - Bastion Zero
Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

## Résumé
- ✅ Pipeline de fine-tuning exécuté avec succès
- 🤖 Modèle DistilBERT fine-tuné pour la détection de phishing
- 📊 Données d'entraînement: URLs malveillantes + contestations
- 🎯 Modèle spécialisé pour Bastion Zero

## Fichiers générés
- `./models/fine-tuned-phishing-detector/` - Modèle entraîné
- `./results/` - Résultats d'entraînement
- `./logs/` - Logs d'entraînement
- `training.log` - Log détaillé

## Prochaines étapes
1. Redémarrer le serveur pour utiliser le nouveau modèle
2. Tester avec de vraies URLs
3. Surveiller les performances
4. Ré-entraîner périodiquement avec de nouvelles données

## Utilisation
Le modèle fine-tuné sera automatiquement chargé par l'API.
Vérifiez les logs pour confirmer: "✅ Modèle fine-tuné chargé avec succès"
"""
    
    with open("training_report.md", "w", encoding="utf-8") as f:
        f.write(report)
    
    logger.info("📄 Rapport généré: training_report.md")

def main():
    """Point d'entrée principal"""
    print("🤖 Bastion Zero - Pipeline de Fine-tuning IA")
    print("=" * 60)
    
    success = run_training_pipeline()
    
    if success:
        generate_report()
        print("\n🎉 PIPELINE TERMINÉ AVEC SUCCÈS!")
        print("=" * 60)
        print("✅ Modèle fine-tuné prêt à l'emploi")
        print("🔄 Redémarrez le serveur pour l'utiliser:")
        print("   docker-compose up --build")
        print("\n📊 Consultez training_report.md pour plus de détails")
    else:
        print("\n❌ PIPELINE ÉCHOUÉ")
        print("=" * 60)
        print("🔍 Consultez les logs pour identifier le problème")
        print("💡 Vérifiez que tous les prérequis sont installés")

if __name__ == "__main__":
    main() 