#!/usr/bin/env python3
"""
Bastion Zero - Script de démarrage du Noyau IA
Lance l'API FastAPI avec la configuration appropriée
"""

import sys
import os
import logging
import logging.config
import asyncio
from pathlib import Path

# Ajouter le répertoire courant au path Python
sys.path.insert(0, str(Path(__file__).parent))

import uvicorn
from config import settings, validate_config, get_logging_config
from ml_models import initialize_models

def setup_logging():
    """Configure le système de logging"""
    try:
        # Créer le répertoire de logs s'il n'existe pas
        os.makedirs("logs", exist_ok=True)
        
        # Configuration du logging
        logging_config = get_logging_config()
        logging.config.dictConfig(logging_config)
        
        logger = logging.getLogger(__name__)
        logger.info("Système de logging configuré")
        
    except Exception as e:
        print(f"Erreur lors de la configuration du logging: {e}")
        # Configuration de base en cas d'erreur
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
        )

def check_dependencies():
    """Vérifie que toutes les dépendances sont installées"""
    required_packages = [
        'fastapi', 'uvicorn', 'pydantic', 'numpy', 'scikit-learn'
    ]
    
    missing_packages = []
    
    for package in required_packages:
        try:
            __import__(package)
        except ImportError:
            missing_packages.append(package)
    
    if missing_packages:
        print(f"Packages manquants: {', '.join(missing_packages)}")
        print("Installez-les avec: pip install -r requirements.txt")
        return False
    
    return True

def initialize_application():
    """Initialise l'application"""
    logger = logging.getLogger(__name__)
    
    try:
        # Valider la configuration
        validate_config()
        logger.info("Configuration validée")
        
        # Initialiser les modèles ML
        initialize_models()
        logger.info("Modèles ML initialisés")
        
        # Initialiser la base de données
        try:
            import database
            database.init_database()
            if database.test_connection():
                logger.info("Base de données initialisée et connexion vérifiée")
            else:
                logger.warning("Base de données initialisée mais connexion échouée - mode dégradé")
        except Exception as e:
            logger.warning(f"Base de données non disponible: {e} - mode dégradé")
        
        # Créer les répertoires nécessaires
        os.makedirs(settings.model_path, exist_ok=True)
        os.makedirs("data", exist_ok=True)
        
        logger.info("Application initialisée avec succès")
        return True
        
    except Exception as e:
        logger.error(f"Erreur lors de l'initialisation: {e}")
        return False

def start_server():
    """Démarre le serveur FastAPI"""
    logger = logging.getLogger(__name__)
    
    try:
        logger.info(f"Démarrage de {settings.app_name} v{settings.app_version}")
        logger.info(f"Serveur: {settings.host}:{settings.port}")
        logger.info(f"Mode debug: {settings.debug}")
        
        # Configuration d'Uvicorn
        uvicorn_config = {
            "app": "main:app",
            "host": settings.host,
            "port": settings.port,
            "reload": settings.debug,
            "log_level": settings.log_level.lower(),
            "access_log": True,
            "use_colors": True,
        }
        
        # Démarrer le serveur
        uvicorn.run(**uvicorn_config)
        
    except KeyboardInterrupt:
        logger.info("Arrêt du serveur demandé par l'utilisateur")
    except Exception as e:
        logger.error(f"Erreur lors du démarrage du serveur: {e}")
        sys.exit(1)

def main():
    """Fonction principale"""
    print("=" * 60)
    print("🛡️  Bastion Zero - Noyau d'Analyse IA")
    print("   Système immunitaire numérique collaboratif")
    print("=" * 60)
    
    # Configuration du logging
    setup_logging()
    logger = logging.getLogger(__name__)
    
    # Vérifier les dépendances
    if not check_dependencies():
        sys.exit(1)
    
    # Initialiser l'application
    if not initialize_application():
        sys.exit(1)
    
    # Démarrer le serveur
    start_server()

if __name__ == "__main__":
    main()

