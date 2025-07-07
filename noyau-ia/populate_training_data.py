#!/usr/bin/env python3
"""
Bastion Zero - Script de Population des Données d'Entraînement
Ajoute des données de test pour permettre le fine-tuning du modèle
"""

import sys
import logging
from datetime import datetime, timedelta
import random
from typing import List, Dict, Any

# Configuration du logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Import de notre module de base de données
try:
    from database import SessionLocal, ThreatReportDB, init_database
except ImportError:
    logger.error("Impossible d'importer le module database. Vérifiez que database.py existe.")
    sys.exit(1)

# Données de test pour l'entraînement
TRAINING_DATA = {
    # URLs malveillantes (phishing)
    'malicious': [
        "https://secure-login-verify-account.com/login",
        "https://paypal-secure-verification.net/update",
        "https://microsoft-account-security.com/verify",
        "https://banking-login-secure.org/confirm",
        "https://amazon-account-verification.tk/secure",
        "https://google-account-security.ga/verify",
        "https://facebook-login-secure.cf/update",
        "https://apple-id-verification.ml/confirm",
        "https://netflix-account-security.tk/verify",
        "https://ebay-secure-login.ga/update",
        "https://paypal-verification-secure.net/login",
        "https://microsoft-security-verify.com/account",
        "https://bank-account-verification.org/secure",
        "https://amazon-security-login.tk/verify",
        "https://google-verify-account.ga/secure",
        "https://facebook-security-update.cf/login",
        "https://apple-secure-verification.ml/account",
        "https://netflix-account-verify.tk/secure",
        "https://ebay-security-login.ga/confirm",
        "https://paypal-account-secure.net/verify"
    ],
    
    # URLs sûres (contestations de faux positifs)
    'safe': [
        "https://www.google.com",
        "https://github.com",
        "https://stackoverflow.com",
        "https://wikipedia.org",
        "https://reddit.com",
        "https://youtube.com",
        "https://twitter.com",
        "https://linkedin.com",
        "https://microsoft.com",
        "https://apple.com",
        "https://amazon.com",
        "https://facebook.com",
        "https://netflix.com",
        "https://spotify.com",
        "https://discord.com",
        "https://slack.com",
        "https://zoom.us",
        "https://dropbox.com",
        "https://notion.so",
        "https://figma.com",
        "https://canva.com"
    ]
}

def generate_training_reports():
    """Génère des rapports de test pour l'entraînement"""
    logger.info("Génération des données d'entraînement...")
    
    try:
        db = SessionLocal()
        
        # Vérifier si des données existent déjà
        existing_count = db.query(ThreatReportDB).count()
        if existing_count > 0:
            logger.info(f"Base de données contient déjà {existing_count} rapports")
            db.close()
            return
        
        reports_to_add = []
        
        # Ajouter des rapports malveillants
        for i, url in enumerate(TRAINING_DATA['malicious']):
            report = ThreatReportDB(
                id=f"train_mal_{i:03d}",
                url=url,
                report_type="phishing",
                confidence=random.uniform(0.7, 0.95),
                evidence_data={
                    "description": f"Signalement de phishing - URL suspecte détectée",
                    "detection_method": "ml_analysis",
                    "additional_evidence": {
                        "suspicious_keywords": ["login", "secure", "verify"],
                        "domain_age": "recent",
                        "ssl_certificate": "invalid"
                    },
                    "user_agent": f"train_user_{i}",
                    "geographic_region": random.choice(["EU", "NA", "APAC"])
                },
                status="verified",
                user_id_hash=f"train_user_{i}",
                session_token=f"train_session_{i}",
                geographic_region=random.choice(["EU", "NA", "APAC"]),
                reported_at=datetime.now() - timedelta(days=random.randint(1, 30))
            )
            reports_to_add.append(report)
        
        # Ajouter des contestations (sites sûrs)
        for i, url in enumerate(TRAINING_DATA['safe']):
            report = ThreatReportDB(
                id=f"train_safe_{i:03d}",
                url=url,
                report_type="false_positive_report",
                confidence=random.uniform(0.8, 0.95),
                evidence_data={
                    "description": f"Contestation de faux positif - Site légitime",
                    "detection_method": "user_report",
                    "additional_evidence": {
                        "domain_reputation": "excellent",
                        "ssl_certificate": "valid",
                        "company_verified": True
                    },
                    "user_agent": f"train_user_safe_{i}",
                    "geographic_region": random.choice(["EU", "NA", "APAC"])
                },
                status="contested",
                user_id_hash=f"train_user_safe_{i}",
                session_token=f"train_session_safe_{i}",
                geographic_region=random.choice(["EU", "NA", "APAC"]),
                reported_at=datetime.now() - timedelta(days=random.randint(1, 30))
            )
            reports_to_add.append(report)
        
        # Ajouter tous les rapports à la base de données
        db.add_all(reports_to_add)
        db.commit()
        
        logger.info(f"✅ {len(reports_to_add)} rapports d'entraînement ajoutés à la base de données")
        logger.info(f"   - {len(TRAINING_DATA['malicious'])} rapports malveillants")
        logger.info(f"   - {len(TRAINING_DATA['safe'])} contestations (sites sûrs)")
        
        db.close()
        
    except Exception as e:
        logger.error(f"Erreur lors de l'ajout des données d'entraînement: {e}")
        db.close()

def verify_training_data():
    """Vérifie que les données d'entraînement sont correctement ajoutées"""
    logger.info("Vérification des données d'entraînement...")
    
    try:
        db = SessionLocal()
        
        # Compter les différents types de rapports
        total_reports = db.query(ThreatReportDB).count()
        malicious_reports = db.query(ThreatReportDB).filter(
            ThreatReportDB.report_type != 'false_positive_report'
        ).count()
        safe_reports = db.query(ThreatReportDB).filter(
            ThreatReportDB.report_type == 'false_positive_report'
        ).count()
        
        logger.info(f"📊 Statistiques de la base de données:")
        logger.info(f"   - Total: {total_reports} rapports")
        logger.info(f"   - Malveillants: {malicious_reports}")
        logger.info(f"   - Sûrs (contestations): {safe_reports}")
        
        # Afficher quelques exemples
        logger.info("\n📝 Exemples de rapports:")
        sample_reports = db.query(ThreatReportDB).limit(5).all()
        for report in sample_reports:
            logger.info(f"   - {report.url} ({report.report_type}) - Confiance: {report.confidence:.2f}")
        
        db.close()
        
    except Exception as e:
        logger.error(f"Erreur lors de la vérification: {e}")
        db.close()

def main():
    """Point d'entrée principal"""
    print("🤖 Bastion Zero - Population des Données d'Entraînement")
    print("=" * 60)
    
    # Initialiser la base de données
    try:
        init_database()
        logger.info("Base de données initialisée")
    except Exception as e:
        logger.error(f"Erreur d'initialisation de la base de données: {e}")
        return
    
    # Générer les données d'entraînement
    generate_training_reports()
    
    # Vérifier les données
    verify_training_data()
    
    print("\n✅ Données d'entraînement prêtes!")
    print("🚀 Vous pouvez maintenant lancer le fine-tuning avec:")
    print("   python train.py")

if __name__ == "__main__":
    main() 