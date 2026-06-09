#!/usr/bin/env python3
"""
Module de base de données pour Bastion Zero
Gestion des modèles SQLAlchemy et connexions
"""

import logging
import os
from datetime import datetime

from sqlalchemy import JSON, Boolean, Column, DateTime, Float, Index, Integer, String, Text, create_engine, text
from sqlalchemy.orm import Session, declarative_base, sessionmaker
from sqlalchemy.sql import func

# Configuration du logging
logger = logging.getLogger(__name__)

# Configuration de la base de données
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./bastion_zero.db")

# Création du moteur de base de données
engine = create_engine(
    DATABASE_URL, echo=False, pool_pre_ping=True, pool_recycle=300  # Mettre à True pour voir les requêtes SQL
)

# Création de la session
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Base pour les modèles
Base = declarative_base()


# Modèles de base de données
class ThreatReportDB(Base):
    """Modèle pour les signalements de menaces"""

    __tablename__ = "threat_reports"

    id = Column(String(50), primary_key=True, index=True)
    url = Column(String(500), nullable=False, index=True)
    report_type = Column(String(100), nullable=False, index=True)
    reported_at = Column(DateTime, default=func.now(), nullable=False)
    status = Column(String(50), default="pending", nullable=False, index=True)
    confidence = Column(Float, default=0.0, nullable=False)
    evidence_data = Column(JSON, nullable=True)
    user_id_hash = Column(String(255), nullable=False, index=True)
    session_token = Column(String(255), nullable=False)
    geographic_region = Column(String(10), nullable=False)

    def __repr__(self):
        return f"<ThreatReport(id={self.id}, url='{self.url}', type='{self.report_type}')>"


class ThreatDetectionDB(Base):
    """Modèle pour les détections de menaces"""

    __tablename__ = "threat_detections"

    id = Column(Integer, primary_key=True, index=True)
    url = Column(String(500), nullable=False, index=True)
    threat_type = Column(String(100), nullable=False, index=True)
    confidence = Column(Float, default=0.0, nullable=False)
    detection_method = Column(String(100), nullable=False)
    detected_at = Column(DateTime, default=func.now(), nullable=False)
    evidence_data = Column(JSON, nullable=True)
    user_id_hash = Column(String(255), nullable=False, index=True)
    geographic_region = Column(String(10), nullable=False)

    def __repr__(self):
        return f"<ThreatDetection(id={self.id}, url='{self.url}', type='{self.threat_type}')>"


class ValidationLogDB(Base):
    """Modèle pour les logs de validation"""

    __tablename__ = "validation_logs"

    id = Column(Integer, primary_key=True, index=True)
    report_id = Column(Integer, nullable=False, index=True)
    validator_id = Column(String(255), nullable=False)
    decision = Column(String(50), nullable=False)  # "confirm_threat" ou "reject_false_positive"
    validator_notes = Column(Text, nullable=True)
    validated_at = Column(DateTime, default=func.now(), nullable=False)

    def __repr__(self):
        return f"<ValidationLog(id={self.id}, report_id={self.report_id}, decision='{self.decision}')>"


class ModelPerformanceDB(Base):
    """Modèle pour les métriques de performance des modèles ML"""

    __tablename__ = "model_performance"

    id = Column(Integer, primary_key=True, index=True)
    model_name = Column(String(100), nullable=False, index=True)
    accuracy = Column(Float, nullable=False)
    precision = Column(Float, nullable=False)
    recall = Column(Float, nullable=False)
    f1_score = Column(Float, nullable=False)
    recorded_at = Column(DateTime, default=func.now(), nullable=False)

    def __repr__(self):
        return f"<ModelPerformance(id={self.id}, model='{self.model_name}', accuracy={self.accuracy})>"


# Fonction pour obtenir une session de base de données
def get_db() -> Session:
    """Retourne une session de base de données"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# Fonction d'initialisation de la base de données
def init_database():
    """Initialise la base de données en créant toutes les tables"""
    try:
        Base.metadata.create_all(bind=engine)
        logger.info("Base de données initialisée avec succès")
    except Exception as e:
        logger.error(f"Erreur lors de l'initialisation de la base de données: {e}")
        raise


# Fonction de test de connexion
def test_connection() -> bool:
    """Teste la connexion à la base de données"""
    try:
        db = SessionLocal()
        db.execute(text("SELECT 1"))
        db.close()
        logger.info("Connexion à la base de données réussie")
        return True
    except Exception as e:
        logger.error(f"Erreur de connexion à la base de données: {e}")
        return False


test_connection.__test__ = False


# Fonction pour peupler la base de données avec des données de test
def populate_test_data():
    """Ajoute des données de test à la base de données"""
    try:
        db = SessionLocal()

        # Vérifier si des données existent déjà
        if db.query(ThreatReportDB).count() > 0:
            logger.info("Des données existent déjà dans la base")
            return

        # Créer des signalements de test
        test_reports = [
            ThreatReportDB(
                id="seed_phishing_001",
                url="http://phishing-example1.com/login",
                report_type="phishing",
                status="pending",
                confidence=0.85,
                evidence_data={"description": "Site de phishing imitant une banque"},
                user_id_hash="user_001",
                session_token="session_001",
                geographic_region="EU",
            ),
            ThreatReportDB(
                id="seed_malware_001",
                url="http://malware-download.com/update.exe",
                report_type="malware",
                status="pending",
                confidence=0.92,
                evidence_data={"description": "Fichier exécutable suspect"},
                user_id_hash="user_002",
                session_token="session_002",
                geographic_region="NA",
            ),
            ThreatReportDB(
                id="seed_disinformation_001",
                url="http://fake-news-site.com/article",
                report_type="disinformation",
                status="contested",
                confidence=0.78,
                evidence_data={"description": "Article de désinformation"},
                user_id_hash="user_003",
                session_token="session_003",
                geographic_region="APAC",
            ),
            ThreatReportDB(
                id="seed_phishing_002",
                url="http://suspicious-site.org/verify",
                report_type="phishing",
                status="pending",
                confidence=0.67,
                evidence_data={"description": "Page de vérification suspecte"},
                user_id_hash="user_004",
                session_token="session_004",
                geographic_region="EU",
            ),
            ThreatReportDB(
                id="seed_scam_001",
                url="http://scam-website.net/prize",
                report_type="scam",
                status="pending",
                confidence=0.89,
                evidence_data={"description": "Site d'arnaque aux prix"},
                user_id_hash="user_005",
                session_token="session_005",
                geographic_region="NA",
            ),
        ]

        db.add_all(test_reports)
        db.commit()
        logger.info(f"Ajouté {len(test_reports)} signalements de test")

    except Exception as e:
        logger.error(f"Erreur lors du peuplement des données de test: {e}")
        db.rollback()
    finally:
        db.close()


# Initialisation automatique si le module est exécuté directement
if __name__ == "__main__":
    init_database()
    if test_connection():
        populate_test_data()
