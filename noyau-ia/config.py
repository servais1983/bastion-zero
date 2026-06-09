#!/usr/bin/env python3
"""
Bastion Zero - Configuration du Noyau IA
Paramètres de configuration pour l'API et les modèles ML
"""

import os
from typing import Any, Dict, List

from pydantic_settings import BaseSettings, SettingsConfigDict

# Module de configuration minimal

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./bastion_zero.db")
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379")
ENVIRONMENT = os.getenv("ENVIRONMENT", "development")


class Settings(BaseSettings):
    """Configuration de l'application"""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        protected_namespaces=("settings_",),
    )

    # Configuration de l'API
    app_name: str = "Bastion Zero - Noyau IA"
    app_version: str = "1.0.0"
    debug: bool = False
    host: str = "0.0.0.0"
    port: int = 8000
    environment: str = ENVIRONMENT

    # Configuration de la base de données
    database_url: str = DATABASE_URL
    redis_url: str = REDIS_URL

    # Configuration de sécurité
    secret_key: str = "your-secret-key-here"
    admin_api_key: str = ""
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 30

    # Configuration ML
    model_path: str = "./models"
    enable_ml_training: bool = True
    training_data_path: str = "./data/training"

    # Configuration des menaces
    threat_cache_ttl: int = 3600  # 1 heure
    max_reports_per_hour: int = 100
    confidence_threshold: float = 0.7

    # Configuration de monitoring
    enable_metrics: bool = True
    log_level: str = "INFO"
    sentry_dsn: str = ""
    cors_origins: str = "http://localhost:3000,http://localhost:8000"
    require_redis: bool = False

    # Configuration réseau
    max_concurrent_requests: int = 1000
    request_timeout: int = 30
    rate_limit_per_minute: int = 60

    @property
    def allowed_origins(self) -> List[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def is_production(self) -> bool:
        return self.environment.lower() == "production"


# Instance globale des paramètres
settings = Settings()

# Configuration des modèles ML
ML_CONFIG = {
    "phishing_detector": {
        "model_type": "random_forest",
        "n_estimators": 100,
        "max_depth": 10,
        "min_samples_split": 5,
        "feature_selection": True,
        "cross_validation": True,
    },
    "malware_detector": {"model_type": "isolation_forest", "contamination": 0.1, "n_estimators": 100, "max_samples": "auto"},
    "disinformation_detector": {
        "model_type": "tfidf_classifier",
        "max_features": 5000,
        "ngram_range": (1, 2),
        "min_df": 2,
        "max_df": 0.95,
    },
}

# Configuration des seuils de détection
DETECTION_THRESHOLDS = {
    "phishing": {"low": 0.3, "medium": 0.5, "high": 0.7, "critical": 0.9},
    "malware": {"low": 0.2, "medium": 0.4, "high": 0.6, "critical": 0.8},
    "disinformation": {"low": 0.3, "medium": 0.5, "high": 0.7, "critical": 0.85},
}

# Configuration des sources de données
DATA_SOURCES = {
    "threat_feeds": [
        "https://openphish.com/feed.txt",
        "https://phishing.army/download/phishing_army_blocklist.txt",
        "https://urlhaus.abuse.ch/downloads/csv/",
    ],
    "malware_feeds": [
        "https://bazaar.abuse.ch/export/csv/recent/",
        "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
    ],
    "reputation_services": ["virustotal", "urlvoid", "safebrowsing"],
}

# Configuration de la gouvernance
GOVERNANCE_CONFIG = {
    "voting_threshold": 0.6,
    "minimum_validators": 3,
    "validation_timeout_hours": 24,
    "appeal_process_enabled": True,
    "community_feedback_weight": 0.3,
    "expert_validation_weight": 0.7,
}

# Configuration de l'anonymisation
ANONYMIZATION_CONFIG = {
    "hash_algorithm": "sha256",
    "salt_length": 32,
    "session_timeout_minutes": 60,
    "geographic_precision": "country",  # country, region, city
    "data_retention_days": 90,
}

# Configuration du cache
CACHE_CONFIG = {
    "threat_signatures": {"ttl": 3600, "max_size": 100000, "compression": True},  # 1 heure
    "url_analysis": {"ttl": 1800, "max_size": 50000, "compression": False},  # 30 minutes
    "statistics": {"ttl": 300, "max_size": 1000, "compression": False},  # 5 minutes
}

# Configuration de l'API externe
EXTERNAL_API_CONFIG = {
    "virustotal": {"api_key": os.getenv("VIRUSTOTAL_API_KEY", ""), "rate_limit": 4, "timeout": 10},  # requêtes par minute
    "safebrowsing": {"api_key": os.getenv("SAFEBROWSING_API_KEY", ""), "rate_limit": 10000, "timeout": 5},  # requêtes par jour
}

# Configuration de déploiement
DEPLOYMENT_CONFIG = {
    "environment": settings.environment,
    "workers": int(os.getenv("WORKERS", "4")),
    "max_requests": int(os.getenv("MAX_REQUESTS", "1000")),
    "max_requests_jitter": int(os.getenv("MAX_REQUESTS_JITTER", "100")),
    "preload_app": True,
    "keepalive": 2,
}


def get_database_config() -> Dict[str, Any]:
    """Retourne la configuration de la base de données"""
    return {
        "url": settings.database_url,
        "pool_size": 20,
        "max_overflow": 30,
        "pool_timeout": 30,
        "pool_recycle": 3600,
        "echo": settings.debug,
    }


def get_redis_config() -> Dict[str, Any]:
    """Retourne la configuration Redis"""
    return {
        "url": settings.redis_url,
        "decode_responses": True,
        "max_connections": 20,
        "retry_on_timeout": True,
        "socket_timeout": 5,
    }


def get_logging_config() -> Dict[str, Any]:
    """Retourne la configuration de logging"""
    return {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "default": {"format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s", "datefmt": "%Y-%m-%d %H:%M:%S"},
            "detailed": {
                "format": "%(asctime)s - %(name)s - %(levelname)s - %(module)s - %(funcName)s - %(message)s",
                "datefmt": "%Y-%m-%d %H:%M:%S",
            },
        },
        "handlers": {
            "console": {
                "class": "logging.StreamHandler",
                "level": settings.log_level,
                "formatter": "default",
                "stream": "ext://sys.stdout",
            },
            "file": {
                "class": "logging.handlers.RotatingFileHandler",
                "level": settings.log_level,
                "formatter": "detailed",
                "filename": "logs/bastionzero.log",
                "maxBytes": 10485760,  # 10MB
                "backupCount": 5,
            },
        },
        "loggers": {
            "": {"level": settings.log_level, "handlers": ["console", "file"], "propagate": False},
            "uvicorn": {"level": "INFO", "handlers": ["console"], "propagate": False},
            "fastapi": {"level": "INFO", "handlers": ["console"], "propagate": False},
        },
    }


def validate_config():
    """Valide la configuration"""
    errors = []

    # Vérifier les paramètres obligatoires
    if settings.is_production and (
        not settings.secret_key or settings.secret_key == "your-secret-key-here" or len(settings.secret_key) < 32
    ):
        errors.append("SECRET_KEY doit être défini")

    if settings.is_production and len(settings.admin_api_key) < 32:
        errors.append("ADMIN_API_KEY doit contenir au moins 32 caractères")

    if settings.is_production and settings.database_url.startswith("sqlite"):
        errors.append("DATABASE_URL must use an external database in production")

    if settings.is_production and "*" in settings.allowed_origins:
        errors.append("CORS_ORIGINS cannot contain '*' in production")

    if settings.confidence_threshold < 0 or settings.confidence_threshold > 1:
        errors.append("CONFIDENCE_THRESHOLD doit être entre 0 et 1")

    if settings.port < 1 or settings.port > 65535:
        errors.append("PORT doit être entre 1 et 65535")

    # Vérifier les répertoires
    os.makedirs(settings.model_path, exist_ok=True)
    os.makedirs("logs", exist_ok=True)

    if errors:
        raise ValueError(f"Erreurs de configuration: {', '.join(errors)}")

    return True


if __name__ == "__main__":
    # Test de la configuration
    try:
        validate_config()
        print("Configuration validée avec succès")
        print(f"Application: {settings.app_name} v{settings.app_version}")
        print(f"Host: {settings.host}:{settings.port}")
        print(f"Debug: {settings.debug}")
        print(f"Log level: {settings.log_level}")
    except ValueError as e:
        print(f"Erreur de configuration: {e}")
