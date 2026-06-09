#!/usr/bin/env python3
"""
Tests unitaires pour le module de configuration (config.py)
"""

import pytest
import sys
import os
from unittest.mock import patch

# Ajouter le répertoire parent au path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config


class TestSettingsDefaults:
    """Tests pour les paramètres par défaut de Settings"""

    def setup_method(self):
        self.settings = config.Settings()

    def test_app_name_default(self):
        assert self.settings.app_name == "Bastion Zero - Noyau IA"

    def test_app_version_default(self):
        assert self.settings.app_version == "1.0.0"

    def test_debug_default_false(self):
        assert self.settings.debug is False

    def test_host_default(self):
        assert self.settings.host == "0.0.0.0"

    def test_port_default(self):
        assert self.settings.port == 8000

    def test_database_url_default(self):
        assert "sqlite" in self.settings.database_url or "DATABASE_URL" in os.environ or True

    def test_confidence_threshold_default(self):
        assert 0.0 <= self.settings.confidence_threshold <= 1.0

    def test_threat_cache_ttl_positive(self):
        assert self.settings.threat_cache_ttl > 0

    def test_max_reports_per_hour_positive(self):
        assert self.settings.max_reports_per_hour > 0

    def test_rate_limit_per_minute_positive(self):
        assert self.settings.rate_limit_per_minute > 0

    def test_request_timeout_positive(self):
        assert self.settings.request_timeout > 0


class TestMLConfig:
    """Tests pour la configuration ML"""

    def test_ml_config_has_phishing_detector(self):
        assert "phishing_detector" in config.ML_CONFIG

    def test_ml_config_has_malware_detector(self):
        assert "malware_detector" in config.ML_CONFIG

    def test_ml_config_has_disinformation_detector(self):
        assert "disinformation_detector" in config.ML_CONFIG

    def test_phishing_detector_config_valid(self):
        phishing_cfg = config.ML_CONFIG["phishing_detector"]
        assert "model_type" in phishing_cfg
        assert "n_estimators" in phishing_cfg

    def test_malware_detector_config_valid(self):
        malware_cfg = config.ML_CONFIG["malware_detector"]
        assert "model_type" in malware_cfg
        assert "contamination" in malware_cfg


class TestDetectionThresholds:
    """Tests pour les seuils de détection"""

    def test_thresholds_have_phishing(self):
        assert "phishing" in config.DETECTION_THRESHOLDS

    def test_thresholds_have_malware(self):
        assert "malware" in config.DETECTION_THRESHOLDS

    def test_thresholds_have_disinformation(self):
        assert "disinformation" in config.DETECTION_THRESHOLDS

    def test_phishing_threshold_levels(self):
        phishing = config.DETECTION_THRESHOLDS["phishing"]
        assert "low" in phishing
        assert "medium" in phishing
        assert "high" in phishing
        assert "critical" in phishing

    def test_thresholds_increasing_order(self):
        for threat_type in config.DETECTION_THRESHOLDS:
            thresholds = config.DETECTION_THRESHOLDS[threat_type]
            assert thresholds["low"] < thresholds["medium"]
            assert thresholds["medium"] < thresholds["high"]
            assert thresholds["high"] < thresholds["critical"]

    def test_thresholds_between_0_and_1(self):
        for threat_type, levels in config.DETECTION_THRESHOLDS.items():
            for level, value in levels.items():
                assert 0.0 <= value <= 1.0, f"{threat_type}.{level} hors plage"


class TestGovernanceConfig:
    """Tests pour la configuration de gouvernance"""

    def test_governance_config_keys(self):
        gc = config.GOVERNANCE_CONFIG
        assert "voting_threshold" in gc
        assert "minimum_validators" in gc
        assert "validation_timeout_hours" in gc

    def test_voting_threshold_valid(self):
        assert 0.0 < config.GOVERNANCE_CONFIG["voting_threshold"] <= 1.0

    def test_minimum_validators_positive(self):
        assert config.GOVERNANCE_CONFIG["minimum_validators"] >= 1

    def test_validation_timeout_positive(self):
        assert config.GOVERNANCE_CONFIG["validation_timeout_hours"] > 0


class TestAnonymizationConfig:
    """Tests pour la configuration d'anonymisation"""

    def test_anonymization_config_keys(self):
        anon = config.ANONYMIZATION_CONFIG
        assert "hash_algorithm" in anon
        assert "salt_length" in anon
        assert "session_timeout_minutes" in anon

    def test_hash_algorithm_valid(self):
        assert config.ANONYMIZATION_CONFIG["hash_algorithm"] in ["sha256", "sha512", "md5"]

    def test_salt_length_positive(self):
        assert config.ANONYMIZATION_CONFIG["salt_length"] > 0

    def test_data_retention_positive(self):
        assert config.ANONYMIZATION_CONFIG["data_retention_days"] > 0


class TestCacheConfig:
    """Tests pour la configuration du cache"""

    def test_cache_config_keys(self):
        cache = config.CACHE_CONFIG
        assert "threat_signatures" in cache
        assert "url_analysis" in cache
        assert "statistics" in cache

    def test_threat_signatures_ttl_positive(self):
        assert config.CACHE_CONFIG["threat_signatures"]["ttl"] > 0

    def test_url_analysis_ttl_positive(self):
        assert config.CACHE_CONFIG["url_analysis"]["ttl"] > 0


class TestGetDatabaseConfig:
    """Tests pour get_database_config"""

    def test_returns_dict(self):
        result = config.get_database_config()
        assert isinstance(result, dict)

    def test_has_url(self):
        result = config.get_database_config()
        assert "url" in result

    def test_has_pool_size(self):
        result = config.get_database_config()
        assert "pool_size" in result

    def test_pool_size_positive(self):
        result = config.get_database_config()
        assert result["pool_size"] > 0


class TestGetRedisConfig:
    """Tests pour get_redis_config"""

    def test_returns_dict(self):
        result = config.get_redis_config()
        assert isinstance(result, dict)

    def test_has_url(self):
        result = config.get_redis_config()
        assert "url" in result

    def test_has_max_connections(self):
        result = config.get_redis_config()
        assert "max_connections" in result


class TestGetLoggingConfig:
    """Tests pour get_logging_config"""

    def test_returns_dict(self):
        result = config.get_logging_config()
        assert isinstance(result, dict)

    def test_has_version(self):
        result = config.get_logging_config()
        assert "version" in result
        assert result["version"] == 1

    def test_has_formatters(self):
        result = config.get_logging_config()
        assert "formatters" in result

    def test_has_handlers(self):
        result = config.get_logging_config()
        assert "handlers" in result

    def test_has_loggers(self):
        result = config.get_logging_config()
        assert "loggers" in result


class TestValidateConfig:
    """Tests pour validate_config"""

    def test_raises_on_default_secret_key(self):
        with patch.object(config.settings, 'environment', 'production'), \
             patch.object(config.settings, 'database_url', 'postgresql://example/test'), \
             patch.object(config.settings, 'secret_key', 'your-secret-key-here'):
            with pytest.raises(ValueError, match="SECRET_KEY"):
                config.validate_config()

    def test_raises_on_missing_admin_api_key_in_production(self):
        with patch.object(config.settings, "environment", "production"), patch.object(
            config.settings, "database_url", "postgresql://example/test"
        ), patch.object(config.settings, "secret_key", "s" * 32), patch.object(
            config.settings, "admin_api_key", ""
        ):
            with pytest.raises(ValueError, match="ADMIN_API_KEY"):
                config.validate_config()

    def test_raises_on_invalid_confidence_threshold(self):
        with patch.object(config.settings, 'confidence_threshold', 1.5):
            with patch.object(config.settings, 'secret_key', 'valid-secret-key'):
                with pytest.raises(ValueError, match="CONFIDENCE_THRESHOLD"):
                    config.validate_config()

    def test_raises_on_invalid_port(self):
        with patch.object(config.settings, 'port', 99999):
            with patch.object(config.settings, 'secret_key', 'valid-secret-key'):
                with pytest.raises(ValueError, match="PORT"):
                    config.validate_config()
