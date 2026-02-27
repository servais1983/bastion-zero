#!/usr/bin/env python3
"""
Tests unitaires pour les modèles ML (ml_models.py)
"""

import pytest
import sys
import os
from unittest.mock import patch, MagicMock

# Ajouter le répertoire parent au path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class TestMalwareDetector:
    """Tests pour le détecteur de malware"""

    def setup_method(self):
        # Importer avec les dépendances ML mockées
        with patch.dict('sys.modules', {
            'transformers': MagicMock(),
            'torch': MagicMock(),
            'sklearn': MagicMock(),
            'sklearn.ensemble': MagicMock(),
            'sklearn.feature_extraction': MagicMock(),
            'sklearn.feature_extraction.text': MagicMock(),
            'sklearn.model_selection': MagicMock(),
            'sklearn.metrics': MagicMock(),
            'numpy': MagicMock(),
            'pandas': MagicMock(),
        }):
            from ml_models import MalwareDetector
            self.detector = MalwareDetector()

    def test_initialization(self):
        assert hasattr(self.detector, 'suspicious_extensions')
        assert hasattr(self.detector, 'malware_domains')
        assert hasattr(self.detector, 'isolation_forest')

    def test_suspicious_extensions_present(self):
        assert '.exe' in self.detector.suspicious_extensions
        assert '.bat' in self.detector.suspicious_extensions
        assert '.scr' in self.detector.suspicious_extensions
        assert '.vbs' in self.detector.suspicious_extensions

    def test_analyze_suspicious_exe_url(self):
        result = self.detector.analyze_download_url("http://example.com/download/virus.exe")
        assert isinstance(result, dict)
        assert 'risk_score' in result
        assert 'is_suspicious' in result
        assert 'risk_factors' in result
        assert 'recommended_action' in result
        assert result['risk_score'] > 0

    def test_analyze_bat_file(self):
        result = self.detector.analyze_download_url("http://example.com/setup.bat")
        assert result['risk_score'] > 0
        assert len(result['risk_factors']) > 0

    def test_analyze_safe_url(self):
        result = self.detector.analyze_download_url("https://google.com/page")
        assert result['risk_score'] >= 0
        assert result['recommended_action'] in ['allow', 'warn', 'block']

    def test_risk_score_capped_at_1(self):
        # URL avec de multiples facteurs de risque
        result = self.detector.analyze_download_url(
            "http://example.com/redirect?r=download.exe"
        )
        assert result['risk_score'] <= 1.0

    def test_recommended_action_block_high_risk(self):
        # Un domaine connu pour malware + extension exe = risque élevé
        self.detector.malware_domains.add("evil-malware.com")
        result = self.detector.analyze_download_url("http://evil-malware.com/virus.exe")
        assert result['recommended_action'] == 'block'

    def test_recommended_action_warn_medium_risk(self):
        result = self.detector.analyze_download_url("https://example.com/file.exe")
        # Extension exe = 0.4 risque (> 0.3 = warn)
        assert result['recommended_action'] in ['warn', 'block']

    def test_extract_domain(self):
        domain = self.detector._extract_domain("https://example.com/path?q=1")
        assert domain == "example.com"

    def test_extract_domain_with_port(self):
        domain = self.detector._extract_domain("http://example.com:8080/path")
        assert "example.com" in domain

    def test_extract_domain_invalid_url(self):
        domain = self.detector._extract_domain("not-a-url")
        assert isinstance(domain, str)

    def test_redirect_pattern_adds_risk(self):
        result = self.detector.analyze_download_url("http://example.com/redirect?r=malware.exe")
        assert result['risk_score'] > 0


class TestDisinformationDetector:
    """Tests pour le détecteur de désinformation"""

    def setup_method(self):
        with patch.dict('sys.modules', {
            'transformers': MagicMock(),
            'torch': MagicMock(),
            'sklearn': MagicMock(),
            'sklearn.ensemble': MagicMock(),
            'sklearn.feature_extraction': MagicMock(),
            'sklearn.feature_extraction.text': MagicMock(),
            'sklearn.model_selection': MagicMock(),
            'sklearn.metrics': MagicMock(),
            'numpy': MagicMock(),
            'pandas': MagicMock(),
        }):
            from ml_models import DisinformationDetector
            self.detector = DisinformationDetector()

    def test_initialization(self):
        assert hasattr(self.detector, 'disinformation_indicators')
        assert hasattr(self.detector, 'emotional_triggers')
        assert hasattr(self.detector, 'is_trained')
        assert self.detector.is_trained is False

    def test_disinformation_indicators_present(self):
        assert 'fake news' in self.detector.disinformation_indicators
        assert 'hoax' in self.detector.disinformation_indicators
        assert 'conspiracy' in self.detector.disinformation_indicators

    def test_emotional_triggers_present(self):
        assert 'shocking' in self.detector.emotional_triggers
        assert 'unbelievable' in self.detector.emotional_triggers

    def test_analyze_clean_content(self):
        result = self.detector.analyze_content("Normal news article title", "Some regular content here.")
        assert isinstance(result, dict)
        assert 'risk_score' in result
        assert 'is_suspicious' in result
        assert 'risk_factors' in result
        assert 'confidence' in result
        assert result['risk_score'] == 0.0

    def test_analyze_disinformation_content(self):
        result = self.detector.analyze_content(
            "FAKE NEWS! They don't want you to know the hidden truth",
            "Wake up sheeple! Conspiracy against us!"
        )
        assert result['risk_score'] > 0
        assert result['is_suspicious'] is True

    def test_analyze_emotional_triggers(self):
        result = self.detector.analyze_content(
            "SHOCKING! You won't believe what doctors hate!",
            "Amazing secret revealed!"
        )
        assert result['emotional_triggers'] > 0
        assert result['risk_score'] > 0

    def test_long_title_adds_risk(self):
        # Titre très long (> 20 mots) - 21 mots
        long_title = "This is a very long title with many many words that goes well beyond the twenty word limit set right here"
        result = self.detector.analyze_content(long_title)
        assert result['risk_score'] > 0

    def test_excessive_exclamations_adds_risk(self):
        result = self.detector.analyze_content("Breaking news!!! Must read!!!")
        assert result['risk_score'] > 0

    def test_risk_score_capped_at_1(self):
        # Contenu avec de nombreux indicateurs
        result = self.detector.analyze_content(
            "FAKE NEWS!!! SHOCKING!!! HOAX!!!",
            "conspiracy fake news hoax hidden truth wake up sheeple they don't want you to know"
        )
        assert result['risk_score'] <= 1.0

    def test_analyze_empty_content(self):
        result = self.detector.analyze_content("", "")
        assert isinstance(result, dict)
        assert result['risk_score'] >= 0.0

    def test_analyze_content_only_title(self):
        result = self.detector.analyze_content("Normal title")
        assert isinstance(result, dict)

    def test_confidence_high_when_suspicious(self):
        result = self.detector.analyze_content(
            "Fake news conspiracy hoax hidden truth shocking!",
            "Sheeple wake up! They don't want you to know the secret revealed!"
        )
        if result['is_suspicious']:
            assert result['confidence'] > 0.5


class TestEnsembleDetector:
    """Tests pour le détecteur ensemble"""

    def setup_method(self):
        with patch.dict('sys.modules', {
            'transformers': MagicMock(),
            'torch': MagicMock(),
            'sklearn': MagicMock(),
            'sklearn.ensemble': MagicMock(),
            'sklearn.feature_extraction': MagicMock(),
            'sklearn.feature_extraction.text': MagicMock(),
            'sklearn.model_selection': MagicMock(),
            'sklearn.metrics': MagicMock(),
            'numpy': MagicMock(),
            'pandas': MagicMock(),
        }):
            from ml_models import EnsembleDetector
            self.detector = EnsembleDetector()

    def test_initialization(self):
        assert hasattr(self.detector, 'phishing_detector')
        assert hasattr(self.detector, 'malware_detector')
        assert hasattr(self.detector, 'disinformation_detector')

    def test_analyze_comprehensive_returns_dict(self):
        result = self.detector.analyze_comprehensive("https://example.com", "Test title", "Some content")
        assert isinstance(result, dict)
        assert 'global_risk_score' in result
        assert 'threat_level' in result
        assert 'detailed_analysis' in result
        assert 'recommended_action' in result
        assert 'analysis_timestamp' in result

    def test_analyze_comprehensive_has_analyses(self):
        result = self.detector.analyze_comprehensive("https://example.com", "Test", "Content")
        assert 'phishing' in result['detailed_analysis']
        assert 'malware' in result['detailed_analysis']
        assert 'disinformation' in result['detailed_analysis']

    def test_threat_levels(self):
        # Tester les seuils de niveau de menace
        assert self.detector._determine_threat_level(0.9) == "CRITICAL"
        assert self.detector._determine_threat_level(0.7) == "HIGH"
        assert self.detector._determine_threat_level(0.5) == "MEDIUM"
        assert self.detector._determine_threat_level(0.3) == "LOW"
        assert self.detector._determine_threat_level(0.1) == "SAFE"

    def test_recommended_actions(self):
        assert self.detector._get_recommended_action(0.8) == "BLOCK"
        assert self.detector._get_recommended_action(0.5) == "WARN"
        assert self.detector._get_recommended_action(0.2) == "ALLOW"

    def test_global_risk_score_range(self):
        result = self.detector.analyze_comprehensive("https://example.com")
        assert 0.0 <= result['global_risk_score'] <= 1.0

    def test_calculate_global_risk_empty(self):
        score = self.detector._calculate_global_risk({})
        assert score == 0.0

    def test_analyze_without_title_content(self):
        result = self.detector.analyze_comprehensive("https://example.com")
        assert isinstance(result, dict)
        # Sans titre/contenu, pas d'analyse de désinformation
        assert 'disinformation' not in result['detailed_analysis']

    def test_calculate_global_risk_two_scores(self):
        results = {
            'phishing': {'malicious_probability': 0.8},
            'malware': {'risk_score': 0.6},
        }
        score = self.detector._calculate_global_risk(results)
        expected = 0.8 * 0.5 + 0.6 * 0.5
        assert abs(score - expected) < 0.01

    def test_calculate_global_risk_three_scores(self):
        results = {
            'phishing': {'malicious_probability': 0.8},
            'malware': {'risk_score': 0.6},
            'disinformation': {'risk_score': 0.4},
        }
        score = self.detector._calculate_global_risk(results)
        expected = 0.8 * 0.4 + 0.6 * 0.4 + 0.4 * 0.2
        assert abs(score - expected) < 0.01
