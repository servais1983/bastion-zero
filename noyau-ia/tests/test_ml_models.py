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


# ─── Tests supplémentaires pour atteindre 90% ─────────────────────────────────

def get_mock_modules():
    """Helper: patch dict commun pour mocker les dépendances ML."""
    return {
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
    }


class TestPhishingDetectorNotTrained:
    """Tests pour PhishingDetector en mode non-entraîné (is_trained=False)."""

    def setup_method(self):
        mocks = get_mock_modules()
        # Simuler un échec de chargement du pipeline
        mock_pipeline = MagicMock(side_effect=Exception("Modèle non disponible"))
        mocks['transformers'].pipeline = mock_pipeline

        with patch.dict('sys.modules', mocks):
            # Réimporter pour forcer le rechargement avec les mocks
            if 'ml_models' in sys.modules:
                del sys.modules['ml_models']
            from ml_models import PhishingDetector
            self.detector = PhishingDetector()

    def test_not_trained_predict_returns_safe(self):
        result = self.detector.predict("https://example.com")
        assert result['is_malicious'] is False
        assert result['confidence'] == 0.0
        assert "non disponible" in result['reasoning']

    def test_not_trained_is_trained_false(self):
        assert self.detector.is_trained is False

    def test_not_trained_is_fine_tuned_false(self):
        assert self.detector.is_fine_tuned is False


class TestPhishingDetectorFineTuned:
    """Tests pour PhishingDetector avec modèle fine-tuné simulé."""

    def setup_method(self):
        mocks = get_mock_modules()

        # Simuler un modèle fine-tuné avec os.path.exists retournant True
        mock_classifier = MagicMock()
        # Retourner un résultat de classification fine-tuné
        mock_classifier.return_value = [[
            {'score': 0.1},   # safe score
            {'score': 0.9},   # malicious score
        ]]
        mocks['transformers'].pipeline = MagicMock(return_value=mock_classifier)

        with patch.dict('sys.modules', mocks):
            if 'ml_models' in sys.modules:
                del sys.modules['ml_models']
            with patch('os.path.exists', return_value=True):
                from ml_models import PhishingDetector
                self.detector = PhishingDetector()
                self.detector.is_fine_tuned = True
                self.detector.is_trained = True
                self.detector.classifier = mock_classifier

    def test_fine_tuned_predict_malicious(self):
        self.detector.classifier.return_value = [[
            {'score': 0.1},
            {'score': 0.9},
        ]]
        result = self.detector.predict("https://paypal-verify-account.tk/login")
        assert result['model_type'] == 'fine_tuned'

    def test_fine_tuned_predict_safe(self):
        self.detector.classifier.return_value = [[
            {'score': 0.95},
            {'score': 0.05},
        ]]
        result = self.detector.predict("https://google.com")
        assert result['model_type'] == 'fine_tuned'
        assert result['is_malicious'] is False

    def test_fine_tuned_predict_returns_required_keys(self):
        self.detector.classifier.return_value = [[
            {'score': 0.3},
            {'score': 0.7},
        ]]
        result = self.detector.predict("https://example.com")
        assert 'is_malicious' in result
        assert 'confidence' in result
        assert 'malicious_probability' in result
        assert 'reasoning' in result
        assert 'model_type' in result


class TestPhishingDetectorDefaultModel:
    """Tests pour PhishingDetector avec le modèle par défaut (sentiment analysis)."""

    def setup_method(self):
        mocks = get_mock_modules()

        mock_classifier = MagicMock()
        mock_classifier.return_value = [{'label': 'NEGATIVE', 'score': 0.85}]
        mocks['transformers'].pipeline = MagicMock(return_value=mock_classifier)

        with patch.dict('sys.modules', mocks):
            if 'ml_models' in sys.modules:
                del sys.modules['ml_models']
            from ml_models import PhishingDetector
            self.detector = PhishingDetector()
            self.detector.is_fine_tuned = False
            self.detector.is_trained = True
            self.detector.classifier = mock_classifier

    def test_default_model_negative_is_malicious(self):
        self.detector.classifier.return_value = [{'label': 'NEGATIVE', 'score': 0.85}]
        result = self.detector.predict("https://fake-site.com/login")
        assert result['is_malicious'] is True
        assert result['model_type'] == 'default'

    def test_default_model_positive_is_safe(self):
        self.detector.classifier.return_value = [{'label': 'POSITIVE', 'score': 0.92}]
        result = self.detector.predict("https://github.com")
        assert result['is_malicious'] is False
        assert result['model_type'] == 'default'

    def test_default_model_inference_error_returns_safe(self):
        self.detector.classifier.side_effect = Exception("Inference error")
        result = self.detector.predict("https://example.com")
        assert result['is_malicious'] is False
        assert result['confidence'] == 0.0


class TestPhishingDetectorPhi3NotReady:
    """Tests pour PhishingDetectorPhi3 quand PHI3_AVAILABLE=False."""

    def setup_method(self):
        mocks = get_mock_modules()
        # Simuler que transformers n'est pas disponible pour PHI3
        with patch.dict('sys.modules', mocks):
            if 'ml_models' in sys.modules:
                del sys.modules['ml_models']
            with patch.dict('sys.modules', {'torch': None}):
                from ml_models import PhishingDetectorPhi3
                self.detector = PhishingDetectorPhi3.__new__(PhishingDetectorPhi3)
                self.detector.is_ready = False
                self.detector.model_name = "microsoft/Phi-3-mini-4k-instruct"

    def test_not_ready_predict_returns_safe(self):
        result = self.detector.predict("https://phishing.com")
        assert result['is_malicious'] is False
        assert result['confidence'] == 0.0
        assert "non disponible" in result['reasoning']

    def test_not_ready_predict_with_title(self):
        result = self.detector.predict("https://phishing.com", "Fake Bank Login")
        assert result['is_malicious'] is False


class TestPhishingDetectorPhi3Ready:
    """Tests pour PhishingDetectorPhi3 en mode opérationnel."""

    def setup_method(self):
        mocks = get_mock_modules()

        mock_pipe = MagicMock()
        mock_pipe.return_value = [{'generated_text': 'some text<|assistant|>\nPHISHING'}]
        mocks['transformers'].pipeline = MagicMock(return_value=mock_pipe)

        with patch.dict('sys.modules', mocks):
            if 'ml_models' in sys.modules:
                del sys.modules['ml_models']
            from ml_models import PhishingDetectorPhi3
            self.detector = PhishingDetectorPhi3.__new__(PhishingDetectorPhi3)
            self.detector.is_ready = True
            self.detector.model_name = "microsoft/Phi-3-mini-4k-instruct"
            self.detector.pipe = mock_pipe

    def test_ready_predict_phishing(self):
        self.detector.pipe.return_value = [
            {'generated_text': 'text<|assistant|>\nPHISHING'}
        ]
        result = self.detector.predict("https://fake-paypal.tk/login", "PayPal Login")
        assert result['is_malicious'] is True
        assert result['confidence'] == 0.95

    def test_ready_predict_safe(self):
        self.detector.pipe.return_value = [
            {'generated_text': 'text<|assistant|>\nSAFE'}
        ]
        result = self.detector.predict("https://github.com", "GitHub")
        assert result['is_malicious'] is False
        assert result['confidence'] == 0.90

    def test_ready_predict_inference_error(self):
        self.detector.pipe.side_effect = Exception("GPU error")
        result = self.detector.predict("https://example.com")
        assert result['is_malicious'] is False
        assert result['confidence'] == 0.0

    def test_ready_predict_returns_reasoning(self):
        self.detector.pipe.return_value = [
            {'generated_text': 'text<|assistant|>\nPHISHING'}
        ]
        result = self.detector.predict("https://test.com")
        assert 'reasoning' in result
        assert "Phi-3" in result['reasoning']


class TestInitializeModels:
    """Tests pour la fonction initialize_models."""

    def setup_method(self):
        with patch.dict('sys.modules', get_mock_modules()):
            if 'ml_models' in sys.modules:
                del sys.modules['ml_models']
            import ml_models
            self.ml_models = ml_models

    def test_initialize_models_runs_without_error(self):
        # Ne doit pas lever d'exception
        self.ml_models.initialize_models()

    def test_ensemble_detector_exists(self):
        assert hasattr(self.ml_models, 'ensemble_detector')
        assert self.ml_models.ensemble_detector is not None


class TestMalwareDetectorExtractDomainError:
    """Tests pour le chemin d'erreur de _extract_domain dans MalwareDetector."""

    def setup_method(self):
        with patch.dict('sys.modules', get_mock_modules()):
            if 'ml_models' in sys.modules:
                del sys.modules['ml_models']
            from ml_models import MalwareDetector
            self.detector = MalwareDetector()

    def test_extract_domain_returns_empty_on_parse_error(self):
        """_extract_domain retourne '' si urlparse lève une exception."""
        import unittest.mock as mock
        with mock.patch('urllib.parse.urlparse', side_effect=Exception("Parse error")):
            result = self.detector._extract_domain("not-a-url-at-all")
            assert result == ""

    def test_extract_domain_normal_url(self):
        result = self.detector._extract_domain("https://example.com/path")
        assert result == "example.com"


class TestPhishingDetectorPhi3Init:
    """Tests pour l'initialisation de PhishingDetectorPhi3 (lignes 124-152)."""

    def test_init_with_model_load_failure(self):
        """PHI3_AVAILABLE=True mais le chargement du modèle échoue → is_ready=False."""
        mocks = get_mock_modules()
        # AutoTokenizer.from_pretrained lève une exception
        mocks['transformers'].AutoTokenizer.from_pretrained.side_effect = Exception("Modèle HF non trouvé")

        with patch.dict('sys.modules', mocks):
            if 'ml_models' in sys.modules:
                del sys.modules['ml_models']
            import ml_models
            # PHI3_AVAILABLE est True car les imports réussissent (mocks)
            # Mais l'instantiation lève une exception dans le try
            detector = ml_models.PhishingDetectorPhi3()
            assert detector.is_ready is False

    def test_init_success_sets_is_ready(self):
        """Quand tout réussit, is_ready doit être True."""
        mocks = get_mock_modules()
        # Faire en sorte que les mocks réussissent
        mock_tokenizer = MagicMock()
        mock_model = MagicMock()
        mock_pipe = MagicMock()
        mocks['transformers'].AutoTokenizer.from_pretrained.return_value = mock_tokenizer
        mocks['transformers'].AutoTokenizer.from_pretrained.side_effect = None
        mocks['transformers'].AutoModelForCausalLM.from_pretrained.return_value = mock_model
        mocks['transformers'].pipeline.return_value = mock_pipe

        with patch.dict('sys.modules', mocks):
            if 'ml_models' in sys.modules:
                del sys.modules['ml_models']
            import ml_models
            detector = ml_models.PhishingDetectorPhi3()
            assert detector.is_ready is True
            assert detector.pipe is mock_pipe


class TestPhishingDetectorPhi3NotAvailableInit:
    """Test lignes 128-129: branche PHI3_AVAILABLE=False dans __init__."""

    def test_init_when_phi3_not_available(self):
        """Quand PHI3_AVAILABLE=False, __init__ doit logger l'erreur et retourner."""
        mocks = get_mock_modules()

        with patch.dict('sys.modules', mocks):
            if 'ml_models' in sys.modules:
                del sys.modules['ml_models']
            import ml_models

            # Forcer PHI3_AVAILABLE à False dans le module chargé
            with patch.object(ml_models, 'PHI3_AVAILABLE', False):
                detector = ml_models.PhishingDetectorPhi3()
                # La ligne 129 (return) doit avoir été exécutée
                assert detector.is_ready is False

    def test_init_phi3_not_available_does_not_load_model(self):
        """Quand PHI3_AVAILABLE=False, aucun tokenizer/model ne doit être chargé."""
        mocks = get_mock_modules()

        with patch.dict('sys.modules', mocks):
            if 'ml_models' in sys.modules:
                del sys.modules['ml_models']
            import ml_models

            with patch.object(ml_models, 'PHI3_AVAILABLE', False):
                detector = ml_models.PhishingDetectorPhi3()
                # L'attribut pipe ne doit pas exister (return anticipé)
                assert not hasattr(detector, 'pipe')
