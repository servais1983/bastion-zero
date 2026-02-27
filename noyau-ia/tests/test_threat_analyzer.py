#!/usr/bin/env python3
"""
Tests unitaires pour le ThreatAnalyzer et les composants principaux de main.py
"""

import pytest
import sys
import os
from datetime import datetime
from unittest.mock import patch, MagicMock

# Ajouter le répertoire parent au path pour les imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Mocker les dépendances avant l'import de main
with patch.dict('sys.modules', {
    'redis': MagicMock(),
    'prometheus_client': MagicMock(),
    'database': MagicMock(),
    'structlog': MagicMock(),
    'sentry_sdk': MagicMock(),
    'celery': MagicMock(),
}):
    # Mocker les fonctions de database
    import unittest.mock as mock
    mock_db_module = MagicMock()
    mock_db_module.get_db = MagicMock(return_value=None)
    mock_db_module.init_database = MagicMock(return_value=None)
    mock_db_module.test_connection = MagicMock(return_value=True)
    sys.modules['database'] = mock_db_module

    from main import ThreatAnalyzer, ThreatDatabase, ThreatResponse


class TestThreatDatabase:
    """Tests pour la classe ThreatDatabase"""

    def setup_method(self):
        self.db = ThreatDatabase()

    def test_initialization(self):
        assert self.db.threats == {}
        assert self.db.reports == {}
        assert "threats_detected_24h" in self.db.statistics
        assert "threats_blocked_24h" in self.db.statistics
        assert "reports_submitted_24h" in self.db.statistics
        assert "active_clients" in self.db.statistics

    def test_known_malicious_domains(self):
        assert "phishing-example.com" in self.db.known_malicious_domains
        assert "fake-bank-login.com" in self.db.known_malicious_domains
        assert "secure-verify-account.net" in self.db.known_malicious_domains
        assert "suspicious-site.org" in self.db.known_malicious_domains

    def test_known_safe_domains(self):
        assert "google.com" in self.db.known_safe_domains
        assert "github.com" in self.db.known_safe_domains
        assert "stackoverflow.com" in self.db.known_safe_domains
        assert "wikipedia.org" in self.db.known_safe_domains


class TestThreatAnalyzerParseURL:
    """Tests pour la méthode _parse_url de ThreatAnalyzer"""

    def setup_method(self):
        self.analyzer = ThreatAnalyzer()

    def test_parse_valid_https_url(self):
        result = self.analyzer._parse_url("https://google.com/search?q=test")
        assert result['scheme'] == 'https'
        assert result['domain'] == 'google.com'
        assert result['path'] == '/search'
        assert result['query'] == 'q=test'

    def test_parse_valid_http_url(self):
        result = self.analyzer._parse_url("http://example.com/page")
        assert result['scheme'] == 'http'
        assert result['domain'] == 'example.com'

    def test_parse_url_with_fragment(self):
        result = self.analyzer._parse_url("https://example.com/page#section")
        assert result['fragment'] == 'section'

    def test_parse_url_stores_full_url(self):
        url = "https://example.com/path"
        result = self.analyzer._parse_url(url)
        assert result['full_url'] == url


class TestThreatAnalyzerIsIPAddress:
    """Tests pour la détection d'adresses IP"""

    def setup_method(self):
        self.analyzer = ThreatAnalyzer()

    def test_detect_ipv4_address(self):
        assert self.analyzer._is_ip_address("192.168.1.1") is True

    def test_detect_ipv6_address(self):
        assert self.analyzer._is_ip_address("::1") is True

    def test_not_ip_domain(self):
        assert self.analyzer._is_ip_address("google.com") is False

    def test_not_ip_empty(self):
        assert self.analyzer._is_ip_address("") is False

    def test_not_ip_hostname(self):
        assert self.analyzer._is_ip_address("localhost") is False


class TestThreatAnalyzerBrandImpersonation:
    """Tests pour la détection d'usurpation de marque"""

    def setup_method(self):
        self.analyzer = ThreatAnalyzer()

    def test_no_impersonation_real_domain(self):
        assert self.analyzer._detect_brand_impersonation("google.com") == 0.0

    def test_detects_paypal_impersonation(self):
        score = self.analyzer._detect_brand_impersonation("paypal-secure-login.com")
        assert score > 0.0

    def test_detects_microsoft_impersonation(self):
        score = self.analyzer._detect_brand_impersonation("microsoft-update-verify.net")
        assert score > 0.0

    def test_detects_amazon_impersonation(self):
        score = self.analyzer._detect_brand_impersonation("amazon-account-locked.tk")
        assert score > 0.0

    def test_no_impersonation_unknown_domain(self):
        assert self.analyzer._detect_brand_impersonation("randomsite.com") == 0.0


class TestThreatAnalyzerRiskScore:
    """Tests pour le calcul du score de risque"""

    def setup_method(self):
        self.analyzer = ThreatAnalyzer()

    def test_safe_https_domain_score(self):
        components = {
            'scheme': 'https',
            'domain': 'google.com',
            'full_url': 'https://google.com',
        }
        score = self.analyzer._calculate_risk_score(components)
        assert score < 20  # Domaine sûr connu

    def test_http_adds_risk(self):
        components_https = {
            'scheme': 'https',
            'domain': 'example.com',
            'full_url': 'https://example.com',
        }
        components_http = {
            'scheme': 'http',
            'domain': 'example.com',
            'full_url': 'http://example.com',
        }
        score_https = self.analyzer._calculate_risk_score(components_https)
        score_http = self.analyzer._calculate_risk_score(components_http)
        assert score_http > score_https

    def test_malicious_domain_high_score(self):
        components = {
            'scheme': 'https',
            'domain': 'phishing-example.com',
            'full_url': 'https://phishing-example.com',
        }
        score = self.analyzer._calculate_risk_score(components)
        assert score >= 80

    def test_suspicious_tld_adds_risk(self):
        components = {
            'scheme': 'https',
            'domain': 'somesite.tk',
            'full_url': 'https://somesite.tk',
        }
        score = self.analyzer._calculate_risk_score(components)
        assert score >= 30

    def test_ip_address_adds_risk(self):
        components = {
            'scheme': 'http',
            'domain': '192.168.1.1',
            'full_url': 'http://192.168.1.1/login',
        }
        score = self.analyzer._calculate_risk_score(components)
        assert score >= 25

    def test_phishing_keywords_add_risk(self):
        components = {
            'scheme': 'https',
            'domain': 'somesite.com',
            'full_url': 'https://somesite.com/login/verify/account/secure',
        }
        score = self.analyzer._calculate_risk_score(components)
        assert score > 0

    def test_score_capped_at_100(self):
        components = {
            'scheme': 'http',
            'domain': 'phishing-example.com',
            'full_url': 'http://phishing-example.com/paypal/login/secure/verify/account',
        }
        score = self.analyzer._calculate_risk_score(components)
        assert score <= 100.0


class TestThreatAnalyzerThreatLevel:
    """Tests pour la détermination du niveau de menace"""

    def setup_method(self):
        self.analyzer = ThreatAnalyzer()

    def test_critical_threshold(self):
        assert self.analyzer._determine_threat_level(80) == "CRITICAL"
        assert self.analyzer._determine_threat_level(100) == "CRITICAL"

    def test_high_threshold(self):
        assert self.analyzer._determine_threat_level(60) == "HIGH"
        assert self.analyzer._determine_threat_level(79) == "HIGH"

    def test_medium_threshold(self):
        assert self.analyzer._determine_threat_level(40) == "MEDIUM"
        assert self.analyzer._determine_threat_level(59) == "MEDIUM"

    def test_low_threshold(self):
        assert self.analyzer._determine_threat_level(20) == "LOW"
        assert self.analyzer._determine_threat_level(39) == "LOW"

    def test_safe_threshold(self):
        assert self.analyzer._determine_threat_level(0) == "SAFE"
        assert self.analyzer._determine_threat_level(19) == "SAFE"


class TestThreatAnalyzerIdentifyThreatTypes:
    """Tests pour l'identification des types de menaces"""

    def setup_method(self):
        self.analyzer = ThreatAnalyzer()

    def test_phishing_keywords_detected(self):
        components = {
            'domain': 'example.com',
            'full_url': 'https://example.com/login/secure',
        }
        threat_types = self.analyzer._identify_threat_types(components)
        assert "phishing" in threat_types

    def test_malware_keywords_detected(self):
        components = {
            'domain': 'example.com',
            'full_url': 'https://example.com/download/install',
        }
        threat_types = self.analyzer._identify_threat_types(components)
        assert "malware" in threat_types

    def test_brand_impersonation_detected(self):
        components = {
            'domain': 'paypal-secure.com',
            'full_url': 'https://paypal-secure.com/login',
        }
        threat_types = self.analyzer._identify_threat_types(components)
        assert "brand_impersonation" in threat_types

    def test_suspicious_domain_detected(self):
        components = {
            'domain': 'somesite.tk',
            'full_url': 'https://somesite.tk',
        }
        threat_types = self.analyzer._identify_threat_types(components)
        assert "suspicious_domain" in threat_types

    def test_no_threat_returns_unknown(self):
        components = {
            'domain': 'google.com',
            'full_url': 'https://google.com',
        }
        threat_types = self.analyzer._identify_threat_types(components)
        assert threat_types == ["unknown"]


class TestThreatAnalyzerRecommendedAction:
    """Tests pour les actions recommandées"""

    def setup_method(self):
        self.analyzer = ThreatAnalyzer()

    def test_block_critical_high_confidence(self):
        assert self.analyzer._get_recommended_action("CRITICAL", 0.9) == "BLOCK"
        assert self.analyzer._get_recommended_action("HIGH", 0.8) == "BLOCK"

    def test_warn_medium_threat(self):
        assert self.analyzer._get_recommended_action("MEDIUM", 0.5) == "WARN"

    def test_allow_safe(self):
        assert self.analyzer._get_recommended_action("SAFE", 0.1) == "ALLOW"
        assert self.analyzer._get_recommended_action("LOW", 0.3) == "ALLOW"

    def test_allow_high_threat_low_confidence(self):
        # Haute menace mais faible confiance -> ALLOW (pas BLOCK)
        assert self.analyzer._get_recommended_action("CRITICAL", 0.5) == "ALLOW"


class TestThreatAnalyzerGetRiskFactors:
    """Tests pour la récupération des facteurs de risque"""

    def setup_method(self):
        self.analyzer = ThreatAnalyzer()

    def test_non_https_factor(self):
        components = {
            'scheme': 'http',
            'domain': 'example.com',
            'full_url': 'http://example.com',
        }
        factors = self.analyzer._get_risk_factors(components)
        assert "non_https" in factors

    def test_known_malicious_domain_factor(self):
        components = {
            'scheme': 'https',
            'domain': 'phishing-example.com',
            'full_url': 'https://phishing-example.com',
        }
        factors = self.analyzer._get_risk_factors(components)
        assert "known_malicious_domain" in factors

    def test_suspicious_tld_factor(self):
        components = {
            'scheme': 'https',
            'domain': 'site.tk',
            'full_url': 'https://site.tk',
        }
        factors = self.analyzer._get_risk_factors(components)
        assert "suspicious_tld" in factors

    def test_ip_address_factor(self):
        components = {
            'scheme': 'http',
            'domain': '10.0.0.1',
            'full_url': 'http://10.0.0.1',
        }
        factors = self.analyzer._get_risk_factors(components)
        assert "ip_address" in factors

    def test_no_factors_for_safe_domain(self):
        components = {
            'scheme': 'https',
            'domain': 'github.com',
            'full_url': 'https://github.com',
        }
        factors = self.analyzer._get_risk_factors(components)
        assert "non_https" not in factors
        assert "known_malicious_domain" not in factors


class TestThreatAnalyzerAnalyzeURL:
    """Tests d'intégration pour analyze_url"""

    def setup_method(self):
        self.analyzer = ThreatAnalyzer()
        self.default_context = {
            "timestamp": datetime.now().isoformat(),
            "client_version": "1.0.0",
        }

    def test_analyze_safe_url(self):
        result = self.analyzer.analyze_url("https://google.com", self.default_context)
        assert isinstance(result, ThreatResponse)
        assert result.threat_level in ["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
        assert 0.0 <= result.confidence <= 1.0
        assert 0.0 <= result.reputation_score <= 1.0

    def test_analyze_known_malicious_url(self):
        result = self.analyzer.analyze_url("https://phishing-example.com", self.default_context)
        assert isinstance(result, ThreatResponse)
        assert result.threat_level in ["HIGH", "CRITICAL"]
        assert result.recommended_action in ["BLOCK", "WARN"]

    def test_analyze_returns_valid_sources(self):
        result = self.analyzer.analyze_url("https://example.com", self.default_context)
        assert isinstance(result.sources, list)
        assert len(result.sources) > 0

    def test_analyze_returns_datetime(self):
        result = self.analyzer.analyze_url("https://example.com", self.default_context)
        assert isinstance(result.last_updated, datetime)

    def test_analyze_returns_threat_types_list(self):
        result = self.analyzer.analyze_url("https://example.com", self.default_context)
        assert isinstance(result.threat_types, list)
        assert len(result.threat_types) > 0

    def test_analyze_details_structure(self):
        result = self.analyzer.analyze_url("https://example.com", self.default_context)
        assert isinstance(result.details, dict)
        assert "risk_score" in result.details
        assert "risk_factors" in result.details

    def test_default_response_on_error(self):
        result = self.analyzer._get_default_response()
        assert result.reputation_score == 0.5
        assert result.threat_level == "UNKNOWN"
        assert result.confidence == 0.0
        assert result.recommended_action == "ALLOW"


class TestThreatAnalyzerCalculateConfidence:
    """Tests pour _calculate_confidence, notamment le chemin domaine connu."""

    def setup_method(self):
        import sys, os
        from unittest.mock import patch, MagicMock
        mock_db = MagicMock()
        mock_db.get_db = MagicMock(return_value=None)
        mock_db.init_database = MagicMock(return_value=None)
        mock_db.test_connection = MagicMock(return_value=True)
        sys.modules['database'] = mock_db
        with patch.dict('sys.modules', {
            'redis': MagicMock(),
            'prometheus_client': MagicMock(),
            'database': mock_db,
        }):
            from main import ThreatAnalyzer
            self.analyzer = ThreatAnalyzer()

    def test_confidence_known_safe_domain(self):
        """Un domaine connu sûr doit augmenter la confiance."""
        components = {
            'scheme': 'https',
            'domain': 'google.com',
            'full_url': 'https://google.com',
        }
        confidence = self.analyzer._calculate_confidence(components, 0.0)
        # google.com est dans known_safe_domains → +0.3 bonus
        assert confidence >= 0.5

    def test_confidence_known_malicious_domain(self):
        """Un domaine connu malveillant avec score élevé doit avoir confiance maximale."""
        components = {
            'scheme': 'https',
            'domain': 'phishing-example.com',
            'full_url': 'https://phishing-example.com',
        }
        confidence = self.analyzer._calculate_confidence(components, 85.0)
        assert confidence >= 0.8

    def test_confidence_capped_at_1(self):
        """La confiance ne doit pas dépasser 1.0."""
        components = {
            'scheme': 'https',
            'domain': 'phishing-example.com',
            'full_url': 'https://phishing-example.com/login/secure/verify',
        }
        confidence = self.analyzer._calculate_confidence(components, 100.0)
        assert confidence <= 1.0


class TestThreatAnalyzerBrandImpersonationFactor:
    """Test du facteur brand_impersonation dans _get_risk_factors."""

    def setup_method(self):
        import sys
        from unittest.mock import MagicMock, patch
        mock_db = MagicMock()
        mock_db.get_db = MagicMock(return_value=None)
        mock_db.init_database = MagicMock(return_value=None)
        mock_db.test_connection = MagicMock(return_value=True)
        sys.modules['database'] = mock_db
        with patch.dict('sys.modules', {
            'redis': MagicMock(),
            'prometheus_client': MagicMock(),
            'database': mock_db,
        }):
            from main import ThreatAnalyzer
            self.analyzer = ThreatAnalyzer()

    def test_brand_impersonation_in_risk_factors(self):
        """paypal-fake.com doit déclencher le facteur brand_impersonation."""
        components = {
            'scheme': 'https',
            'domain': 'paypal-login-verify.com',
            'full_url': 'https://paypal-login-verify.com',
        }
        factors = self.analyzer._get_risk_factors(components)
        assert "brand_impersonation" in factors

    def test_no_brand_impersonation_for_real_brand(self):
        """Un domaine de marque réel ne doit pas déclencher brand_impersonation."""
        components = {
            'scheme': 'https',
            'domain': 'paypal.com',
            'full_url': 'https://paypal.com',
        }
        factors = self.analyzer._get_risk_factors(components)
        assert "brand_impersonation" not in factors


class TestThreatAnalyzerExceptionPaths:
    """Tests pour les chemins d'exception de ThreatAnalyzer."""

    def setup_method(self):
        import sys
        from unittest.mock import MagicMock, patch
        mock_db = MagicMock()
        mock_db.get_db = MagicMock(return_value=None)
        mock_db.init_database = MagicMock(return_value=None)
        mock_db.test_connection = MagicMock(return_value=True)
        sys.modules['database'] = mock_db
        with patch.dict('sys.modules', {
            'redis': MagicMock(),
            'prometheus_client': MagicMock(),
            'database': mock_db,
        }):
            from main import ThreatAnalyzer
            self.analyzer = ThreatAnalyzer()

    def test_parse_url_exception_returns_fallback(self):
        """_parse_url doit retourner un dict minimal si urlparse lève une exception."""
        from unittest.mock import patch
        with patch('urllib.parse.urlparse', side_effect=Exception("Parse error")):
            result = self.analyzer._parse_url("https://example.com")
        assert 'full_url' in result

    def test_analyze_url_exception_returns_default_response(self):
        """analyze_url doit retourner une réponse par défaut si une exception se produit."""
        from unittest.mock import patch
        with patch.object(self.analyzer, '_parse_url', side_effect=Exception("Crash")):
            result = self.analyzer.analyze_url("https://example.com", {})
        assert result.threat_level == "UNKNOWN"
        assert result.confidence == 0.0
