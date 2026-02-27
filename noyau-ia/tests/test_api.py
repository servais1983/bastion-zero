#!/usr/bin/env python3
"""
Tests d'intégration pour les endpoints API FastAPI de Bastion Zero
"""

import pytest
import sys
import os
from datetime import datetime
from unittest.mock import patch, MagicMock

# Ajouter le répertoire parent au path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture(scope="module")
def app_client():
    """Fixture qui crée un client de test FastAPI avec les dépendances mockées."""
    mock_redis = MagicMock()
    mock_redis.from_url = MagicMock(return_value=MagicMock())

    mock_prometheus = MagicMock()
    mock_prometheus.Counter = MagicMock(return_value=MagicMock())
    mock_prometheus.Histogram = MagicMock(return_value=MagicMock())
    mock_prometheus.Gauge = MagicMock(return_value=MagicMock())
    mock_prometheus.Summary = MagicMock(return_value=MagicMock())
    mock_prometheus.generate_latest = MagicMock(return_value=b"# metrics\n")

    mock_db_module = MagicMock()
    mock_db_module.init_database = MagicMock(return_value=None)
    mock_db_module.test_connection = MagicMock(return_value=True)

    # Créer un objet de session DB avec une chaîne de requête correcte
    mock_db_obj = MagicMock()
    mock_query_chain = MagicMock()
    mock_query_chain.filter.return_value = mock_query_chain
    mock_query_chain.order_by.return_value = mock_query_chain
    mock_query_chain.limit.return_value = mock_query_chain
    mock_query_chain.all.return_value = []
    mock_query_chain.count.return_value = 0
    mock_db_obj.query.return_value = mock_query_chain
    mock_db_obj.add = MagicMock()
    mock_db_obj.commit = MagicMock()
    mock_db_obj.refresh = MagicMock()

    # Créer des mocks pour ThreatReportDB et ThreatDetectionDB
    mock_threat_report = MagicMock()
    mock_threat_report.id = "test_report_id"
    mock_threat_report.url = "https://example.com"
    mock_threat_report.report_type = "phishing"
    mock_threat_report.confidence = 0.9
    mock_threat_report.status = "pending"
    mock_threat_report.reported_at = datetime.now()
    mock_threat_report.evidence_data = {"description": "Test"}
    mock_db_module.ThreatReportDB = MagicMock(return_value=mock_threat_report)
    mock_db_module.ThreatDetectionDB = MagicMock(return_value=mock_threat_report)

    with patch.dict('sys.modules', {
        'redis': mock_redis,
        'prometheus_client': mock_prometheus,
        'database': mock_db_module,
        'structlog': MagicMock(),
        'sentry_sdk': MagicMock(),
        'celery': MagicMock(),
    }):
        from fastapi.testclient import TestClient
        from main import app, get_db

        # Patcher desc pour éviter les problèmes avec les MagicMocks SQLAlchemy
        with patch('main.desc', return_value=MagicMock()):
            def override_get_db():
                return mock_db_obj

            app.dependency_overrides[get_db] = override_get_db
            client = TestClient(app)
            yield client
            app.dependency_overrides.clear()


class TestRootEndpoint:
    """Tests pour l'endpoint racine GET /"""

    def test_root_returns_200(self, app_client):
        response = app_client.get("/")
        assert response.status_code == 200

    def test_root_returns_correct_message(self, app_client):
        response = app_client.get("/")
        data = response.json()
        assert "message" in data
        assert "Bastion Zero" in data["message"]

    def test_root_returns_version(self, app_client):
        response = app_client.get("/")
        data = response.json()
        assert "version" in data
        assert data["version"] == "1.0.0"

    def test_root_returns_status(self, app_client):
        response = app_client.get("/")
        data = response.json()
        assert "status" in data
        assert data["status"] == "operational"

    def test_root_returns_endpoints(self, app_client):
        response = app_client.get("/")
        data = response.json()
        assert "endpoints" in data
        assert "health" in data["endpoints"]
        assert "check_url" in data["endpoints"]
        assert "stats" in data["endpoints"]

    def test_root_returns_documentation_link(self, app_client):
        response = app_client.get("/")
        data = response.json()
        assert "documentation" in data


class TestHealthEndpoint:
    """Tests pour l'endpoint GET /health"""

    def test_health_returns_200(self, app_client):
        response = app_client.get("/health")
        assert response.status_code == 200

    def test_health_returns_status_healthy(self, app_client):
        response = app_client.get("/health")
        data = response.json()
        assert "status" in data
        assert data["status"] == "healthy"

    def test_health_returns_timestamp(self, app_client):
        response = app_client.get("/health")
        data = response.json()
        assert "timestamp" in data

    def test_health_returns_database_status(self, app_client):
        response = app_client.get("/health")
        data = response.json()
        assert "database" in data

    def test_health_returns_redis_status(self, app_client):
        response = app_client.get("/health")
        data = response.json()
        assert "redis" in data

    def test_health_returns_ai_models_status(self, app_client):
        response = app_client.get("/health")
        data = response.json()
        assert "ai_models" in data


class TestCheckURLEndpoint:
    """Tests pour l'endpoint POST /api/v1/check-url"""

    def get_valid_request(self, url="https://example.com"):
        return {
            "url": url,
            "context": {
                "timestamp": datetime.now().isoformat(),
                "user_agent_hash": "abc123hash",
                "client_version": "1.0.0",
                "local_analysis": {
                    "riskScore": 0,
                    "suspiciousElementsCount": 0,
                    "hasFormFields": False,
                    "hasExternalLinks": False,
                    "hasSuspiciousScripts": False
                }
            }
        }

    def test_check_url_returns_200(self, app_client):
        response = app_client.post("/api/v1/check-url", json=self.get_valid_request())
        assert response.status_code == 200

    def test_check_url_returns_success_status(self, app_client):
        response = app_client.post("/api/v1/check-url", json=self.get_valid_request())
        data = response.json()
        assert data["status"] == "success"

    def test_check_url_returns_threat_level(self, app_client):
        response = app_client.post("/api/v1/check-url", json=self.get_valid_request())
        data = response.json()
        assert "threat_level" in data["data"]
        assert data["data"]["threat_level"] in ["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

    def test_check_url_returns_confidence(self, app_client):
        response = app_client.post("/api/v1/check-url", json=self.get_valid_request())
        data = response.json()
        assert "confidence" in data["data"]
        confidence = data["data"]["confidence"]
        assert 0.0 <= confidence <= 1.0

    def test_check_url_returns_recommended_action(self, app_client):
        response = app_client.post("/api/v1/check-url", json=self.get_valid_request())
        data = response.json()
        assert "recommended_action" in data["data"]
        assert data["data"]["recommended_action"] in ["ALLOW", "WARN", "BLOCK"]

    def test_check_url_returns_reputation_score(self, app_client):
        response = app_client.post("/api/v1/check-url", json=self.get_valid_request())
        data = response.json()
        assert "reputation_score" in data["data"]

    def test_check_url_returns_metadata(self, app_client):
        response = app_client.post("/api/v1/check-url", json=self.get_valid_request())
        data = response.json()
        assert "metadata" in data
        assert "processing_time_ms" in data["metadata"]

    def test_check_url_missing_url_returns_422(self, app_client):
        response = app_client.post("/api/v1/check-url", json={
            "context": {
                "timestamp": datetime.now().isoformat(),
                "user_agent_hash": "abc123",
                "client_version": "1.0.0"
            }
        })
        assert response.status_code == 422

    def test_check_url_invalid_url_returns_422(self, app_client):
        request = self.get_valid_request("not-a-url")
        response = app_client.post("/api/v1/check-url", json=request)
        assert response.status_code == 422

    def test_check_url_known_malicious_domain(self, app_client):
        response = app_client.post(
            "/api/v1/check-url",
            json=self.get_valid_request("https://phishing-example.com")
        )
        data = response.json()
        assert data["status"] == "success"
        assert data["data"]["threat_level"] in ["HIGH", "CRITICAL"]


class TestReportThreatEndpoint:
    """Tests pour l'endpoint POST /api/v1/report-threat"""

    def get_valid_report(self, threat_type="phishing"):
        return {
            "threat_data": {
                "type": threat_type,
                "url": "https://phishing-example.com",
                "detection_method": "ml_analysis",
                "confidence": 0.95
            },
            "context": {
                "client_version": "1.0.0",
                "detection_timestamp": datetime.now().isoformat(),
                "user_action": "auto_detected",
                "additional_evidence": {}
            },
            "anonymization": {
                "user_id_hash": "abc123def456",
                "session_token": "sess_xyz789",
                "geographic_region": "EU"
            }
        }

    def test_report_threat_returns_200(self, app_client):
        response = app_client.post("/api/v1/report-threat", json=self.get_valid_report())
        assert response.status_code == 200

    def test_report_threat_returns_success_status(self, app_client):
        response = app_client.post("/api/v1/report-threat", json=self.get_valid_report())
        data = response.json()
        assert data["status"] == "success"

    def test_report_threat_returns_report_id(self, app_client):
        response = app_client.post("/api/v1/report-threat", json=self.get_valid_report())
        data = response.json()
        assert "report_id" in data["data"]
        assert data["data"]["report_id"].startswith("rpt_")

    def test_report_threat_returns_accepted_status(self, app_client):
        response = app_client.post("/api/v1/report-threat", json=self.get_valid_report())
        data = response.json()
        assert data["data"]["status"] == "accepted"

    def test_report_threat_high_priority_for_high_confidence(self, app_client):
        report = self.get_valid_report()
        report["threat_data"]["confidence"] = 0.95
        response = app_client.post("/api/v1/report-threat", json=report)
        data = response.json()
        assert data["data"]["priority"] == "high"

    def test_report_threat_medium_priority_for_low_confidence(self, app_client):
        report = self.get_valid_report()
        report["threat_data"]["confidence"] = 0.5
        response = app_client.post("/api/v1/report-threat", json=report)
        data = response.json()
        assert data["data"]["priority"] == "medium"

    def test_report_threat_missing_threat_data_returns_422(self, app_client):
        response = app_client.post("/api/v1/report-threat", json={
            "context": {},
            "anonymization": {}
        })
        assert response.status_code == 422

    def test_report_false_positive(self, app_client):
        response = app_client.post(
            "/api/v1/report-threat",
            json=self.get_valid_report("false_positive_report")
        )
        assert response.status_code == 200

    def test_report_threat_returns_community_impact(self, app_client):
        response = app_client.post("/api/v1/report-threat", json=self.get_valid_report())
        data = response.json()
        assert "community_impact" in data["data"]


class TestThreatFeedEndpoint:
    """Tests pour l'endpoint GET /api/v1/threat-feed"""

    def test_threat_feed_returns_200(self, app_client):
        response = app_client.get("/api/v1/threat-feed")
        assert response.status_code == 200

    def test_threat_feed_returns_success_status(self, app_client):
        response = app_client.get("/api/v1/threat-feed")
        data = response.json()
        assert data["status"] == "success"

    def test_threat_feed_returns_threats_list(self, app_client):
        response = app_client.get("/api/v1/threat-feed")
        data = response.json()
        assert "threats" in data["data"]
        assert isinstance(data["data"]["threats"], list)

    def test_threat_feed_returns_pagination(self, app_client):
        response = app_client.get("/api/v1/threat-feed")
        data = response.json()
        assert "pagination" in data["data"]
        assert "total_count" in data["data"]["pagination"]
        assert "per_page" in data["data"]["pagination"]

    def test_threat_feed_returns_feed_metadata(self, app_client):
        response = app_client.get("/api/v1/threat-feed")
        data = response.json()
        assert "feed_metadata" in data["data"]
        assert "last_updated" in data["data"]["feed_metadata"]

    def test_threat_feed_default_limit(self, app_client):
        response = app_client.get("/api/v1/threat-feed")
        data = response.json()
        assert data["data"]["pagination"]["per_page"] == 100

    def test_threat_feed_custom_limit(self, app_client):
        response = app_client.get("/api/v1/threat-feed?limit=10")
        data = response.json()
        assert data["data"]["pagination"]["per_page"] == 10


class TestStatsEndpoint:
    """Tests pour l'endpoint GET /api/v1/stats"""

    def test_stats_returns_200(self, app_client):
        response = app_client.get("/api/v1/stats")
        assert response.status_code == 200

    def test_stats_returns_success_status(self, app_client):
        response = app_client.get("/api/v1/stats")
        data = response.json()
        assert data["status"] == "success"

    def test_stats_returns_data(self, app_client):
        response = app_client.get("/api/v1/stats")
        data = response.json()
        assert "data" in data


class TestMetricsEndpoint:
    """Tests pour l'endpoint GET /metrics"""

    def test_metrics_returns_200(self, app_client):
        response = app_client.get("/metrics")
        assert response.status_code == 200
