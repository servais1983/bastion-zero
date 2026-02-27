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
    # first() retourne un objet avec des attributs JSON-sérialisables pour /validation/submit
    mock_report_first = MagicMock()
    mock_report_first.id = "rpt_test123"
    mock_report_first.status = "pending"
    mock_report_first.evidence_data = {}
    mock_query_chain.first.return_value = mock_report_first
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
    mock_threat_report.user_id_hash = "mock_user_hash"
    mock_threat_report.geographic_region = "EU"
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


class TestValidationQueueEndpoint:
    """Tests pour l'endpoint GET /api/v1/validation/queue"""

    def test_queue_returns_200(self, app_client):
        response = app_client.get("/api/v1/validation/queue")
        assert response.status_code == 200

    def test_queue_returns_success_status(self, app_client):
        response = app_client.get("/api/v1/validation/queue")
        data = response.json()
        assert data["status"] == "success"

    def test_queue_returns_reports_list(self, app_client):
        response = app_client.get("/api/v1/validation/queue")
        data = response.json()
        assert "reports" in data["data"]
        assert isinstance(data["data"]["reports"], list)

    def test_queue_returns_total_count(self, app_client):
        response = app_client.get("/api/v1/validation/queue")
        data = response.json()
        assert "total_count" in data["data"]

    def test_queue_returns_metadata(self, app_client):
        response = app_client.get("/api/v1/validation/queue")
        data = response.json()
        assert "queue_metadata" in data["data"]
        assert "last_updated" in data["data"]["queue_metadata"]

    def test_queue_default_limit(self, app_client):
        response = app_client.get("/api/v1/validation/queue")
        assert response.status_code == 200

    def test_queue_custom_limit(self, app_client):
        response = app_client.get("/api/v1/validation/queue?limit=5")
        assert response.status_code == 200


class TestSubmitValidationEndpoint:
    """Tests pour l'endpoint POST /api/v1/validation/submit"""

    def get_valid_validation(self, decision="confirm_threat"):
        return {
            "report_id": "rpt_test123",
            "decision": decision,
            "validator_notes": "Confirmed after manual review"
        }

    def test_submit_validation_returns_200(self, app_client):
        response = app_client.post(
            "/api/v1/validation/submit",
            json=self.get_valid_validation("confirm_threat")
        )
        assert response.status_code == 200

    def test_submit_validation_confirm_threat(self, app_client):
        response = app_client.post(
            "/api/v1/validation/submit",
            json=self.get_valid_validation("confirm_threat")
        )
        data = response.json()
        assert data["status"] == "success"
        assert data["data"]["decision"] == "confirm_threat"

    def test_submit_validation_reject_false_positive(self, app_client):
        response = app_client.post(
            "/api/v1/validation/submit",
            json=self.get_valid_validation("reject_false_positive")
        )
        data = response.json()
        assert data["status"] == "success"
        assert data["data"]["decision"] == "reject_false_positive"

    def test_submit_validation_returns_report_id(self, app_client):
        response = app_client.post(
            "/api/v1/validation/submit",
            json=self.get_valid_validation()
        )
        data = response.json()
        assert "report_id" in data["data"]

    def test_submit_validation_returns_new_status(self, app_client):
        response = app_client.post(
            "/api/v1/validation/submit",
            json=self.get_valid_validation("confirm_threat")
        )
        data = response.json()
        assert "new_status" in data["data"]
        assert data["data"]["new_status"] == "confirmed"

    def test_submit_validation_reject_returns_rejected_status(self, app_client):
        response = app_client.post(
            "/api/v1/validation/submit",
            json=self.get_valid_validation("reject_false_positive")
        )
        data = response.json()
        assert data["data"]["new_status"] == "rejected"

    def test_submit_validation_returns_processed_at(self, app_client):
        response = app_client.post(
            "/api/v1/validation/submit",
            json=self.get_valid_validation()
        )
        data = response.json()
        assert "processed_at" in data["data"]

    def test_submit_validation_missing_report_id_returns_422(self, app_client):
        response = app_client.post(
            "/api/v1/validation/submit",
            json={"decision": "confirm_threat"}
        )
        assert response.status_code == 422

    def test_submit_validation_missing_decision_returns_422(self, app_client):
        response = app_client.post(
            "/api/v1/validation/submit",
            json={"report_id": "rpt_123"}
        )
        assert response.status_code == 422

    def test_submit_validation_without_notes(self, app_client):
        response = app_client.post(
            "/api/v1/validation/submit",
            json={"report_id": "rpt_456", "decision": "confirm_threat"}
        )
        assert response.status_code == 200


class TestValidationWithNullDb:
    """Tests pour les endpoints de validation avec db=None (mode développement)."""

    @pytest.fixture
    def null_db_client(self, app_client):
        """Remplace temporairement get_db par None pour couvrir le mode dégradé."""
        from main import app, get_db

        # Sauvegarder l'override existant
        previous_override = app.dependency_overrides.get(get_db)

        def override_get_db_none():
            return None

        app.dependency_overrides[get_db] = override_get_db_none
        with patch('main.DATABASE_AVAILABLE', False):
            yield app_client
        # Restaurer l'override précédent
        if previous_override is not None:
            app.dependency_overrides[get_db] = previous_override
        elif get_db in app.dependency_overrides:
            del app.dependency_overrides[get_db]

    def test_validation_queue_null_db(self, null_db_client):
        """Validation queue avec db=None doit retourner des données mock."""
        response = null_db_client.get("/api/v1/validation/queue")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "success"
        assert "reports" in data["data"]

    def test_submit_validation_null_db_confirm(self, null_db_client):
        """Submit validation avec db=None doit simuler la validation."""
        response = null_db_client.post(
            "/api/v1/validation/submit",
            json={"report_id": "rpt_dev_123", "decision": "confirm_threat"}
        )
        assert response.status_code == 200
        data = response.json()
        assert data["data"]["new_status"] == "confirmed"

    def test_submit_validation_null_db_reject(self, null_db_client):
        """Submit validation avec db=None pour rejet."""
        response = null_db_client.post(
            "/api/v1/validation/submit",
            json={"report_id": "rpt_dev_456", "decision": "reject_false_positive"}
        )
        assert response.status_code == 200
        data = response.json()
        assert data["data"]["new_status"] == "rejected"


class TestSubmitValidationEdgeCases:
    """Tests pour les cas limites de submit_validation."""

    def test_submit_validation_report_not_found(self, app_client):
        """submit_validation doit retourner 404 si le rapport n'existe pas."""
        from main import app, get_db

        # Sauvegarder l'override existant
        previous = app.dependency_overrides.get(get_db)

        mock_db = MagicMock()
        mock_chain = MagicMock()
        mock_chain.filter.return_value = mock_chain
        mock_chain.first.return_value = None  # Rapport introuvable
        mock_db.query.return_value = mock_chain

        def override_not_found():
            return mock_db

        app.dependency_overrides[get_db] = override_not_found
        try:
            response = app_client.post(
                "/api/v1/validation/submit",
                json={"report_id": "nonexistent_id", "decision": "confirm_threat"}
            )
            assert response.status_code == 404
        finally:
            # Restaurer l'override précédent
            if previous is not None:
                app.dependency_overrides[get_db] = previous
            elif get_db in app.dependency_overrides:
                del app.dependency_overrides[get_db]

    def test_submit_validation_invalid_decision(self, app_client):
        """submit_validation doit retourner 400 pour une décision invalide."""
        response = app_client.post(
            "/api/v1/validation/submit",
            json={"report_id": "rpt_test123", "decision": "invalid_decision"}
        )
        assert response.status_code == 400


class TestStatsEndpointDetailed:
    """Tests détaillés pour /api/v1/stats"""

    def test_stats_has_network_health(self, app_client):
        response = app_client.get("/api/v1/stats")
        data = response.json()
        assert "network_health" in data["data"]

    def test_stats_has_threat_statistics(self, app_client):
        response = app_client.get("/api/v1/stats")
        data = response.json()
        assert "threat_statistics" in data["data"]

    def test_stats_has_community_metrics(self, app_client):
        response = app_client.get("/api/v1/stats")
        data = response.json()
        assert "community_metrics" in data["data"]

    def test_stats_has_threat_trends(self, app_client):
        response = app_client.get("/api/v1/stats")
        data = response.json()
        assert "threat_trends" in data["data"]

    def test_stats_network_health_fields(self, app_client):
        response = app_client.get("/api/v1/stats")
        nh = response.json()["data"]["network_health"]
        assert "active_clients" in nh
        assert "uptime_percentage" in nh


class TestAPIErrorPaths:
    """Tests pour les chemins d'exception des endpoints API."""

    def test_check_url_internal_error(self, app_client):
        """check_url doit retourner 500 si une exception non gérée se produit."""
        from main import threat_analyzer
        with patch.object(threat_analyzer, 'analyze_url', side_effect=Exception("Crash")):
            response = app_client.post(
                "/api/v1/check-url",
                json={
                    "url": "https://example.com",
                    "context": {
                        "timestamp": datetime.now().isoformat(),
                        "user_agent_hash": "abc",
                        "client_version": "1.0.0"
                    }
                }
            )
        assert response.status_code == 500

    def test_report_threat_internal_error(self, app_client):
        """report_threat doit retourner 500 si db.add lève une exception."""
        from main import app, get_db

        previous = app.dependency_overrides.get(get_db)
        error_db = MagicMock()
        error_db.add.side_effect = Exception("DB write error")

        def override_error_db():
            return error_db

        app.dependency_overrides[get_db] = override_error_db
        try:
            response = app_client.post(
                "/api/v1/report-threat",
                json={
                    "threat_data": {
                        "type": "phishing",
                        "url": "https://phishing-test.com",
                        "detection_method": "ml",
                        "confidence": 0.9
                    },
                    "context": {
                        "client_version": "1.0.0",
                        "detection_timestamp": datetime.now().isoformat(),
                        "user_action": "auto"
                    },
                    "anonymization": {
                        "user_id_hash": "abc123",
                        "session_token": "sess_xyz",
                        "geographic_region": "EU"
                    }
                }
            )
            assert response.status_code == 500
        finally:
            if previous is not None:
                app.dependency_overrides[get_db] = previous
            elif get_db in app.dependency_overrides:
                del app.dependency_overrides[get_db]

    def test_threat_feed_internal_error(self, app_client):
        """threat_feed doit retourner 500 si db lève une exception."""
        from main import app, get_db

        previous = app.dependency_overrides.get(get_db)
        error_db = MagicMock()
        error_db.query.side_effect = Exception("DB query error")

        def override_error_db():
            return error_db

        app.dependency_overrides[get_db] = override_error_db
        try:
            response = app_client.get("/api/v1/threat-feed")
            assert response.status_code == 500
        finally:
            if previous is not None:
                app.dependency_overrides[get_db] = previous
            elif get_db in app.dependency_overrides:
                del app.dependency_overrides[get_db]

    def test_stats_internal_error(self, app_client):
        """stats doit retourner 500 si db lève une exception."""
        from main import app, get_db

        previous = app.dependency_overrides.get(get_db)
        error_db = MagicMock()
        error_db.query.side_effect = Exception("Stats DB error")

        def override_error_db():
            return error_db

        app.dependency_overrides[get_db] = override_error_db
        try:
            response = app_client.get("/api/v1/stats")
            assert response.status_code == 500
        finally:
            if previous is not None:
                app.dependency_overrides[get_db] = previous
            elif get_db in app.dependency_overrides:
                del app.dependency_overrides[get_db]


class TestHealthEndpointException:
    """Tests pour le chemin d'exception du endpoint /health."""

    def test_health_check_exception_returns_500(self, app_client):
        """health_check doit retourner 500 si une exception non gérée se produit."""
        import main
        with patch.object(main, 'test_connection', side_effect=Exception("DB crash")):
            response = app_client.get("/health")
            assert response.status_code == 500


class TestMetricsEndpointEdgeCases:
    """Tests pour les chemins d'erreur et Redis de /metrics."""

    def test_metrics_exception_returns_500(self, app_client):
        """get_metrics doit retourner 500 si generate_latest lève une exception."""
        import main
        with patch.object(main, 'prometheus_client') as mock_pc:
            mock_pc.generate_latest.side_effect = Exception("Prometheus crash")
            response = app_client.get("/metrics")
            assert response.status_code == 500

    def test_metrics_with_redis_available(self, app_client):
        """get_metrics couvre le chemin Redis (lignes 547-552) quand REDIS_AVAILABLE=True."""
        import main
        mock_redis = MagicMock()
        mock_redis.info.return_value = {'keyspace_hits': 100, 'keyspace_misses': 50}
        with patch.object(main, 'REDIS_AVAILABLE', True):
            with patch.object(main, 'redis_client', mock_redis):
                response = app_client.get("/metrics")
                assert response.status_code == 200

    def test_metrics_redis_info_exception(self, app_client):
        """get_metrics couvre le except interne Redis quand info() lève une exception."""
        import main
        mock_redis = MagicMock()
        mock_redis.info.side_effect = Exception("Redis stats error")
        with patch.object(main, 'REDIS_AVAILABLE', True):
            with patch.object(main, 'redis_client', mock_redis):
                response = app_client.get("/metrics")
                assert response.status_code == 200


class TestCheckURLRedisCache:
    """Tests pour les chemins Redis dans /api/v1/check-url."""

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

    def test_check_url_redis_cache_hit(self, app_client):
        """check_url doit retourner le résultat en cache si disponible (lignes 574-577)."""
        import main
        import json
        cached_data = {
            "status": "success",
            "data": {
                "url": "https://example.com",
                "threat_level": "SAFE",
                "threat_types": [],
                "confidence": 0.1,
                "reputation_score": 0.9,
                "recommended_action": "ALLOW",
                "last_updated": datetime.now().isoformat(),
                "sources": [],
                "details": {}
            },
            "metadata": {"processing_time_ms": 5, "cache_hit": True}
        }
        mock_redis = MagicMock()
        mock_redis.get.return_value = json.dumps(cached_data)
        with patch.object(main, 'REDIS_AVAILABLE', True):
            with patch.object(main, 'redis_client', mock_redis):
                response = app_client.post(
                    "/api/v1/check-url",
                    json=self.get_valid_request()
                )
                assert response.status_code == 200
                mock_redis.get.assert_called_once()

    def test_check_url_redis_cache_set(self, app_client):
        """check_url doit mettre en cache le résultat quand REDIS_AVAILABLE=True (ligne 616)."""
        import main
        mock_redis = MagicMock()
        mock_redis.get.return_value = None  # Cache miss
        mock_redis.setex.return_value = True
        with patch.object(main, 'REDIS_AVAILABLE', True):
            with patch.object(main, 'redis_client', mock_redis):
                response = app_client.post(
                    "/api/v1/check-url",
                    json=self.get_valid_request()
                )
                assert response.status_code == 200
                mock_redis.setex.assert_called_once()


class TestValidationQueueException:
    """Tests pour le chemin d'exception de /api/v1/validation/queue."""

    def test_validation_queue_exception_returns_500(self, app_client):
        """La file de validation doit retourner 500 si db.query lève une exception."""
        from main import app, get_db

        previous = app.dependency_overrides.get(get_db)
        error_db = MagicMock()
        error_db.query.side_effect = Exception("Queue DB error")

        def override_error():
            return error_db

        app.dependency_overrides[get_db] = override_error
        try:
            response = app_client.get("/api/v1/validation/queue")
            assert response.status_code == 500
        finally:
            if previous is not None:
                app.dependency_overrides[get_db] = previous
            elif get_db in app.dependency_overrides:
                del app.dependency_overrides[get_db]


class TestSubmitValidationException:
    """Tests pour le chemin d'exception de /api/v1/validation/submit."""

    def test_submit_validation_commit_exception_returns_500(self, app_client):
        """submit_validation doit retourner 500 si db.commit() lève une exception non-HTTP."""
        from main import app, get_db

        previous = app.dependency_overrides.get(get_db)

        error_db = MagicMock()
        mock_chain = MagicMock()
        mock_chain.filter.return_value = mock_chain
        mock_report = MagicMock()
        mock_report.id = "rpt_test123"
        mock_report.status = "pending"
        mock_report.evidence_data = {}
        mock_chain.first.return_value = mock_report
        error_db.query.return_value = mock_chain
        error_db.commit.side_effect = Exception("Commit failed unexpectedly")

        def override_commit_error():
            return error_db

        app.dependency_overrides[get_db] = override_commit_error
        try:
            response = app_client.post(
                "/api/v1/validation/submit",
                json={"report_id": "rpt_test123", "decision": "confirm_threat"}
            )
            assert response.status_code == 500
        finally:
            if previous is not None:
                app.dependency_overrides[get_db] = previous
            elif get_db in app.dependency_overrides:
                del app.dependency_overrides[get_db]


class TestValidationHtmlPage:
    """Tests pour le endpoint GET /validation (page HTML)."""

    def test_validation_page_no_db_returns_200(self, app_client):
        """La page /validation sans DB doit retourner 200 avec des données mock."""
        import main
        from fastapi.responses import HTMLResponse

        with patch.object(main, 'templates') as mock_templates:
            mock_templates.TemplateResponse.return_value = HTMLResponse(
                "<html><body>Validation Page</body></html>"
            )
            with patch.object(main, 'DATABASE_AVAILABLE', False):
                response = app_client.get("/validation")
                assert response.status_code == 200
                mock_templates.TemplateResponse.assert_called_once()

    def test_validation_page_with_db_returns_200(self, app_client):
        """La page /validation avec DB doit retourner 200."""
        import main
        from fastapi.responses import HTMLResponse

        with patch.object(main, 'templates') as mock_templates:
            mock_templates.TemplateResponse.return_value = HTMLResponse(
                "<html><body>Validation with DB</body></html>"
            )
            response = app_client.get("/validation")
            assert response.status_code == 200

    def test_validation_page_template_exception_returns_500(self, app_client):
        """La page /validation doit retourner 500 si le rendu du template échoue."""
        import main

        with patch.object(main, 'templates') as mock_templates:
            mock_templates.TemplateResponse.side_effect = Exception("Template render error")
            response = app_client.get("/validation")
            assert response.status_code == 500


class TestProcessThreatReport:
    """Tests pour la fonction asynchrone process_threat_report."""

    def test_process_existing_report(self, app_client):
        """process_threat_report doit mettre à jour le statut d'un rapport existant."""
        import main
        import asyncio
        from unittest.mock import AsyncMock

        main.threat_db.reports["proc_test_001"] = {
            "status": "pending",
            "url": "https://test.com"
        }

        with patch('asyncio.sleep', new_callable=AsyncMock):
            asyncio.run(main.process_threat_report("proc_test_001"))

        assert main.threat_db.reports["proc_test_001"]["status"] == "processed"
        assert "processed_at" in main.threat_db.reports["proc_test_001"]

    def test_process_nonexistent_report(self, app_client):
        """process_threat_report ne doit pas lever d'exception pour un rapport inexistant."""
        import main
        import asyncio
        from unittest.mock import AsyncMock

        with patch('asyncio.sleep', new_callable=AsyncMock):
            asyncio.run(main.process_threat_report("nonexistent_xyz_999"))

    def test_process_report_exception_handled(self, app_client):
        """process_threat_report doit gérer les exceptions internes silencieusement."""
        import main
        import asyncio

        async def raise_on_sleep(*args):
            raise Exception("Async crash")

        with patch('asyncio.sleep', side_effect=raise_on_sleep):
            asyncio.run(main.process_threat_report("error_test_001"))


class TestApiKeyAuthentication:
    """Tests pour la vérification de la clé API (lignes 124-125)."""

    def test_valid_api_key_accepted(self, app_client):
        """Une clé API valide doit être acceptée."""
        import main
        with patch.object(main, 'REQUIRE_API_KEY', True):
            with patch.object(main, 'API_KEY', 'correct-test-key-abc123'):
                response = app_client.get(
                    "/api/v1/validation/queue",
                    headers={"X-API-Key": "correct-test-key-abc123"}
                )
                assert response.status_code == 200

    def test_wrong_api_key_returns_401(self, app_client):
        """Une clé API incorrecte doit retourner 401 (lignes 124-125)."""
        import main
        with patch.object(main, 'REQUIRE_API_KEY', True):
            with patch.object(main, 'API_KEY', 'correct-test-key-abc123'):
                response = app_client.get(
                    "/api/v1/validation/queue",
                    headers={"X-API-Key": "wrong-key"}
                )
                assert response.status_code == 401

    def test_missing_api_key_returns_401(self, app_client):
        """Une requête sans clé API doit retourner 401."""
        import main
        with patch.object(main, 'REQUIRE_API_KEY', True):
            with patch.object(main, 'API_KEY', 'correct-test-key-abc123'):
                response = app_client.get("/api/v1/validation/queue")
                assert response.status_code == 401


class TestSecurityHeaders:
    """Tests pour les en-têtes de sécurité HTTP."""

    def test_standard_security_headers_present(self, app_client):
        """Les en-têtes de sécurité standard doivent être présents."""
        response = app_client.get("/")
        assert response.headers.get("X-Content-Type-Options") == "nosniff"
        assert response.headers.get("X-Frame-Options") == "DENY"
        assert response.headers.get("X-XSS-Protection") == "1; mode=block"
        assert "Referrer-Policy" in response.headers

    def test_hsts_header_in_production(self, app_client):
        """L'en-tête HSTS doit être présent en mode production (ligne 167)."""
        import main
        with patch.object(main, '_is_production', True):
            response = app_client.get("/")
            assert "Strict-Transport-Security" in response.headers
            assert "max-age=31536000" in response.headers["Strict-Transport-Security"]

    def test_no_hsts_in_development(self, app_client):
        """L'en-tête HSTS ne doit pas être présent en développement."""
        import main
        with patch.object(main, '_is_production', False):
            response = app_client.get("/")
            assert "Strict-Transport-Security" not in response.headers
