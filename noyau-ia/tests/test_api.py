import pytest
from fastapi.testclient import TestClient
import sys
import os

# Ajouter le répertoire parent au path pour pouvoir importer main
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from main import app

# On crée un client de test qui peut appeler notre API
client = TestClient(app)

def test_health_check():
    """
    Teste l'endpoint de vérification de santé.
    """
    response = client.get("/health")
    # On vérifie que la réponse est "200 OK"
    assert response.status_code == 200
    # On vérifie que le contenu de la réponse contient les champs attendus
    data = response.json()
    assert "status" in data
    assert "database" in data
    assert "ai_models" in data
    assert data["status"] == "healthy"

def test_stats_endpoint():
    """
    Teste l'endpoint de statistiques.
    """
    response = client.get("/api/v1/stats")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert "data" in data
    assert "community_metrics" in data["data"]

def test_check_safe_url():
    """
    Teste l'endpoint de vérification avec une URL connue pour être sûre.
    """
    safe_url = "https://www.wikipedia.org"
    response = client.post(
        "/api/v1/check-url",
        json={
            "url": safe_url,
            "context": {
                "timestamp": "2025-07-01T10:30:00Z",
                "user_agent_hash": "test_hash",
                "client_version": "1.0.0"
            }
        }
    )
    assert response.status_code == 200
    data = response.json()["data"]
    # Pour une URL sûre, on s'attend à une recommandation "ALLOW"
    assert data["recommended_action"] == "ALLOW"
    assert data["threat_level"] in ["SAFE", "LOW"]

def test_check_phishing_url():
    """
    Teste l'endpoint de vérification avec une URL suspecte.
    """
    phishing_url = "http://fake-bank-login.com"
    response = client.post(
        "/api/v1/check-url",
        json={
            "url": phishing_url,
            "context": {
                "timestamp": "2025-07-01T10:30:00Z",
                "user_agent_hash": "test_hash",
                "client_version": "1.0.0"
            }
        }
    )
    assert response.status_code == 200
    data = response.json()["data"]
    # Pour une URL suspecte, on s'attend à une recommandation "BLOCK"
    assert data["recommended_action"] == "BLOCK"
    assert data["threat_level"] in ["HIGH", "CRITICAL"]

def test_report_threat():
    """
    Teste l'endpoint de signalement de menace.
    """
    threat_data = {
        "url": "https://test-malicious-site.com",
        "evidence": {
            "type": "phishing",
            "description": "Site de phishing test",
            "includeScreenshot": False,
            "additionalEvidence": {
                "userAgent": "test-agent",
                "timestamp": "2025-07-01T10:30:00Z",
                "pageTitle": "Test Page"
            }
        }
    }
    
    response = client.post("/api/v1/report-threat", json=threat_data)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert "report_id" in data["data"]

def test_invalid_url_format():
    """
    Teste la gestion des URLs invalides.
    """
    invalid_url = "not-a-valid-url"
    response = client.post(
        "/api/v1/check-url",
        json={
            "url": invalid_url,
            "context": {
                "timestamp": "2025-07-01T10:30:00Z",
                "user_agent_hash": "test_hash",
                "client_version": "1.0.0"
            }
        }
    )
    # On s'attend à une erreur 400 pour une URL invalide
    assert response.status_code == 400

def test_missing_url_parameter():
    """
    Teste la gestion des paramètres manquants.
    """
    response = client.post(
        "/api/v1/check-url",
        json={
            "context": {
                "timestamp": "2025-07-01T10:30:00Z",
                "user_agent_hash": "test_hash",
                "client_version": "1.0.0"
            }
        }
    )
    # On s'attend à une erreur 422 pour un paramètre manquant
    assert response.status_code == 422

def test_check_phishing_like_url():
    """
    Teste la vérification d'une URL qui ressemble à du phishing.
    Le modèle devrait la classifier comme "NEGATIVE" (donc malveillante dans notre logique).
    """
    phishing_like_url = "https://your-account-is-suspended-verify-now-secure-login.com"
    response = client.post(
        "/api/v1/check-url",
        json={
            "url": phishing_like_url,
            "context": {
                "timestamp": "2025-07-01T10:30:00Z",
                "user_agent_hash": "test_hash",
                "client_version": "1.0.0"
            }
        }
    )
    assert response.status_code == 200
    data = response.json()["data"]
    # On s'attend à ce que le modèle réagisse négativement
    assert data["threat_level"] in ["HIGH", "CRITICAL"]
    assert data["recommended_action"] == "BLOCK" 