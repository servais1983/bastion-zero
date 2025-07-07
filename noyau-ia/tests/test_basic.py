import pytest
import requests
import time

def test_server_health():
    """
    Teste que le serveur répond sur l'endpoint de santé.
    """
    try:
        response = requests.get("http://localhost:8149/health", timeout=5)
        assert response.status_code == 200
        data = response.json()
        assert "status" in data
        print(f"✅ Serveur en ligne: {data}")
    except requests.exceptions.ConnectionError:
        pytest.skip("Serveur non démarré - lancez 'python main.py' d'abord")
    except Exception as e:
        pytest.fail(f"Erreur lors du test de santé: {e}")

def test_stats_endpoint():
    """
    Teste l'endpoint de statistiques.
    """
    try:
        response = requests.get("http://localhost:8149/api/v1/stats", timeout=5)
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "success"
        assert "community_metrics" in data["data"]
        print(f"✅ Statistiques récupérées: {data['data']['community_metrics']}")
    except requests.exceptions.ConnectionError:
        pytest.skip("Serveur non démarré")
    except Exception as e:
        pytest.fail(f"Erreur lors du test des statistiques: {e}")

def test_api_structure():
    """
    Teste la structure de base de l'API.
    """
    try:
        # Test de l'endpoint racine
        response = requests.get("http://localhost:8149/", timeout=5)
        assert response.status_code == 200
        
        # Test de la documentation
        response = requests.get("http://localhost:8149/docs", timeout=5)
        assert response.status_code == 200
        
        print("✅ Structure API correcte")
    except requests.exceptions.ConnectionError:
        pytest.skip("Serveur non démarré")
    except Exception as e:
        pytest.fail(f"Erreur lors du test de structure: {e}")

def test_error_handling():
    """
    Teste la gestion des erreurs.
    """
    try:
        # Test d'un endpoint inexistant
        response = requests.get("http://localhost:8149/endpoint-inexistant", timeout=5)
        assert response.status_code == 404
        
        print("✅ Gestion d'erreurs correcte")
    except requests.exceptions.ConnectionError:
        pytest.skip("Serveur non démarré")
    except Exception as e:
        pytest.fail(f"Erreur lors du test de gestion d'erreurs: {e}")

if __name__ == "__main__":
    print("🧪 Lancement des tests de base...")
    print("⚠️  Assurez-vous que le serveur est démarré avec 'python main.py'")
    
    # Tests manuels
    test_server_health()
    test_stats_endpoint()
    test_api_structure()
    test_error_handling()
    
    print("✅ Tous les tests de base terminés") 