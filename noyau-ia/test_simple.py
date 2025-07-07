#!/usr/bin/env python3
"""
Test simple de l'API Bastion Zero
Évite les imports problématiques de PyTorch
"""

import requests
import json
import time

def test_health_endpoint():
    """Test de l'endpoint de santé"""
    print("🔍 Test de l'endpoint /health...")
    try:
        response = requests.get("http://localhost:8149/health", timeout=10)
        if response.status_code == 200:
            data = response.json()
            print(f"✅ Serveur en ligne: {data}")
            return True
        else:
            print(f"❌ Erreur HTTP: {response.status_code}")
            return False
    except requests.exceptions.ConnectionError:
        print("❌ Serveur non accessible - lancez 'python main.py' d'abord")
        return False
    except Exception as e:
        print(f"❌ Erreur: {e}")
        return False

def test_stats_endpoint():
    """Test de l'endpoint de statistiques"""
    print("\n📊 Test de l'endpoint /api/v1/stats...")
    try:
        response = requests.get("http://localhost:8149/api/v1/stats", timeout=10)
        if response.status_code == 200:
            data = response.json()
            stats = data.get('data', {}).get('community_metrics', {})
            print(f"✅ Statistiques récupérées:")
            print(f"   • Rapports soumis: {stats.get('reports_submitted_total', 'N/A')}")
            print(f"   • Menaces bloquées: {stats.get('threats_blocked_24h', 'N/A')}")
            print(f"   • Utilisateurs protégés: {stats.get('users_protected_total', 'N/A')}")
            return True
        else:
            print(f"❌ Erreur HTTP: {response.status_code}")
            return False
    except Exception as e:
        print(f"❌ Erreur: {e}")
        return False

def test_url_check():
    """Test de l'endpoint de vérification d'URL"""
    print("\n🔗 Test de l'endpoint /api/v1/check-url...")
    try:
        test_data = {
            "url": "https://www.wikipedia.org",
            "context": {
                "timestamp": "2025-07-01T10:30:00Z",
                "user_agent_hash": "test_hash",
                "client_version": "1.0.0"
            }
        }
        
        response = requests.post(
            "http://localhost:8149/api/v1/check-url",
            json=test_data,
            timeout=10
        )
        
        if response.status_code == 200:
            data = response.json()
            result = data.get('data', {})
            print(f"✅ URL vérifiée:")
            print(f"   • Action recommandée: {result.get('recommended_action', 'N/A')}")
            print(f"   • Niveau de menace: {result.get('threat_level', 'N/A')}")
            print(f"   • Confiance: {result.get('confidence', 'N/A')}")
            return True
        else:
            print(f"❌ Erreur HTTP: {response.status_code}")
            return False
    except Exception as e:
        print(f"❌ Erreur: {e}")
        return False

def test_threat_report():
    """Test de l'endpoint de signalement"""
    print("\n🚨 Test de l'endpoint /api/v1/report-threat...")
    try:
        report_data = {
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
        
        response = requests.post(
            "http://localhost:8149/api/v1/report-threat",
            json=report_data,
            timeout=10
        )
        
        if response.status_code == 200:
            data = response.json()
            print(f"✅ Signalement créé:")
            print(f"   • ID du rapport: {data.get('data', {}).get('report_id', 'N/A')}")
            print(f"   • Statut: {data.get('status', 'N/A')}")
            return True
        else:
            print(f"❌ Erreur HTTP: {response.status_code}")
            return False
    except Exception as e:
        print(f"❌ Erreur: {e}")
        return False

def main():
    """Fonction principale de test"""
    print("🧪 Test de l'API Bastion Zero Noyau IA")
    print("=" * 50)
    
    # Attendre un peu que le serveur soit prêt
    print("⏳ Vérification de la disponibilité du serveur...")
    time.sleep(2)
    
    # Tests
    tests = [
        test_health_endpoint,
        test_stats_endpoint,
        test_url_check,
        test_threat_report
    ]
    
    results = []
    for test in tests:
        try:
            result = test()
            results.append(result)
        except Exception as e:
            print(f"❌ Erreur lors du test: {e}")
            results.append(False)
    
    # Résumé
    print("\n" + "=" * 50)
    print("📋 RÉSUMÉ DES TESTS")
    print("=" * 50)
    
    passed = sum(results)
    total = len(results)
    
    print(f"✅ Tests réussis: {passed}/{total}")
    print(f"❌ Tests échoués: {total - passed}/{total}")
    
    if passed == total:
        print("\n🎉 TOUS LES TESTS SONT PASSÉS !")
        print("   Votre API Bastion Zero fonctionne parfaitement.")
    else:
        print(f"\n⚠️  {total - passed} test(s) ont échoué.")
        print("   Vérifiez les logs du serveur pour plus de détails.")
    
    print("\n🚀 Prochaines étapes:")
    print("   1. Testez l'extension Chrome")
    print("   2. Vérifiez les statistiques en temps réel")
    print("   3. Soumettez quelques rapports de menace")

if __name__ == "__main__":
    main() 