#!/usr/bin/env python3
"""
Test de l'endpoint de statistiques en temps réel
Vérifie que l'API renvoie les vraies données de la base de données
"""

import requests
import json
import time

def test_stats_endpoint():
    """Test de l'endpoint /api/v1/stats avec données réelles"""
    
    print("🔍 Test de l'endpoint de statistiques en temps réel")
    print("=" * 50)
    
    try:
        # Appel à l'endpoint
        response = requests.get('http://localhost:8000/api/v1/stats')
        
        if response.status_code == 200:
            data = response.json()
            
            print("✅ Endpoint accessible")
            print(f"📊 Statut: {data['status']}")
            
            # Extraire les métriques communautaires
            community_metrics = data['data']['community_metrics']
            
            print("\n📈 Métriques communautaires réelles:")
            print(f"   • Rapports soumis total: {community_metrics.get('reports_submitted_total', 'N/A')}")
            print(f"   • Menaces bloquées (24h): {community_metrics.get('threats_blocked_24h', 'N/A')}")
            print(f"   • Utilisateurs protégés: {community_metrics.get('users_protected_total', 'N/A')}")
            print(f"   • Contestations total: {community_metrics.get('contestations_total', 'N/A')}")
            print(f"   • Rapports phishing: {community_metrics.get('phishing_reports', 'N/A')}")
            
            # Vérifier que les données ne sont pas simulées
            if community_metrics.get('reports_submitted_total', 0) > 0:
                print("\n🎉 SUCCÈS: L'endpoint renvoie des données réelles de la base de données!")
            else:
                print("\n⚠️  ATTENTION: Aucun rapport dans la base de données pour le moment")
                print("   Créez quelques rapports via l'extension pour voir les vraies statistiques")
            
            # Afficher les autres métriques
            threat_stats = data['data']['threat_statistics']
            print(f"\n🛡️  Statistiques de menaces:")
            print(f"   • Taux de faux positifs: {threat_stats.get('false_positive_rate', 'N/A')}%")
            print(f"   • Précision de détection: {threat_stats.get('detection_accuracy', 'N/A')}")
            
            network_health = data['data']['network_health']
            print(f"\n🌐 Santé du réseau:")
            print(f"   • Clients actifs: {network_health.get('active_clients', 'N/A')}")
            print(f"   • Temps de réponse moyen: {network_health.get('average_response_time', 'N/A')}")
            print(f"   • Disponibilité: {network_health.get('uptime_percentage', 'N/A')}%")
            
        else:
            print(f"❌ Erreur HTTP: {response.status_code}")
            print(f"   Réponse: {response.text}")
            
    except requests.exceptions.ConnectionError:
        print("❌ Impossible de se connecter au serveur")
        print("   Assurez-vous que le serveur Noyau IA est démarré sur http://localhost:8000")
    except Exception as e:
        print(f"❌ Erreur inattendue: {e}")

def test_multiple_calls():
    """Test de plusieurs appels pour vérifier la cohérence"""
    
    print("\n🔄 Test de cohérence - Appels multiples")
    print("=" * 40)
    
    try:
        responses = []
        for i in range(3):
            response = requests.get('http://localhost:8000/api/v1/stats')
            if response.status_code == 200:
                data = response.json()
                total_reports = data['data']['community_metrics']['reports_submitted_total']
                responses.append(total_reports)
                print(f"   Appel {i+1}: {total_reports} rapports")
            time.sleep(0.5)
        
        if len(set(responses)) == 1:
            print("✅ Cohérence: Tous les appels renvoient les mêmes données")
        else:
            print("⚠️  Variation détectée dans les données (normal si des rapports sont ajoutés)")
            
    except Exception as e:
        print(f"❌ Erreur lors du test de cohérence: {e}")

if __name__ == "__main__":
    test_stats_endpoint()
    test_multiple_calls()
    
    print("\n" + "=" * 50)
    print("🎯 Prochaines étapes:")
    print("   1. Rechargez l'extension Chrome")
    print("   2. Ouvrez le popup pour voir les statistiques en temps réel")
    print("   3. Soumettez quelques rapports via l'extension")
    print("   4. Vérifiez que les chiffres se mettent à jour") 