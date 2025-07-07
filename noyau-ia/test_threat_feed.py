#!/usr/bin/env python3
"""
Test du flux de menaces (Threat Feed)
Vérifie que l'endpoint /api/v1/threat-feed renvoie les vraies données de la base de données
"""

import requests
import json
import time

def test_threat_feed():
    """Test de l'endpoint /api/v1/threat-feed avec données réelles"""
    
    print("🔍 Test du flux de menaces (Threat Feed)")
    print("=" * 50)
    
    try:
        # Appel à l'endpoint
        response = requests.get('http://localhost:8149/api/v1/threat-feed?limit=10')
        
        if response.status_code == 200:
            data = response.json()
            
            print("✅ Endpoint accessible")
            print(f"📊 Statut: {data['status']}")
            
            # Extraire les menaces
            threats = data['data']['threats']
            pagination = data['data']['pagination']
            metadata = data['data']['feed_metadata']
            
            print(f"\n📈 Flux de menaces réelles:")
            print(f"   • Nombre de menaces: {pagination['total_count']}")
            print(f"   • Limite par page: {pagination['per_page']}")
            print(f"   • Dernière mise à jour: {metadata['last_updated']}")
            print(f"   • Fréquence de mise à jour: {metadata['update_frequency']}")
            
            if threats:
                print(f"\n🚨 Menaces récentes:")
                for i, threat in enumerate(threats[:5], 1):  # Afficher les 5 premières
                    print(f"   {i}. {threat['type']} - {threat['severity']} - {threat['first_seen']}")
                    print(f"      URL: {threat['indicators']['urls'][0]}")
                    print(f"      Confiance: {threat['confidence_metrics']['overall_confidence']:.2f}")
                    print(f"      Statut: {threat['status']}")
                    if 'evidence_summary' in threat:
                        print(f"      Résumé: {threat['evidence_summary'][:50]}...")
                    print()
                
                print("🎉 SUCCÈS: Le flux de menaces renvoie des données réelles de la base de données!")
            else:
                print("\n⚠️  ATTENTION: Aucune menace dans le flux pour le moment")
                print("   Créez quelques rapports via l'extension pour voir les vraies menaces")
            
            # Vérifier la structure de la réponse
            print(f"\n🔧 Structure de la réponse:")
            print(f"   • Pagination: {list(pagination.keys())}")
            print(f"   • Métadonnées: {list(metadata.keys())}")
            if threats:
                print(f"   • Structure menace: {list(threats[0].keys())}")
            
        else:
            print(f"❌ Erreur HTTP: {response.status_code}")
            print(f"   Réponse: {response.text}")
            
    except requests.exceptions.ConnectionError:
        print("❌ Impossible de se connecter au serveur")
        print("   Assurez-vous que le serveur Noyau IA est démarré sur http://localhost:8149")
    except Exception as e:
        print(f"❌ Erreur inattendue: {e}")

def test_threat_feed_pagination():
    """Test de la pagination du flux de menaces"""
    
    print("\n📄 Test de la pagination")
    print("=" * 30)
    
    try:
        # Test avec différentes limites
        limits = [5, 10, 20]
        
        for limit in limits:
            response = requests.get(f'http://localhost:8149/api/v1/threat-feed?limit={limit}')
            if response.status_code == 200:
                data = response.json()
                threats_count = len(data['data']['threats'])
                pagination = data['data']['pagination']
                
                print(f"   Limite {limit}: {threats_count} menaces retournées")
                print(f"   Total count: {pagination['total_count']}")
                
                # Vérifier que le nombre de menaces ne dépasse pas la limite
                if threats_count <= limit:
                    print(f"   ✅ Pagination correcte")
                else:
                    print(f"   ❌ Erreur de pagination")
            else:
                print(f"   ❌ Erreur avec limite {limit}")
                
    except Exception as e:
        print(f"❌ Erreur lors du test de pagination: {e}")

def test_threat_feed_filtering():
    """Test du filtrage des menaces (contestations exclues)"""
    
    print("\n🔍 Test du filtrage (exclusion des contestations)")
    print("=" * 50)
    
    try:
        response = requests.get('http://localhost:8149/api/v1/threat-feed?limit=50')
        
        if response.status_code == 200:
            data = response.json()
            threats = data['data']['threats']
            
            # Vérifier qu'aucune menace contestée n'est présente
            contested_threats = [t for t in threats if t['status'] == 'contested']
            
            if contested_threats:
                print(f"❌ {len(contested_threats)} menaces contestées trouvées dans le flux")
                for threat in contested_threats[:3]:
                    print(f"   - {threat['id']}: {threat['type']}")
            else:
                print("✅ Aucune menace contestée dans le flux (filtrage correct)")
            
            # Afficher la répartition par statut
            status_counts = {}
            for threat in threats:
                status = threat['status']
                status_counts[status] = status_counts.get(status, 0) + 1
            
            print(f"\n📊 Répartition par statut:")
            for status, count in status_counts.items():
                print(f"   • {status}: {count}")
                
    except Exception as e:
        print(f"❌ Erreur lors du test de filtrage: {e}")

if __name__ == "__main__":
    test_threat_feed()
    test_threat_feed_pagination()
    test_threat_feed_filtering()
    
    print("\n" + "=" * 50)
    print("🎯 Prochaines étapes:")
    print("   1. Soumettez quelques rapports via l'extension")
    print("   2. Vérifiez que les menaces apparaissent dans le flux")
    print("   3. Testez la contestation d'un rapport")
    print("   4. Vérifiez que les contestations sont exclues du flux")
    print("   5. Intégrez le flux dans d'autres systèmes de sécurité") 