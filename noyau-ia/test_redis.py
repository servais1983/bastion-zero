#!/usr/bin/env python3
"""
Test du cache Redis Bastion Zero
"""

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

import redis
import json
import time
import hashlib

def test_redis():
    """Test du cache Redis"""
    print("🛡️  Test du cache Redis Bastion Zero")
    print("=" * 50)
    
    # Test de connexion Redis
    print("1. Test de connexion Redis...")
    try:
        redis_client = redis.from_url("redis://localhost:6379", decode_responses=True)
        redis_client.ping()
        print("✅ Redis connecté avec succès")
    except Exception as e:
        print(f"❌ Échec de la connexion Redis: {e}")
        print("   Assurez-vous que Redis est en cours d'exécution")
        print("   ou installez Docker et lancez :")
        print("   docker run --name bastionzero-cache -p 6379:6379 -d redis")
        return
    
    # Test d'écriture et lecture
    print("\n2. Test d'écriture et lecture...")
    try:
        test_url = "https://test-site.com"
        cache_key = f"url_analysis:{hashlib.md5(test_url.encode()).hexdigest()}"
        
        # Données de test
        test_data = {
            "status": "success",
            "data": {
                "threat_level": "LOW",
                "confidence": 0.8,
                "recommended_action": "ALLOW"
            },
            "metadata": {
                "cache_hit": False,
                "processing_time_ms": 45
            }
        }
        
        # Écrire dans le cache
        redis_client.set(cache_key, json.dumps(test_data), ex=3600)
        print(f"✅ Données écrites dans le cache avec la clé: {cache_key}")
        
        # Lire depuis le cache
        cached_result = redis_client.get(cache_key)
        if cached_result:
            parsed_data = json.loads(cached_result)
            print(f"✅ Données lues depuis le cache: {parsed_data['data']['threat_level']}")
        else:
            print("❌ Données non trouvées dans le cache")
            return
        
        # Test de performance
        print("\n3. Test de performance...")
        start_time = time.time()
        for i in range(100):
            redis_client.get(cache_key)
        end_time = time.time()
        
        avg_time = (end_time - start_time) / 100 * 1000  # en millisecondes
        print(f"✅ 100 lectures en cache: {avg_time:.2f}ms par requête")
        
        # Test de TTL (Time To Live)
        print("\n4. Test de TTL...")
        ttl_key = "test_ttl"
        redis_client.set(ttl_key, "test_value", ex=5)  # 5 secondes
        ttl = redis_client.ttl(ttl_key)
        print(f"✅ TTL configuré: {ttl} secondes")
        
        # Nettoyer
        redis_client.delete(cache_key, ttl_key)
        print("✅ Tests terminés et nettoyage effectué")
        
    except Exception as e:
        print(f"❌ Erreur lors du test: {e}")
        return
    
    print("\n🎉 Tous les tests Redis sont réussis !")
    print("   Le cache est opérationnel et prêt à optimiser les performances.")

if __name__ == "__main__":
    test_redis() 