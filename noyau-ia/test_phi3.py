#!/usr/bin/env python3
"""
Test du détecteur Phi-3
"""

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from ml_models import PhishingDetectorPhi3
import logging

# Configuration du logging
logging.basicConfig(level=logging.INFO)

def test_phi3():
    """Test du détecteur Phi-3"""
    print("🛡️  Test du détecteur Phi-3")
    print("=" * 50)
    
    # Créer le détecteur
    detector = PhishingDetectorPhi3()
    
    if not detector.is_ready:
        print("❌ Le détecteur Phi-3 n'est pas prêt")
        return
    
    print("✅ Détecteur Phi-3 initialisé avec succès")
    
    # Tests avec différentes URLs
    test_cases = [
        {
            "url": "https://www.google.com",
            "title": "Google",
            "expected": "SAFE"
        },
        {
            "url": "https://www.g00gle.com/login",
            "title": "Google Login - Verify Your Account",
            "expected": "PHISHING"
        },
        {
            "url": "https://www.paypal-secure.com/verify",
            "title": "PayPal - Account Suspended",
            "expected": "PHISHING"
        }
    ]
    
    for i, test_case in enumerate(test_cases, 1):
        print(f"\n🧪 Test {i}: {test_case['url']}")
        
        result = detector.predict(test_case['url'], test_case['title'])
        
        print(f"   Résultat: {result['is_malicious']}")
        print(f"   Confiance: {result['confidence']:.2f}")
        print(f"   Raisonnement: {result['reasoning']}")
        
        # Vérifier si le résultat correspond à l'attendu
        if result['is_malicious'] and test_case['expected'] == "PHISHING":
            print("   ✅ Résultat correct")
        elif not result['is_malicious'] and test_case['expected'] == "SAFE":
            print("   ✅ Résultat correct")
        else:
            print("   ❌ Résultat inattendu")

if __name__ == "__main__":
    test_phi3() 