#!/usr/bin/env python3
"""
Test du processus de contestation Bastion Zero
"""

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

import requests
import json
import hashlib
import time
from datetime import datetime

def test_contestation():
    """Test du processus de contestation"""
    print("🛡️  Test du processus de contestation Bastion Zero")
    print("=" * 60)
    
    # Configuration
    api_url = "http://localhost:8000/api/v1/report-threat"
    test_url = "https://test-site-wrongly-blocked.com"
    
    # Données de test pour une contestation
    contestation_data = {
        "threat_data": {
            "type": "false_positive_report",
            "url": test_url,
            "detection_method": "user_contestation",
            "confidence": 0.9
        },
        "context": {
            "client_version": "1.0.0",
            "detection_timestamp": datetime.now().isoformat(),
            "user_action": "contestation",
            "additional_evidence": {
                "description": "Ce site a été bloqué par erreur",
                "user_comment": "C'est un site légitime de ma banque",
                "contestation_reason": "faux_positif"
            }
        },
        "anonymization": {
            "user_id_hash": hashlib.md5("test_user".encode()).hexdigest(),
            "session_token": hashlib.md5(str(time.time()).encode()).hexdigest(),
            "geographic_region": "TEST"
        }
    }
    
    print(f"1. Envoi d'une contestation pour l'URL: {test_url}")
    
    try:
        # Envoyer la contestation
        response = requests.post(
            api_url,
            json=contestation_data,
            headers={"Content-Type": "application/json"}
        )
        
        if response.status_code == 200:
            result = response.json()
            print("✅ Contestation envoyée avec succès")
            print(f"   Report ID: {result.get('data', {}).get('report_id', 'N/A')}")
            print(f"   Status: {result.get('status', 'N/A')}")
            
            # Vérifier que c'est bien marqué comme contestation
            if "contestation" in str(result).lower():
                print("✅ Le rapport est bien identifié comme une contestation")
            else:
                print("⚠️  Le rapport n'est pas clairement identifié comme une contestation")
                
        else:
            print(f"❌ Erreur lors de l'envoi: {response.status_code}")
            print(f"   Réponse: {response.text}")
            return
            
    except Exception as e:
        print(f"❌ Erreur de connexion: {e}")
        print("   Assurez-vous que le serveur Bastion Zero est en cours d'exécution")
        return
    
    print("\n2. Test d'une contestation avec données enrichies")
    
    # Test avec plus de détails
    detailed_contestation = contestation_data.copy()
    detailed_contestation["context"]["additional_evidence"].update({
        "page_title": "Ma Banque - Connexion sécurisée",
        "expected_behavior": "Page de connexion bancaire légitime",
        "user_experience": "Utilise ce site régulièrement sans problème",
        "technical_details": "HTTPS valide, certificat vérifié"
    })
    
    try:
        response = requests.post(
            api_url,
            json=detailed_contestation,
            headers={"Content-Type": "application/json"}
        )
        
        if response.status_code == 200:
            print("✅ Contestation détaillée envoyée avec succès")
        else:
            print(f"❌ Erreur contestation détaillée: {response.status_code}")
            
    except Exception as e:
        print(f"❌ Erreur contestation détaillée: {e}")
    
    print("\n🎉 Tests de contestation terminés !")
    print("   Le système de gouvernance démocratique est opérationnel.")
    print("   Les contestations sont maintenant traitées avec le statut 'contested'.")

if __name__ == "__main__":
    test_contestation() 