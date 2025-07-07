#!/usr/bin/env python3
"""
Test de la base de données Bastion Zero
"""

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

import database
from database import SessionLocal, ThreatReportDB
import hashlib
import time
from datetime import datetime

def test_database():
    """Test de la base de données"""
    print("🛡️  Test de la base de données Bastion Zero")
    print("=" * 50)
    
    # Test de connexion
    print("1. Test de connexion...")
    if database.test_connection():
        print("✅ Connexion réussie")
    else:
        print("❌ Échec de la connexion")
        print("   Assurez-vous que PostgreSQL est en cours d'exécution")
        print("   ou installez Docker et lancez :")
        print("   docker run --name bastionzero-db -e POSTGRES_USER=user -e POSTGRES_PASSWORD=password -e POSTGRES_DB=bastionzero -p 5432:5432 -d postgres")
        return
    
    # Test d'initialisation
    print("\n2. Test d'initialisation...")
    if database.init_database():
        print("✅ Tables créées avec succès")
    else:
        print("❌ Échec de l'initialisation")
        return
    
    # Test d'insertion
    print("\n3. Test d'insertion...")
    try:
        db = SessionLocal()
        
        # Créer un rapport de test
        report_id = hashlib.md5(f"test_url_{time.time()}".encode()).hexdigest()[:16]
        
        test_report = ThreatReportDB(
            id=report_id,
            url="https://test-phishing-site.com",
            report_type="phishing",
            evidence_data={
                "description": "Test de signalement",
                "timestamp": datetime.now().isoformat()
            },
            confidence=0.8,
            user_id_hash="test_user_hash",
            session_token="test_session_token",
            geographic_region="TEST",
            status="pending"
        )
        
        db.add(test_report)
        db.commit()
        db.refresh(test_report)
        
        print(f"✅ Rapport de test inséré avec l'ID: {report_id}")
        
        # Vérifier l'insertion
        retrieved_report = db.query(ThreatReportDB).filter_by(id=report_id).first()
        if retrieved_report:
            print(f"✅ Rapport récupéré: {retrieved_report.url}")
        else:
            print("❌ Rapport non trouvé après insertion")
        
        db.close()
        
    except Exception as e:
        print(f"❌ Erreur lors du test d'insertion: {e}")
        return
    
    print("\n🎉 Tous les tests de base de données sont réussis !")
    print("   Le Noyau IA peut maintenant stocker les données de manière persistante.")

if __name__ == "__main__":
    test_database() 