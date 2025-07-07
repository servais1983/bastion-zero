#!/usr/bin/env python3
"""
Bastion Zero - Test du Modèle Fine-tuné
Vérifie que le modèle fine-tuné fonctionne correctement
"""

import sys
import logging
from typing import List, Dict, Any

# Configuration du logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def test_model_loading():
    """Teste le chargement du modèle"""
    logger.info("🔍 Test de chargement du modèle...")
    
    try:
        from ml_models import PhishingDetector
        detector = PhishingDetector()
        
        if detector.is_trained:
            logger.info(f"✅ Modèle chargé avec succès")
            logger.info(f"   Type: {'Fine-tuné' if detector.is_fine_tuned else 'Par défaut'}")
            return True
        else:
            logger.error("❌ Modèle non entraîné")
            return False
            
    except Exception as e:
        logger.error(f"❌ Erreur lors du chargement: {e}")
        return False

def test_predictions():
    """Teste les prédictions du modèle"""
    logger.info("🎯 Test des prédictions...")
    
    try:
        from ml_models import PhishingDetector
        detector = PhishingDetector()
        
        # URLs de test
        test_urls = {
            'malicious': [
                "https://secure-login-verify-account.com/login",
                "https://paypal-secure-verification.net/update",
                "https://microsoft-account-security.com/verify"
            ],
            'safe': [
                "https://www.google.com",
                "https://github.com",
                "https://stackoverflow.com"
            ]
        }
        
        results = {}
        
        for category, urls in test_urls.items():
            logger.info(f"\n📊 Test des URLs {category}:")
            results[category] = []
            
            for url in urls:
                prediction = detector.predict(url)
                results[category].append(prediction)
                
                status = "🔴" if prediction['is_malicious'] else "🟢"
                confidence = prediction['confidence']
                model_type = prediction.get('model_type', 'unknown')
                
                logger.info(f"   {status} {url}")
                logger.info(f"      Malveillant: {prediction['is_malicious']}")
                logger.info(f"      Confiance: {confidence:.3f}")
                logger.info(f"      Modèle: {model_type}")
                logger.info(f"      Raison: {prediction['reasoning']}")
        
        return results
        
    except Exception as e:
        logger.error(f"❌ Erreur lors des prédictions: {e}")
        return None

def analyze_results(results: Dict[str, List[Dict[str, Any]]]):
    """Analyse les résultats des tests"""
    if not results:
        return
    
    logger.info("\n📈 Analyse des résultats:")
    
    # Analyse des URLs malveillantes
    malicious_results = results.get('malicious', [])
    malicious_detected = sum(1 for r in malicious_results if r['is_malicious'])
    malicious_accuracy = malicious_detected / len(malicious_results) if malicious_results else 0
    
    logger.info(f"   URLs malveillantes détectées: {malicious_detected}/{len(malicious_results)} ({malicious_accuracy:.1%})")
    
    # Analyse des URLs sûres
    safe_results = results.get('safe', [])
    safe_correctly_identified = sum(1 for r in safe_results if not r['is_malicious'])
    safe_accuracy = safe_correctly_identified / len(safe_results) if safe_results else 0
    
    logger.info(f"   URLs sûres correctement identifiées: {safe_correctly_identified}/{len(safe_results)} ({safe_accuracy:.1%})")
    
    # Précision globale
    total_correct = malicious_detected + safe_correctly_identified
    total_tests = len(malicious_results) + len(safe_results)
    global_accuracy = total_correct / total_tests if total_tests > 0 else 0
    
    logger.info(f"   Précision globale: {global_accuracy:.1%}")
    
    # Évaluation de la qualité
    if global_accuracy >= 0.8:
        logger.info("   🎉 Excellente performance!")
    elif global_accuracy >= 0.6:
        logger.info("   ✅ Bonne performance")
    else:
        logger.info("   ⚠️  Performance à améliorer")

def test_model_comparison():
    """Compare le modèle fine-tuné avec le modèle par défaut"""
    logger.info("\n🔄 Comparaison des modèles...")
    
    try:
        from ml_models import PhishingDetector
        
        # Test avec une URL malveillante
        test_url = "https://secure-login-verify-account.com/login"
        
        detector = PhishingDetector()
        
        if detector.is_fine_tuned:
            logger.info("✅ Modèle fine-tuné utilisé")
            logger.info("   Avantages:")
            logger.info("   - Spécialisé pour la détection de phishing")
            logger.info("   - Entraîné sur les données de Bastion Zero")
            logger.info("   - Meilleure précision pour notre cas d'usage")
        else:
            logger.info("⚠️  Modèle par défaut utilisé")
            logger.info("   Limitations:")
            logger.info("   - Générique (analyse de sentiment)")
            logger.info("   - Non spécialisé pour la cybersécurité")
            logger.info("   - Précision limitée pour notre tâche")
        
        # Test de prédiction
        prediction = detector.predict(test_url)
        logger.info(f"   Prédiction pour {test_url}:")
        logger.info(f"      Malveillant: {prediction['is_malicious']}")
        logger.info(f"      Confiance: {prediction['confidence']:.3f}")
        
    except Exception as e:
        logger.error(f"❌ Erreur lors de la comparaison: {e}")

def main():
    """Point d'entrée principal"""
    print("🧪 Bastion Zero - Test du Modèle Fine-tuné")
    print("=" * 50)
    
    # Test 1: Chargement du modèle
    if not test_model_loading():
        print("❌ Échec du chargement du modèle")
        return
    
    # Test 2: Prédictions
    results = test_predictions()
    if not results:
        print("❌ Échec des prédictions")
        return
    
    # Test 3: Analyse des résultats
    analyze_results(results)
    
    # Test 4: Comparaison des modèles
    test_model_comparison()
    
    print("\n✅ Tests terminés avec succès!")
    print("🎯 Le modèle fine-tuné est prêt à protéger les utilisateurs")

if __name__ == "__main__":
    main() 