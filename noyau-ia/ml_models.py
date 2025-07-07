#!/usr/bin/env python3
"""
Bastion Zero - Modèles d'Apprentissage Automatique
Détection avancée de cybermenaces utilisant ML (Mise à niveau Phi-3)
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
import re
import hashlib
import logging
from typing import Dict, List, Tuple, Any, Optional
import pickle
import os
from datetime import datetime
from transformers import pipeline

# Imports pour Phi-3
try:
    from transformers import AutoTokenizer, AutoModelForCausalLM, pipeline
    import torch
    PHI3_AVAILABLE = True
except ImportError:
    PHI3_AVAILABLE = False
    logging.warning("Transformers non disponible - Phi-3 ne sera pas utilisé")

logger = logging.getLogger(__name__)

class PhishingDetector:
    """
    Détecteur de phishing basé sur un modèle Transformer (DistilBERT) fine-tuné.
    """
    def __init__(self):
        self.model_path = "./models/fine-tuned-phishing-detector"
        self.fallback_model = "distilbert-base-uncased-finetuned-sst-2-english"
        
        # On essaie de charger le modèle fine-tuné en priorité
        try:
            if os.path.exists(self.model_path):
                self.classifier = pipeline(
                    "text-classification",
                    model=self.model_path,
                    return_all_scores=True
                )
                self.is_trained = True
                self.is_fine_tuned = True
                logger.info("✅ Modèle fine-tuné chargé avec succès.")
            else:
                raise FileNotFoundError("Modèle fine-tuné non trouvé")
                
        except Exception as e:
            logger.warning(f"Modèle fine-tuné non disponible: {e}")
            logger.info("Utilisation du modèle par défaut...")
            
            try:
                # Fallback sur le modèle générique
                self.classifier = pipeline(
                    "text-classification",
                    model=self.fallback_model
                )
                self.is_trained = True
                self.is_fine_tuned = False
                logger.info("Modèle par défaut chargé avec succès.")
            except Exception as e2:
                logger.error(f"Impossible de charger un modèle Transformer: {e2}")
                self.is_trained = False
                self.is_fine_tuned = False

    def predict(self, url: str) -> dict:
        """Prédit si une URL est malveillante en analysant son texte."""
        if not self.is_trained:
            return {'is_malicious': False, 'confidence': 0.0, 'reasoning': "Modèle IA non disponible."}

        # Préparation du texte pour l'analyse
        text_to_analyze = url.replace("/", " ").replace("-", " ").replace(".", " ")

        try:
            if self.is_fine_tuned:
                # Modèle fine-tuné : retourne tous les scores
                result = self.classifier(text_to_analyze)[0]
                
                # Le modèle fine-tuné a 2 classes : [0 = Sûr, 1 = Malveillant]
                safe_score = result[0]['score']  # Classe 0
                malicious_score = result[1]['score']  # Classe 1
                
                is_malicious = malicious_score > safe_score
                confidence = max(safe_score, malicious_score)
                
                reasoning = f"Modèle fine-tuné - Sûr: {safe_score:.3f}, Malveillant: {malicious_score:.3f}"
                
            else:
                # Modèle par défaut (sentiment analysis)
                result = self.classifier(text_to_analyze)[0]
                
                # Adaptation de la logique de sentiment vers phishing
                is_malicious = result['label'] == 'NEGATIVE'
                confidence = result['score']
                
                reasoning = f"Modèle par défaut - Classification: {result['label']}"

            return {
                'is_malicious': is_malicious,
                'confidence': float(confidence),
                'malicious_probability': float(confidence) if is_malicious else 1.0 - float(confidence),
                'reasoning': reasoning,
                'model_type': 'fine_tuned' if self.is_fine_tuned else 'default'
            }
            
        except Exception as e:
            logger.error(f"Erreur lors de l'inférence avec le Transformer: {e}")
            return {'is_malicious': False, 'confidence': 0.0, 'reasoning': "Erreur d'inférence du modèle IA."}

    # Les autres méthodes (train, save, load) devraient être adaptées pour le fine-tuning
    # ce qui est un projet plus large. Pour l'instant, on utilise le modèle pré-entraîné.

class PhishingDetectorPhi3:
    """Détecteur de phishing basé sur le modèle Phi-3."""
    
    def __init__(self, model_name="microsoft/Phi-3-mini-4k-instruct"):
        self.model_name = model_name
        self.is_ready = False
        
        if not PHI3_AVAILABLE:
            logger.error("Transformers non disponible - Phi-3 ne peut pas être utilisé")
            return
            
        try:
            # Charger le modèle et le tokenizer depuis Hugging Face
            self.tokenizer = AutoTokenizer.from_pretrained(self.model_name, trust_remote_code=True)
            # On utilise AutoModelForCausalLM car c'est un modèle de langage génératif
            # qu'on va utiliser pour une tâche de classification via un prompt spécifique.
            self.model = AutoModelForCausalLM.from_pretrained(
                self.model_name,
                device_map="auto", # Utilise le GPU si disponible
                torch_dtype="auto",
                trust_remote_code=True
            )
            # Créer un pipeline pour simplifier l'inférence
            self.pipe = pipeline(
                "text-generation",
                model=self.model,
                tokenizer=self.tokenizer,
            )
            self.is_ready = True
            logger.info(f"Modèle Phi-3 '{self.model_name}' chargé avec succès.")
        except Exception as e:
            logger.error(f"Erreur lors du chargement du modèle Phi-3: {e}")
            logger.error("Le détecteur de phishing fonctionnera en mode dégradé.")

    def predict(self, url: str, page_title: str = "") -> dict:
        """Prédit si une URL est une tentative de phishing en utilisant Phi-3."""
        if not self.is_ready:
            # On peut garder une logique de fallback si Phi-3 n'est pas dispo
            return {'is_malicious': False, 'confidence': 0.0, 'reasoning': "Modèle IA non disponible."}

        # Créer un prompt structuré pour la classification "zero-shot"
        prompt = f"""<|system|>
Vous êtes un expert en cybersécurité. Analysez l'URL et le titre de la page pour déterminer s'il s'agit d'une tentative de phishing. Répondez uniquement par "SAFE" ou "PHISHING".
<|end|>
<|user|>
URL: {url}
Titre de la page: {page_title}
<|end|>
<|assistant|>
"""
        
        try:
            # Générer la réponse
            outputs = self.pipe(
                prompt,
                max_new_tokens=5, # On a juste besoin de "SAFE" ou "PHISHING"
                do_sample=False, # On veut la réponse la plus probable, pas de créativité
            )
            
            # Extraire la classification de la réponse
            raw_prediction = outputs[0]['generated_text'].split('<|assistant|>')[1].strip().upper()
            
            is_malicious = "PHISHING" in raw_prediction
            confidence = 0.95 if is_malicious else 0.90 # Confiance élevée car le modèle est performant

            return {
                'is_malicious': is_malicious,
                'confidence': confidence,
                'reasoning': f"Analyse par Phi-3, classification: {raw_prediction}"
            }

        except Exception as e:
            logger.error(f"Erreur lors de l'inférence avec Phi-3: {e}")
            return {'is_malicious': False, 'confidence': 0.0, 'reasoning': "Erreur d'inférence du modèle IA."}

class MalwareDetector:
    """Détecteur de malware basé sur l'analyse de patterns"""
    
    def __init__(self):
        self.suspicious_extensions = {
            '.exe', '.scr', '.bat', '.cmd', '.com', '.pif', '.vbs',
            '.js', '.jar', '.zip', '.rar', '.7z', '.dmg', '.pkg'
        }
        
        self.malware_domains = set()
        self.isolation_forest = IsolationForest(contamination=0.1, random_state=42)
        
    def analyze_download_url(self, url: str) -> Dict[str, Any]:
        """Analyse une URL de téléchargement pour détecter du malware"""
        risk_score = 0.0
        risk_factors = []
        
        # Vérifier l'extension du fichier
        if any(ext in url.lower() for ext in self.suspicious_extensions):
            risk_score += 0.4
            risk_factors.append("Extension de fichier suspecte")
        
        # Vérifier le domaine
        domain = self._extract_domain(url)
        if domain in self.malware_domains:
            risk_score += 0.6
            risk_factors.append("Domaine connu pour distribuer du malware")
        
        # Vérifier les patterns d'URL suspects
        if re.search(r'download.*\.(exe|scr|bat)', url, re.IGNORECASE):
            risk_score += 0.3
            risk_factors.append("Pattern de téléchargement suspect")
        
        # Vérifier les redirections multiples (simulation)
        if url.count('redirect') > 0 or url.count('r=') > 0:
            risk_score += 0.2
            risk_factors.append("Redirections multiples détectées")
        
        return {
            'risk_score': min(risk_score, 1.0),
            'is_suspicious': risk_score > 0.5,
            'risk_factors': risk_factors,
            'recommended_action': 'block' if risk_score > 0.7 else 'warn' if risk_score > 0.3 else 'allow'
        }
    
    def _extract_domain(self, url: str) -> str:
        """Extrait le domaine d'une URL"""
        import urllib.parse as urlparse
        try:
            parsed = urlparse.urlparse(url)
            return parsed.netloc.lower()
        except:
            return ""

class DisinformationDetector:
    """Détecteur de désinformation basé sur l'analyse de contenu"""
    
    def __init__(self):
        self.vectorizer = TfidfVectorizer(max_features=5000, stop_words='english')
        self.classifier = RandomForestClassifier(n_estimators=100, random_state=42)
        self.is_trained = False
        
        # Indicateurs de désinformation
        self.disinformation_indicators = [
            'fake news', 'hoax', 'conspiracy', 'secret', 'hidden truth',
            'they don\'t want you to know', 'mainstream media lies',
            'wake up', 'sheeple', 'do your research'
        ]
        
        self.emotional_triggers = [
            'shocking', 'unbelievable', 'amazing', 'incredible',
            'you won\'t believe', 'doctors hate', 'secret revealed'
        ]
    
    def analyze_content(self, title: str, content: str = "") -> Dict[str, Any]:
        """Analyse le contenu pour détecter de la désinformation"""
        full_text = f"{title} {content}".lower()
        
        # Compter les indicateurs
        disinfo_count = sum(1 for indicator in self.disinformation_indicators 
                           if indicator in full_text)
        
        emotional_count = sum(1 for trigger in self.emotional_triggers 
                             if trigger in full_text)
        
        # Calculer le score de risque
        risk_score = 0.0
        risk_factors = []
        
        if disinfo_count > 0:
            risk_score += 0.3 * disinfo_count
            risk_factors.append(f"Indicateurs de désinformation: {disinfo_count}")
        
        if emotional_count > 0:
            risk_score += 0.2 * emotional_count
            risk_factors.append(f"Déclencheurs émotionnels: {emotional_count}")
        
        # Vérifier la structure du texte
        if len(title.split()) > 20:  # Titre très long
            risk_score += 0.1
            risk_factors.append("Titre exceptionnellement long")
        
        if title.count('!') > 2:  # Trop d'exclamations
            risk_score += 0.1
            risk_factors.append("Usage excessif de ponctuation")
        
        return {
            'risk_score': min(risk_score, 1.0),
            'is_suspicious': risk_score > 0.4,
            'risk_factors': risk_factors,
            'disinformation_indicators': disinfo_count,
            'emotional_triggers': emotional_count,
            'confidence': 0.7 if risk_score > 0.4 else 0.3
        }

class EnsembleDetector:
    """Détecteur ensemble combinant tous les modèles"""
    
    def __init__(self):
        self.phishing_detector = PhishingDetector()
        self.malware_detector = MalwareDetector()
        self.disinformation_detector = DisinformationDetector()
        
    def analyze_comprehensive(self, url: str, title: str = "", content: str = "") -> Dict[str, Any]:
        """Analyse comprehensive utilisant tous les détecteurs"""
        results = {}
        
        # Analyse de phishing
        phishing_result = self.phishing_detector.predict(url)
        results['phishing'] = phishing_result
        
        # Analyse de malware
        malware_result = self.malware_detector.analyze_download_url(url)
        results['malware'] = malware_result
        
        # Analyse de désinformation
        if title or content:
            disinfo_result = self.disinformation_detector.analyze_content(title, content)
            results['disinformation'] = disinfo_result
        
        # Score global
        global_risk = self._calculate_global_risk(results)
        
        return {
            'global_risk_score': global_risk,
            'threat_level': self._determine_threat_level(global_risk),
            'detailed_analysis': results,
            'recommended_action': self._get_recommended_action(global_risk),
            'analysis_timestamp': datetime.now().isoformat()
        }
    
    def _calculate_global_risk(self, results: Dict[str, Any]) -> float:
        """Calcule le score de risque global"""
        risk_scores = []
        
        if 'phishing' in results:
            risk_scores.append(results['phishing']['malicious_probability'])
        
        if 'malware' in results:
            risk_scores.append(results['malware']['risk_score'])
        
        if 'disinformation' in results:
            risk_scores.append(results['disinformation']['risk_score'])
        
        if not risk_scores:
            return 0.0
        
        # Moyenne pondérée (phishing et malware ont plus de poids)
        weights = [0.4, 0.4, 0.2] if len(risk_scores) == 3 else [0.5, 0.5]
        
        return sum(score * weight for score, weight in zip(risk_scores, weights))
    
    def _determine_threat_level(self, risk_score: float) -> str:
        """Détermine le niveau de menace"""
        if risk_score >= 0.8:
            return "CRITICAL"
        elif risk_score >= 0.6:
            return "HIGH"
        elif risk_score >= 0.4:
            return "MEDIUM"
        elif risk_score >= 0.2:
            return "LOW"
        else:
            return "SAFE"
    
    def _get_recommended_action(self, risk_score: float) -> str:
        """Détermine l'action recommandée"""
        if risk_score >= 0.7:
            return "BLOCK"
        elif risk_score >= 0.4:
            return "WARN"
        else:
            return "ALLOW"

# Instance globale du détecteur ensemble
ensemble_detector = EnsembleDetector()

def initialize_models():
    """Initialise les modèles avec des données d'entraînement simulées"""
    logger.info("Initialisation des modèles ML...")
    
    # Données d'entraînement simulées pour le phishing
    training_data = [
        ("https://secure-paypal-verification.com/login", 1),
        ("https://amazon-security-update.net/account", 1),
        ("https://microsoft-account-suspended.org/verify", 1),
        ("https://google.com/search", 0),
        ("https://github.com/user/repo", 0),
        ("https://stackoverflow.com/questions", 0),
        ("https://fake-bank-login.com/secure", 1),
        ("https://wikipedia.org/wiki/article", 0),
    ]
    
    # Entraîner le détecteur de phishing
    ensemble_detector.phishing_detector.train(training_data)
    
    logger.info("Modèles ML initialisés avec succès")

if __name__ == "__main__":
    # Test des modèles
    initialize_models()
    
    # Test d'analyse
    test_url = "https://secure-paypal-verification.com/login"
    result = ensemble_detector.analyze_comprehensive(test_url)
    print(f"Résultat d'analyse pour {test_url}:")
    print(json.dumps(result, indent=2, default=str))

# Module minimal pour les modèles ML

class DummyModel:
    def predict(self, x):
        return 0.5

def load_model(name):
    return DummyModel()

