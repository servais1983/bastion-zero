#!/usr/bin/env python3
"""
Bastion Zero - Modèles d'Apprentissage Automatique
Détection avancée de cybermenaces utilisant ML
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
from typing import Dict, List, Tuple, Any
import pickle
import os
from datetime import datetime

logger = logging.getLogger(__name__)

class PhishingDetector:
    """Détecteur de phishing basé sur l'apprentissage automatique"""
    
    def __init__(self):
        self.model = RandomForestClassifier(n_estimators=100, random_state=42)
        self.vectorizer = TfidfVectorizer(max_features=1000, stop_words='english')
        self.is_trained = False
        self.feature_names = []
        
    def extract_url_features(self, url: str) -> Dict[str, float]:
        """Extrait les caractéristiques d'une URL pour l'analyse ML"""
        features = {}
        
        # Caractéristiques de base
        features['url_length'] = len(url)
        features['domain_length'] = len(self._extract_domain(url))
        features['subdomain_count'] = url.count('.') - 1
        features['path_length'] = len(self._extract_path(url))
        features['query_length'] = len(self._extract_query(url))
        
        # Caractéristiques de sécurité
        features['has_https'] = 1.0 if url.startswith('https://') else 0.0
        features['has_ip'] = 1.0 if self._has_ip_address(url) else 0.0
        features['has_port'] = 1.0 if ':' in self._extract_domain(url) else 0.0
        
        # Caractéristiques de contenu
        features['digit_ratio'] = self._calculate_digit_ratio(url)
        features['special_char_ratio'] = self._calculate_special_char_ratio(url)
        features['hyphen_count'] = url.count('-')
        features['underscore_count'] = url.count('_')
        
        # Caractéristiques de phishing
        features['suspicious_keywords'] = self._count_suspicious_keywords(url)
        features['brand_impersonation'] = self._detect_brand_impersonation(url)
        features['urgency_indicators'] = self._count_urgency_indicators(url)
        
        # Caractéristiques de structure
        features['url_entropy'] = self._calculate_entropy(url)
        features['domain_entropy'] = self._calculate_entropy(self._extract_domain(url))
        
        return features
    
    def _extract_domain(self, url: str) -> str:
        """Extrait le domaine d'une URL"""
        import urllib.parse as urlparse
        try:
            parsed = urlparse.urlparse(url)
            return parsed.netloc
        except:
            return ""
    
    def _extract_path(self, url: str) -> str:
        """Extrait le chemin d'une URL"""
        import urllib.parse as urlparse
        try:
            parsed = urlparse.urlparse(url)
            return parsed.path
        except:
            return ""
    
    def _extract_query(self, url: str) -> str:
        """Extrait la query string d'une URL"""
        import urllib.parse as urlparse
        try:
            parsed = urlparse.urlparse(url)
            return parsed.query
        except:
            return ""
    
    def _has_ip_address(self, url: str) -> bool:
        """Vérifie si l'URL contient une adresse IP"""
        import ipaddress
        domain = self._extract_domain(url)
        try:
            ipaddress.ip_address(domain.split(':')[0])
            return True
        except ValueError:
            return False
    
    def _calculate_digit_ratio(self, text: str) -> float:
        """Calcule le ratio de chiffres dans le texte"""
        if not text:
            return 0.0
        digit_count = sum(1 for char in text if char.isdigit())
        return digit_count / len(text)
    
    def _calculate_special_char_ratio(self, text: str) -> float:
        """Calcule le ratio de caractères spéciaux"""
        if not text:
            return 0.0
        special_chars = "!@#$%^&*()_+-=[]{}|;:,.<>?"
        special_count = sum(1 for char in text if char in special_chars)
        return special_count / len(text)
    
    def _count_suspicious_keywords(self, url: str) -> float:
        """Compte les mots-clés suspects dans l'URL"""
        suspicious_keywords = [
            'login', 'secure', 'account', 'verify', 'update', 'confirm',
            'suspended', 'locked', 'urgent', 'immediate', 'click',
            'banking', 'paypal', 'amazon', 'microsoft', 'apple',
            'free', 'prize', 'winner', 'congratulations'
        ]
        
        url_lower = url.lower()
        count = sum(1 for keyword in suspicious_keywords if keyword in url_lower)
        return float(count)
    
    def _detect_brand_impersonation(self, url: str) -> float:
        """Détecte l'usurpation de marque"""
        legitimate_brands = [
            'google', 'facebook', 'amazon', 'microsoft', 'apple',
            'paypal', 'ebay', 'twitter', 'instagram', 'linkedin',
            'netflix', 'spotify', 'dropbox', 'github'
        ]
        
        domain = self._extract_domain(url).lower()
        score = 0.0
        
        for brand in legitimate_brands:
            if brand in domain and not domain.endswith(f"{brand}.com"):
                score += 1.0
        
        return score
    
    def _count_urgency_indicators(self, url: str) -> float:
        """Compte les indicateurs d'urgence"""
        urgency_words = [
            'urgent', 'immediate', 'expire', 'suspend', 'limited',
            'act', 'now', 'today', 'hurry', 'quick'
        ]
        
        url_lower = url.lower()
        count = sum(1 for word in urgency_words if word in url_lower)
        return float(count)
    
    def _calculate_entropy(self, text: str) -> float:
        """Calcule l'entropie de Shannon du texte"""
        if not text:
            return 0.0
        
        # Compter la fréquence de chaque caractère
        char_counts = {}
        for char in text:
            char_counts[char] = char_counts.get(char, 0) + 1
        
        # Calculer l'entropie
        entropy = 0.0
        text_length = len(text)
        
        for count in char_counts.values():
            probability = count / text_length
            if probability > 0:
                entropy -= probability * np.log2(probability)
        
        return entropy
    
    def train(self, training_data: List[Tuple[str, int]]) -> Dict[str, Any]:
        """Entraîne le modèle avec des données d'entraînement"""
        logger.info(f"Entraînement du modèle avec {len(training_data)} échantillons")
        
        # Extraire les caractéristiques
        features_list = []
        labels = []
        
        for url, label in training_data:
            features = self.extract_url_features(url)
            features_list.append(list(features.values()))
            labels.append(label)
            
            if not self.feature_names:
                self.feature_names = list(features.keys())
        
        # Convertir en arrays numpy
        X = np.array(features_list)
        y = np.array(labels)
        
        # Diviser les données
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42
        )
        
        # Entraîner le modèle
        self.model.fit(X_train, y_train)
        self.is_trained = True
        
        # Évaluer le modèle
        y_pred = self.model.predict(X_test)
        accuracy = accuracy_score(y_test, y_pred)
        
        logger.info(f"Précision du modèle: {accuracy:.3f}")
        
        return {
            'accuracy': accuracy,
            'feature_importance': dict(zip(self.feature_names, self.model.feature_importances_)),
            'training_samples': len(training_data),
            'test_accuracy': accuracy
        }
    
    def predict(self, url: str) -> Dict[str, Any]:
        """Prédit si une URL est malveillante"""
        if not self.is_trained:
            logger.warning("Modèle non entraîné, utilisation des règles par défaut")
            return self._fallback_prediction(url)
        
        # Extraire les caractéristiques
        features = self.extract_url_features(url)
        feature_vector = np.array([list(features.values())]).reshape(1, -1)
        
        # Prédiction
        prediction = self.model.predict(feature_vector)[0]
        probability = self.model.predict_proba(feature_vector)[0]
        
        return {
            'is_malicious': bool(prediction),
            'confidence': float(max(probability)),
            'malicious_probability': float(probability[1]) if len(probability) > 1 else 0.0,
            'features_used': features,
            'model_version': '1.0'
        }
    
    def _fallback_prediction(self, url: str) -> Dict[str, Any]:
        """Prédiction de secours basée sur des règles"""
        features = self.extract_url_features(url)
        
        # Score basé sur des règles simples
        risk_score = 0.0
        
        if features['has_ip']:
            risk_score += 0.3
        if features['suspicious_keywords'] > 0:
            risk_score += 0.2 * features['suspicious_keywords']
        if features['brand_impersonation'] > 0:
            risk_score += 0.4
        if features['url_length'] > 100:
            risk_score += 0.1
        
        is_malicious = risk_score > 0.5
        
        return {
            'is_malicious': is_malicious,
            'confidence': min(risk_score, 1.0),
            'malicious_probability': min(risk_score, 1.0),
            'features_used': features,
            'model_version': 'fallback'
        }
    
    def save_model(self, filepath: str):
        """Sauvegarde le modèle entraîné"""
        model_data = {
            'model': self.model,
            'vectorizer': self.vectorizer,
            'feature_names': self.feature_names,
            'is_trained': self.is_trained,
            'timestamp': datetime.now()
        }
        
        with open(filepath, 'wb') as f:
            pickle.dump(model_data, f)
        
        logger.info(f"Modèle sauvegardé: {filepath}")
    
    def load_model(self, filepath: str):
        """Charge un modèle pré-entraîné"""
        if not os.path.exists(filepath):
            logger.warning(f"Fichier modèle non trouvé: {filepath}")
            return False
        
        try:
            with open(filepath, 'rb') as f:
                model_data = pickle.load(f)
            
            self.model = model_data['model']
            self.vectorizer = model_data['vectorizer']
            self.feature_names = model_data['feature_names']
            self.is_trained = model_data['is_trained']
            
            logger.info(f"Modèle chargé: {filepath}")
            return True
            
        except Exception as e:
            logger.error(f"Erreur lors du chargement du modèle: {e}")
            return False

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

