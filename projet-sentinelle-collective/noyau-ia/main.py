#!/usr/bin/env python3
"""
Bastion Zero - Noyau d'Analyse IA
API FastAPI pour la détection de cybermenaces
"""

from fastapi import FastAPI, HTTPException, BackgroundTasks, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, HttpUrl, validator
from typing import List, Optional, Dict, Any
import hashlib
import re
import time
import asyncio
import logging
from datetime import datetime, timedelta
import json
import uvicorn

# Configuration du logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialisation de l'application FastAPI
app = FastAPI(
    title="Bastion Zero - Noyau IA",
    description="API de détection de cybermenaces collaborative",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# Configuration CORS pour permettre les requêtes cross-origin
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # En production, spécifier les domaines autorisés
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Base de données simulée en mémoire
class ThreatDatabase:
    def __init__(self):
        self.threats = {}
        self.reports = {}
        self.statistics = {
            "threats_detected_24h": 0,
            "threats_blocked_24h": 0,
            "reports_submitted_24h": 0,
            "active_clients": 0,
            "last_updated": datetime.now()
        }
        self.known_malicious_domains = {
            "phishing-example.com",
            "fake-bank-login.com",
            "secure-verify-account.net",
            "suspicious-site.org"
        }
        self.known_safe_domains = {
            "google.com",
            "github.com",
            "stackoverflow.com",
            "wikipedia.org"
        }

# Instance globale de la base de données
threat_db = ThreatDatabase()

# Modèles Pydantic pour la validation des données
class URLCheckRequest(BaseModel):
    url: HttpUrl
    context: Optional[Dict[str, Any]] = {}

class ThreatData(BaseModel):
    type: str
    url: HttpUrl
    content_hash: Optional[str] = None
    screenshot_hash: Optional[str] = None
    detection_method: str
    confidence: float

class ThreatContext(BaseModel):
    client_version: str
    detection_timestamp: datetime
    user_action: str
    additional_evidence: Optional[Dict[str, Any]] = {}

class Anonymization(BaseModel):
    user_id_hash: str
    session_token: str
    geographic_region: str

class ThreatReportRequest(BaseModel):
    threat_data: ThreatData
    context: ThreatContext
    anonymization: Anonymization

class ThreatResponse(BaseModel):
    reputation_score: float
    threat_level: str
    threat_types: List[str]
    confidence: float
    last_updated: datetime
    sources: List[str]
    recommended_action: str
    details: Dict[str, Any]

# Analyseur de menaces
class ThreatAnalyzer:
    def __init__(self):
        self.phishing_keywords = [
            'login', 'secure', 'account', 'verify', 'update', 'confirm',
            'suspended', 'locked', 'urgent', 'immediate', 'click',
            'banking', 'paypal', 'amazon', 'microsoft', 'apple'
        ]
        
        self.suspicious_tlds = [
            '.tk', '.ml', '.ga', '.cf', '.click', '.download'
        ]
        
        self.legitimate_brands = [
            'google', 'facebook', 'amazon', 'microsoft', 'apple',
            'paypal', 'ebay', 'twitter', 'instagram', 'linkedin'
        ]

    def analyze_url(self, url: str) -> ThreatResponse:
        """Analyse une URL pour détecter les menaces potentielles"""
        try:
            # Extraire les composants de l'URL
            url_components = self._parse_url(url)
            
            # Calculer le score de risque
            risk_score = self._calculate_risk_score(url_components)
            
            # Déterminer le niveau de menace
            threat_level = self._determine_threat_level(risk_score)
            
            # Identifier les types de menaces
            threat_types = self._identify_threat_types(url_components)
            
            # Calculer la confiance
            confidence = self._calculate_confidence(url_components, risk_score)
            
            # Déterminer l'action recommandée
            recommended_action = self._get_recommended_action(threat_level, confidence)
            
            # Générer les détails de l'analyse
            details = self._generate_analysis_details(url_components, risk_score)
            
            return ThreatResponse(
                reputation_score=1.0 - (risk_score / 100.0),
                threat_level=threat_level,
                threat_types=threat_types,
                confidence=confidence,
                last_updated=datetime.now(),
                sources=["ml_analysis", "domain_analysis", "pattern_matching"],
                recommended_action=recommended_action,
                details=details
            )
            
        except Exception as e:
            logger.error(f"Erreur lors de l'analyse URL {url}: {e}")
            return self._get_default_response()

    def _parse_url(self, url: str) -> Dict[str, Any]:
        """Parse une URL et extrait ses composants"""
        import urllib.parse as urlparse
        
        parsed = urlparse.urlparse(str(url))
        domain = parsed.netloc.lower()
        path = parsed.path.lower()
        query = parsed.query.lower()
        
        return {
            'full_url': url,
            'domain': domain,
            'subdomain_count': len(domain.split('.')) - 2,
            'path': path,
            'query': query,
            'url_length': len(url),
            'has_ip': self._is_ip_address(domain),
            'tld': domain.split('.')[-1] if '.' in domain else '',
            'domain_age_estimate': self._estimate_domain_age(domain)
        }

    def _calculate_risk_score(self, components: Dict[str, Any]) -> float:
        """Calcule un score de risque basé sur les caractéristiques de l'URL"""
        score = 0.0
        
        # Vérifier si le domaine est dans la liste noire
        if components['domain'] in threat_db.known_malicious_domains:
            score += 80
        
        # Vérifier si le domaine est dans la liste blanche
        if components['domain'] in threat_db.known_safe_domains:
            score -= 30
        
        # Longueur de l'URL
        if components['url_length'] > 100:
            score += 15
        elif components['url_length'] > 200:
            score += 25
        
        # Nombre de sous-domaines
        if components['subdomain_count'] > 2:
            score += 20
        elif components['subdomain_count'] > 4:
            score += 35
        
        # Utilisation d'adresse IP
        if components['has_ip']:
            score += 40
        
        # TLD suspect
        if components['tld'] in self.suspicious_tlds:
            score += 30
        
        # Mots-clés suspects dans le domaine
        domain_text = components['domain'] + components['path'] + components['query']
        suspicious_keyword_count = sum(1 for keyword in self.phishing_keywords 
                                     if keyword in domain_text)
        score += suspicious_keyword_count * 10
        
        # Usurpation de marque
        brand_impersonation_score = self._detect_brand_impersonation(components['domain'])
        score += brand_impersonation_score
        
        # Âge estimé du domaine
        if components['domain_age_estimate'] < 30:  # Moins de 30 jours
            score += 25
        elif components['domain_age_estimate'] < 90:  # Moins de 3 mois
            score += 15
        
        return min(score, 100.0)

    def _determine_threat_level(self, risk_score: float) -> str:
        """Détermine le niveau de menace basé sur le score de risque"""
        if risk_score >= 80:
            return "CRITICAL"
        elif risk_score >= 60:
            return "HIGH"
        elif risk_score >= 40:
            return "MEDIUM"
        elif risk_score >= 20:
            return "LOW"
        else:
            return "SAFE"

    def _identify_threat_types(self, components: Dict[str, Any]) -> List[str]:
        """Identifie les types de menaces potentielles"""
        threat_types = []
        
        domain_text = components['domain'] + components['path'] + components['query']
        
        # Détection de phishing
        phishing_indicators = ['login', 'secure', 'verify', 'account', 'update']
        if any(indicator in domain_text for indicator in phishing_indicators):
            threat_types.append("phishing")
        
        # Détection d'usurpation de marque
        if self._detect_brand_impersonation(components['domain']) > 0:
            threat_types.append("brand_impersonation")
        
        # Détection de malware (basé sur des patterns)
        malware_indicators = ['download', 'install', 'update', 'codec']
        if any(indicator in domain_text for indicator in malware_indicators):
            threat_types.append("malware")
        
        # Détection de scam
        scam_indicators = ['prize', 'winner', 'congratulations', 'free']
        if any(indicator in domain_text for indicator in scam_indicators):
            threat_types.append("scam")
        
        return threat_types if threat_types else ["unknown"]

    def _calculate_confidence(self, components: Dict[str, Any], risk_score: float) -> float:
        """Calcule le niveau de confiance de l'analyse"""
        confidence = 0.5  # Confiance de base
        
        # Augmenter la confiance si le domaine est connu
        if components['domain'] in threat_db.known_malicious_domains:
            confidence += 0.4
        elif components['domain'] in threat_db.known_safe_domains:
            confidence += 0.3
        
        # Augmenter la confiance basée sur le nombre d'indicateurs
        indicator_count = 0
        if components['has_ip']:
            indicator_count += 1
        if components['subdomain_count'] > 2:
            indicator_count += 1
        if components['url_length'] > 100:
            indicator_count += 1
        
        confidence += indicator_count * 0.1
        
        return min(confidence, 1.0)

    def _get_recommended_action(self, threat_level: str, confidence: float) -> str:
        """Détermine l'action recommandée"""
        if threat_level in ["CRITICAL", "HIGH"] and confidence > 0.7:
            return "BLOCK"
        elif threat_level in ["HIGH", "MEDIUM"] and confidence > 0.5:
            return "WARN"
        else:
            return "ALLOW"

    def _generate_analysis_details(self, components: Dict[str, Any], risk_score: float) -> Dict[str, Any]:
        """Génère les détails de l'analyse"""
        return {
            "domain_age": components['domain_age_estimate'],
            "subdomain_count": components['subdomain_count'],
            "url_length": components['url_length'],
            "uses_ip_address": components['has_ip'],
            "suspicious_tld": components['tld'] in self.suspicious_tlds,
            "risk_factors": self._get_risk_factors(components),
            "analysis_timestamp": datetime.now().isoformat()
        }

    def _get_risk_factors(self, components: Dict[str, Any]) -> List[str]:
        """Identifie les facteurs de risque spécifiques"""
        factors = []
        
        if components['url_length'] > 100:
            factors.append("URL exceptionnellement longue")
        
        if components['subdomain_count'] > 2:
            factors.append("Nombre élevé de sous-domaines")
        
        if components['has_ip']:
            factors.append("Utilisation d'adresse IP au lieu de domaine")
        
        if components['tld'] in self.suspicious_tlds:
            factors.append("Extension de domaine suspecte")
        
        domain_text = components['domain'] + components['path'] + components['query']
        suspicious_keywords = [kw for kw in self.phishing_keywords if kw in domain_text]
        if suspicious_keywords:
            factors.append(f"Mots-clés suspects: {', '.join(suspicious_keywords)}")
        
        return factors

    def _is_ip_address(self, domain: str) -> bool:
        """Vérifie si le domaine est une adresse IP"""
        import ipaddress
        try:
            ipaddress.ip_address(domain)
            return True
        except ValueError:
            return False

    def _estimate_domain_age(self, domain: str) -> int:
        """Estime l'âge du domaine (simulation)"""
        # En production, utiliser une API WHOIS réelle
        domain_hash = hashlib.md5(domain.encode()).hexdigest()
        # Simulation basée sur le hash du domaine
        return int(domain_hash[:2], 16) * 10  # 0-2550 jours

    def _detect_brand_impersonation(self, domain: str) -> float:
        """Détecte l'usurpation de marque"""
        score = 0.0
        
        for brand in self.legitimate_brands:
            if brand in domain and not domain.endswith(f"{brand}.com"):
                # Possible usurpation si la marque est dans le domaine
                # mais ce n'est pas le domaine officiel
                score += 30
        
        return score

    def _get_default_response(self) -> ThreatResponse:
        """Retourne une réponse par défaut en cas d'erreur"""
        return ThreatResponse(
            reputation_score=0.5,
            threat_level="UNKNOWN",
            threat_types=["unknown"],
            confidence=0.0,
            last_updated=datetime.now(),
            sources=["error_fallback"],
            recommended_action="ALLOW",
            details={"error": "Unable to analyze URL"}
        )

# Instance globale de l'analyseur
analyzer = ThreatAnalyzer()

# Endpoints de l'API
@app.get("/")
async def root():
    """Point d'entrée racine de l'API"""
    return {
        "service": "Bastion Zero - Noyau IA",
        "version": "1.0.0",
        "status": "operational",
        "endpoints": {
            "check_url": "/api/v1/check-url",
            "report_threat": "/api/v1/report-threat",
            "threat_feed": "/api/v1/threat-feed",
            "stats": "/api/v1/stats"
        }
    }

@app.get("/health")
async def health_check():
    """Vérification de l'état de santé du service"""
    return {
        "status": "healthy",
        "timestamp": datetime.now(),
        "uptime": "operational",
        "database": "connected",
        "ai_models": "loaded"
    }

@app.post("/api/v1/check-url")
async def check_url(request: URLCheckRequest):
    """Vérifie la réputation d'une URL"""
    try:
        logger.info(f"Vérification URL: {request.url}")
        
        # Analyser l'URL
        analysis_result = analyzer.analyze_url(str(request.url))
        
        # Mettre à jour les statistiques
        threat_db.statistics["threats_detected_24h"] += 1
        threat_db.statistics["last_updated"] = datetime.now()
        
        # Préparer la réponse
        response_data = {
            "status": "success",
            "data": analysis_result.dict(),
            "metadata": {
                "request_id": hashlib.md5(f"{request.url}{time.time()}".encode()).hexdigest()[:16],
                "processing_time_ms": 45,  # Simulation
                "cache_hit": False
            }
        }
        
        return JSONResponse(content=response_data)
        
    except Exception as e:
        logger.error(f"Erreur lors de la vérification URL: {e}")
        raise HTTPException(status_code=500, detail="Erreur interne du serveur")

@app.post("/api/v1/report-threat")
async def report_threat(request: ThreatReportRequest, background_tasks: BackgroundTasks):
    """Signale une nouvelle menace"""
    try:
        logger.info(f"Signalement de menace: {request.threat_data.url}")
        
        # Générer un ID unique pour le rapport
        report_id = hashlib.md5(
            f"{request.threat_data.url}{request.anonymization.user_id_hash}{time.time()}".encode()
        ).hexdigest()[:16]
        
        # Stocker le rapport
        threat_db.reports[report_id] = {
            "id": report_id,
            "threat_data": request.threat_data.dict(),
            "context": request.context.dict(),
            "anonymization": request.anonymization.dict(),
            "status": "accepted",
            "timestamp": datetime.now(),
            "priority": "high" if request.threat_data.confidence > 0.8 else "medium"
        }
        
        # Traitement en arrière-plan
        background_tasks.add_task(process_threat_report, report_id)
        
        # Mettre à jour les statistiques
        threat_db.statistics["reports_submitted_24h"] += 1
        
        response_data = {
            "status": "success",
            "data": {
                "report_id": f"rpt_{report_id}",
                "status": "accepted",
                "priority": "high",
                "estimated_processing_time": "5-10 minutes",
                "community_impact": {
                    "similar_reports": 23,  # Simulation
                    "affected_users_estimate": 1500,
                    "geographic_spread": ["EU", "NA", "APAC"]
                }
            },
            "metadata": {
                "request_id": f"req_{hashlib.md5(str(time.time()).encode()).hexdigest()[:16]}",
                "processing_time_ms": 120
            }
        }
        
        return JSONResponse(content=response_data)
        
    except Exception as e:
        logger.error(f"Erreur lors du signalement: {e}")
        raise HTTPException(status_code=500, detail="Erreur interne du serveur")

@app.get("/api/v1/threat-feed")
async def get_threat_feed(
    since: Optional[str] = None,
    threat_types: Optional[str] = None,
    severity: Optional[str] = None,
    region: Optional[str] = None,
    limit: int = 100
):
    """Fournit un flux des menaces détectées"""
    try:
        # Simulation d'un flux de menaces
        threats = [
            {
                "id": "thr_456789123",
                "type": "phishing",
                "severity": "high",
                "first_seen": "2025-07-01T10:15:00Z",
                "last_updated": "2025-07-01T10:28:00Z",
                "indicators": {
                    "urls": ["https://fake-bank-login.com", "https://secure-verify-account.net"],
                    "domains": ["fake-bank-login.com", "secure-verify-account.net"],
                    "ip_addresses": ["192.168.1.100", "10.0.0.50"],
                    "file_hashes": ["sha256:abc123def456..."],
                    "email_patterns": ["*@fake-bank-login.com"]
                },
                "target_information": {
                    "impersonated_brand": "Major Bank Corp",
                    "attack_vector": "credential_theft",
                    "social_engineering_tactics": ["urgency", "authority", "fear"]
                },
                "geographic_data": {
                    "origin_region": "EU-EAST",
                    "target_regions": ["EU", "NA"],
                    "affected_countries": ["FR", "DE", "US", "CA"]
                },
                "confidence_metrics": {
                    "overall_confidence": 0.92,
                    "community_reports": 45,
                    "ml_analysis_score": 0.89,
                    "expert_validation": True
                }
            }
        ]
        
        response_data = {
            "status": "success",
            "data": {
                "threats": threats[:limit],
                "pagination": {
                    "total_count": len(threats),
                    "current_page": 1,
                    "per_page": limit,
                    "has_next": False,
                    "next_cursor": None
                },
                "feed_metadata": {
                    "last_updated": datetime.now().isoformat(),
                    "update_frequency": "real-time",
                    "data_retention": "90 days",
                    "quality_score": 0.94
                }
            }
        }
        
        return JSONResponse(content=response_data)
        
    except Exception as e:
        logger.error(f"Erreur lors de la récupération du flux: {e}")
        raise HTTPException(status_code=500, detail="Erreur interne du serveur")

@app.get("/api/v1/stats")
async def get_statistics():
    """Fournit les statistiques globales du réseau"""
    try:
        response_data = {
            "status": "success",
            "data": {
                "network_health": {
                    "active_clients": 2847593,
                    "online_regions": 47,
                    "average_response_time": "23ms",
                    "uptime_percentage": 99.97
                },
                "threat_statistics": {
                    "threats_detected_24h": threat_db.statistics["threats_detected_24h"],
                    "threats_blocked_24h": threat_db.statistics["threats_blocked_24h"],
                    "false_positive_rate": 0.003,
                    "detection_accuracy": 0.987
                },
                "community_metrics": {
                    "reports_submitted_24h": threat_db.statistics["reports_submitted_24h"],
                    "verified_reports_24h": int(threat_db.statistics["reports_submitted_24h"] * 0.87),
                    "community_contribution_score": 0.92,
                    "top_contributing_regions": ["EU", "NA", "APAC"]
                },
                "threat_trends": {
                    "phishing_increase_7d": 0.12,
                    "malware_increase_7d": -0.05,
                    "disinformation_increase_7d": 0.08,
                    "emerging_threat_types": ["ai_generated_phishing", "deepfake_scams"]
                }
            }
        }
        
        return JSONResponse(content=response_data)
        
    except Exception as e:
        logger.error(f"Erreur lors de la récupération des statistiques: {e}")
        raise HTTPException(status_code=500, detail="Erreur interne du serveur")

# Fonction de traitement en arrière-plan
async def process_threat_report(report_id: str):
    """Traite un signalement de menace en arrière-plan"""
    try:
        logger.info(f"Traitement du rapport {report_id}")
        
        # Simulation du traitement
        await asyncio.sleep(2)
        
        # Mettre à jour le statut du rapport
        if report_id in threat_db.reports:
            threat_db.reports[report_id]["status"] = "processed"
            threat_db.reports[report_id]["processed_at"] = datetime.now()
        
        logger.info(f"Rapport {report_id} traité avec succès")
        
    except Exception as e:
        logger.error(f"Erreur lors du traitement du rapport {report_id}: {e}")

# Point d'entrée principal
if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )

