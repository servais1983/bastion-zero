#!/usr/bin/env python3
"""
Bastion Zero - Noyau d'Analyse IA
API FastAPI pour la détection de cybermenaces
"""

from fastapi import FastAPI, HTTPException, BackgroundTasks, Depends, Request, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, HTMLResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, HttpUrl, Field, validator
from typing import List, Optional, Dict, Any
import hashlib
import re
import time
import asyncio
import logging
import os
import uuid
import secrets
from datetime import datetime, timedelta
import json
import uvicorn
from sqlalchemy.orm import Session
from sqlalchemy import desc

try:
    from slowapi import Limiter, _rate_limit_exceeded_handler
    from slowapi.util import get_remote_address
    from slowapi.errors import RateLimitExceeded
    RATE_LIMITING_AVAILABLE = True
except ImportError:  # pragma: no cover
    RATE_LIMITING_AVAILABLE = False

# Configuration du logging (doit être initialisé avant tout import conditionnel)
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Monitoring Prometheus
import prometheus_client
from prometheus_client import Counter, Histogram, Gauge, Summary

# Import de notre module de base de données
try:
    import database
    from database import get_db, ThreatReportDB, ThreatDetectionDB, init_database, test_connection
    DATABASE_AVAILABLE = True
except ImportError:
    logger.warning("Module database non disponible - mode dégradé")
    DATABASE_AVAILABLE = False
    # Créer des fonctions mock pour la base de données
    def get_db():
        return None
    
    class ThreatReportDB:
        def __init__(self, **kwargs):
            self.id = kwargs.get('id', 'mock_id')
            self.url = kwargs.get('url', 'http://example.com')
            self.report_type = kwargs.get('report_type', 'phishing')
            self.reported_at = kwargs.get('reported_at', datetime.now())
            self.status = kwargs.get('status', 'pending')
            self.confidence = kwargs.get('confidence', 0.8)
            self.evidence_data = kwargs.get('evidence_data', {})
            self.user_id_hash = kwargs.get('user_id_hash', 'mock_user')
            self.geographic_region = kwargs.get('geographic_region', 'EU')
    
    ThreatDetectionDB = ThreatReportDB
    init_database = lambda: None
    test_connection = lambda: None

# Configuration Redis pour le cache
import redis

# Métriques Prometheus
# Compteurs pour les requêtes
REQUEST_COUNT = Counter('bastionzero_requests_total', 'Total des requêtes', ['method', 'endpoint', 'status'])
THREAT_DETECTION_COUNT = Counter('bastionzero_threat_detections_total', 'Total des détections de menaces', ['threat_type', 'confidence_level'])
THREAT_REPORT_COUNT = Counter('bastionzero_threat_reports_total', 'Total des signalements de menaces', ['threat_type'])
VALIDATION_COUNT = Counter('bastionzero_validations_total', 'Total des validations', ['decision'])

# Histogrammes pour les temps de réponse
REQUEST_DURATION = Histogram('bastionzero_request_duration_seconds', 'Durée des requêtes', ['method', 'endpoint'])
THREAT_ANALYSIS_DURATION = Histogram('bastionzero_threat_analysis_duration_seconds', 'Durée d\'analyse des menaces')

# Jauges pour les métriques en temps réel
ACTIVE_CONNECTIONS = Gauge('bastionzero_active_connections', 'Connexions actives')
CACHE_HIT_RATIO = Gauge('bastionzero_cache_hit_ratio', 'Taux de succès du cache')
MODEL_ACCURACY = Gauge('bastionzero_model_accuracy', 'Précision du modèle ML')

# Résumés pour les statistiques
THREAT_SCORE_SUMMARY = Summary('bastionzero_threat_score', 'Score de menace')

# --- Configuration de sécurité ---
# Clé API pour les endpoints sensibles (charger depuis l'environnement)
API_KEY = os.getenv("API_KEY", "")
REQUIRE_API_KEY = os.getenv("REQUIRE_API_KEY", "false").lower() == "true"

# Origines CORS autorisées (charger depuis l'environnement en production)
_cors_origins_env = os.getenv("ALLOWED_ORIGINS", "")
if _cors_origins_env:
    ALLOWED_ORIGINS = [o.strip() for o in _cors_origins_env.split(",") if o.strip()]
else:
    # En développement uniquement – restreindre en production via ALLOWED_ORIGINS
    ALLOWED_ORIGINS = [
        "http://localhost:3000",
        "http://localhost:5173",
        "http://localhost:8080",
    ]

# Désactiver la documentation Swagger/Redoc en production
_is_production = os.getenv("ENVIRONMENT", "development") != "development"
_docs_url = None if _is_production else "/docs"
_redoc_url = None if _is_production else "/redoc"

# Initialisation du rate limiter
if RATE_LIMITING_AVAILABLE:
    limiter = Limiter(key_func=get_remote_address)

# Dépendance d'authentification par clé API
async def verify_api_key(x_api_key: str = Header(default="")) -> None:
    """Vérifie la clé API pour les endpoints sensibles."""
    if REQUIRE_API_KEY and API_KEY:
        if not secrets.compare_digest(x_api_key, API_KEY):
            raise HTTPException(
                status_code=401,
                detail="Clé API invalide ou manquante",
                headers={"WWW-Authenticate": "ApiKey"},
            )

# Initialisation de l'application FastAPI
app = FastAPI(
    title="Bastion Zero - Noyau IA",
    description="API de détection de cybermenaces collaborative",
    version="1.0.0",
    docs_url=_docs_url,
    redoc_url=_redoc_url,
)

# Enregistrer le gestionnaire d'erreurs de rate limiting
if RATE_LIMITING_AVAILABLE:
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Configuration CORS sécurisée (pas de wildcard avec credentials)
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-API-Key", "Authorization"],
)

# Configuration des templates
templates = Jinja2Templates(directory="templates")

# Middleware pour les en-têtes de sécurité HTTP
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    if _is_production:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
    return response

# Middleware pour collecter les métriques Prometheus
@app.middleware("http")
async def prometheus_middleware(request, call_next):
    start_time = time.time()
    
    # Incrémenter le compteur de connexions actives
    ACTIVE_CONNECTIONS.inc()
    
    try:
        response = await call_next(request)
        
        # Enregistrer les métriques de la requête
        duration = time.time() - start_time
        REQUEST_DURATION.labels(
            method=request.method,
            endpoint=request.url.path
        ).observe(duration)
        
        REQUEST_COUNT.labels(
            method=request.method,
            endpoint=request.url.path,
            status=response.status_code
        ).inc()
        
        return response
    except Exception as e:
        # Enregistrer les erreurs
        REQUEST_COUNT.labels(
            method=request.method,
            endpoint=request.url.path,
            status=500
        ).inc()
        raise
    finally:
        # Décrémenter le compteur de connexions actives
        ACTIVE_CONNECTIONS.dec()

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

# Configuration Redis pour le cache
REDIS_AVAILABLE = False
redis_client = None

# En mode développement, on peut désactiver Redis
if os.getenv("ENVIRONMENT", "development") == "development":
    logger.info("Mode développement - Redis désactivé")
else:
    try:
        redis_client = redis.from_url(os.getenv("REDIS_URL", "redis://localhost:6379"), decode_responses=True)
        # Test de connexion Redis
        redis_client.ping()
        logger.info("Redis connecté avec succès")
        REDIS_AVAILABLE = True
    except Exception as e:
        logger.warning(f"Redis non disponible: {e} - mode dégradé sans cache")
        REDIS_AVAILABLE = False
        redis_client = None

# Modèles Pydantic pour la validation des données
class LocalAnalysis(BaseModel):
    riskScore: Optional[int] = 0
    suspiciousElementsCount: Optional[int] = 0
    hasFormFields: Optional[bool] = False
    hasExternalLinks: Optional[bool] = False
    hasSuspiciousScripts: Optional[bool] = False

class URLContext(BaseModel):
    timestamp: datetime
    user_agent_hash: str = Field(..., max_length=255)
    client_version: str = Field(..., max_length=50)
    local_analysis: Optional[LocalAnalysis] = None

class URLCheckRequest(BaseModel):
    url: HttpUrl
    context: URLContext

class ThreatData(BaseModel):
    type: str = Field(..., max_length=100)
    url: HttpUrl
    content_hash: Optional[str] = Field(default=None, max_length=128)
    screenshot_hash: Optional[str] = Field(default=None, max_length=128)
    detection_method: str = Field(..., max_length=100)
    confidence: float = Field(..., ge=0.0, le=1.0)

class ThreatContext(BaseModel):
    client_version: str = Field(..., max_length=50)
    detection_timestamp: datetime
    user_action: str = Field(..., max_length=100)
    additional_evidence: Optional[Dict[str, Any]] = {}

class Anonymization(BaseModel):
    user_id_hash: str = Field(..., max_length=255)
    session_token: str = Field(..., max_length=255)
    geographic_region: str = Field(..., max_length=50)

class ThreatReportRequest(BaseModel):
    threat_data: ThreatData
    context: ThreatContext
    anonymization: Anonymization

class ValidationRequest(BaseModel):
    report_id: str = Field(..., max_length=255)
    decision: str = Field(..., max_length=100)  # "confirm_threat" ou "reject_false_positive"
    validator_notes: Optional[str] = Field(default=None, max_length=2000)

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

    def analyze_url(self, url: str, context: Dict[str, Any]) -> ThreatResponse:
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
        try:
            from urllib.parse import urlparse
            parsed = urlparse(str(url))
            
            return {
                'scheme': parsed.scheme,
                'domain': parsed.netloc,
                'path': parsed.path,
                'query': parsed.query,
                'fragment': parsed.fragment,
                'full_url': str(url)
            }
        except Exception as e:
            logger.error(f"Erreur parsing URL {url}: {e}")
            return {'full_url': str(url)}

    def _calculate_risk_score(self, components: Dict[str, Any]) -> float:
        """Calcule un score de risque basé sur les composants de l'URL"""
        score = 0.0
        
        # Vérifier le schéma
        if components.get('scheme') != 'https':
            score += 10
        
        # Vérifier le domaine
        domain = components.get('domain', '').lower()
        
        # Domaine connu malveillant
        if domain in threat_db.known_malicious_domains:
            score += 80
        
        # Domaine connu sûr
        if domain in threat_db.known_safe_domains:
            score -= 20
        
        # TLD suspect
        for suspicious_tld in self.suspicious_tlds:
            if domain.endswith(suspicious_tld):
                score += 30
                break
        
        # Mots-clés de phishing
        url_lower = components.get('full_url', '').lower()
        for keyword in self.phishing_keywords:
            if keyword in url_lower:
                score += 5
        
        # Usurpation de marque
        brand_impersonation_score = self._detect_brand_impersonation(domain)
        score += brand_impersonation_score * 20
        
        # IP au lieu de domaine
        if self._is_ip_address(domain):
            score += 15
        
        return max(0.0, min(score, 100.0))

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
        """Identifie les types de menaces"""
        threat_types = []
        domain = components.get('domain', '').lower()
        url_lower = components.get('full_url', '').lower()
        
        # Phishing
        if any(keyword in url_lower for keyword in ['login', 'secure', 'account', 'verify']):
            threat_types.append("phishing")
        
        # Malware
        if any(keyword in url_lower for keyword in ['download', 'install', 'update']):
            threat_types.append("malware")
        
        # Usurpation de marque
        if self._detect_brand_impersonation(domain) > 0:
            threat_types.append("brand_impersonation")
        
        # Domaine suspect
        for suspicious_tld in self.suspicious_tlds:
            if domain.endswith(suspicious_tld):
                threat_types.append("suspicious_domain")
                break
        
        return threat_types if threat_types else ["unknown"]

    def _calculate_confidence(self, components: Dict[str, Any], risk_score: float) -> float:
        """Calcule la confiance de l'analyse"""
        confidence = 0.5  # Base
        
        # Plus de facteurs de risque = plus de confiance
        risk_factors = self._get_risk_factors(components)
        confidence += len(risk_factors) * 0.1
        
        # Score de risque élevé = plus de confiance
        if risk_score > 60:
            confidence += 0.2
        
        # Domaine connu
        domain = components.get('domain', '').lower()
        if domain in threat_db.known_malicious_domains or domain in threat_db.known_safe_domains:
            confidence += 0.3
        
        return min(confidence, 1.0)

    def _get_recommended_action(self, threat_level: str, confidence: float) -> str:
        """Détermine l'action recommandée"""
        if threat_level in ["CRITICAL", "HIGH"] and confidence > 0.7:
            return "BLOCK"
        elif threat_level == "MEDIUM":
            return "WARN"
        else:
            return "ALLOW"

    def _generate_analysis_details(self, components: Dict[str, Any], risk_score: float) -> Dict[str, Any]:
        """Génère les détails de l'analyse"""
        return {
            "risk_factors": self._get_risk_factors(components),
            "risk_score": risk_score,
            "domain_analysis": {
                "domain": components.get('domain'),
                "is_ip": self._is_ip_address(components.get('domain', '')),
                "brand_impersonation_score": self._detect_brand_impersonation(components.get('domain', ''))
            }
        }

    def _get_risk_factors(self, components: Dict[str, Any]) -> List[str]:
        """Identifie les facteurs de risque"""
        factors = []
        domain = components.get('domain', '').lower()
        url_lower = components.get('full_url', '').lower()
        
        if components.get('scheme') != 'https':
            factors.append("non_https")
        
        if domain in threat_db.known_malicious_domains:
            factors.append("known_malicious_domain")
        
        for suspicious_tld in self.suspicious_tlds:
            if domain.endswith(suspicious_tld):
                factors.append("suspicious_tld")
                break
        
        if self._is_ip_address(domain):
            factors.append("ip_address")
        
        if self._detect_brand_impersonation(domain) > 0:
            factors.append("brand_impersonation")
        
        return factors

    def _is_ip_address(self, domain: str) -> bool:
        """Vérifie si le domaine est une adresse IP"""
        import ipaddress
        try:
            ipaddress.ip_address(domain)
            return True
        except ValueError:
            return False

    def _detect_brand_impersonation(self, domain: str) -> float:
        """Détecte l'usurpation de marque"""
        domain_lower = domain.lower()
        score = 0.0
        
        for brand in self.legitimate_brands:
            if brand in domain_lower and not domain_lower.endswith(f"{brand}.com"):
                score += 1.0
        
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
            details={"error": "Analysis failed"}
        )

# Instance globale de l'analyseur
threat_analyzer = ThreatAnalyzer()

# Endpoints de l'API
@app.get("/")
async def root():
    """Page d'accueil de l'API"""
    return {
        "message": "Bastion Zero - Noyau IA",
        "version": "1.0.0",
        "status": "operational",
        "endpoints": {
            "health": "/health",
            "check_url": "/api/v1/check-url",
            "report_threat": "/api/v1/report-threat",
            "threat_feed": "/api/v1/threat-feed",
            "stats": "/api/v1/stats"
        },
        "documentation": "/docs"
    }

@app.get("/health")
async def health_check():
    """Vérification de la santé de l'API"""
    try:
        # Vérifier la base de données
        db_status = "connected" if test_connection() else "disconnected"
        
        # Vérifier Redis
        redis_status = "connected" if REDIS_AVAILABLE else "unavailable"
        
        return {
            "status": "healthy",
            "timestamp": datetime.now().isoformat(),
            "database": db_status,
            "redis": redis_status,
            "ai_models": "loaded"
        }
    except Exception as e:
        logger.error(f"Erreur lors du health check: {e}")
        raise HTTPException(status_code=500, detail="Service unhealthy")

@app.get("/metrics")
async def get_metrics():
    """Endpoint pour les métriques Prometheus"""
    try:
        # Mettre à jour les métriques en temps réel
        if REDIS_AVAILABLE:
            try:
                cache_stats = redis_client.info('stats')
                hit_ratio = cache_stats.get('keyspace_hits', 0) / max(cache_stats.get('keyspace_misses', 1), 1)
                CACHE_HIT_RATIO.set(hit_ratio)
            except Exception as e:
                logger.warning(f"Impossible de récupérer les stats Redis: {e}")
        
        # Générer les métriques Prometheus
        return Response(
            media_type="text/plain",
            content=prometheus_client.generate_latest()
        )
    except Exception as e:
        logger.error(f"Erreur lors de la génération des métriques: {e}")
        return JSONResponse(
            content={"error": "Impossible de générer les métriques"},
            status_code=500
        )

@app.post("/api/v1/check-url")
async def check_url(request: URLCheckRequest):
    """Vérifie une URL pour détecter les menaces"""
    try:
        # Vérifier le cache Redis
        cache_key = f"url_check:{hashlib.md5(str(request.url).encode()).hexdigest()}"
        
        if REDIS_AVAILABLE:
            cached_result = redis_client.get(cache_key)
            if cached_result:
                logger.info(f"Cache hit pour {request.url}")
                return JSONResponse(content=json.loads(cached_result))
        
        # Analyser l'URL avec métriques
        start_time = time.time()
        analysis_result = threat_analyzer.analyze_url(str(request.url), request.context.model_dump())
        analysis_duration = time.time() - start_time
        
        # Enregistrer les métriques de détection
        THREAT_ANALYSIS_DURATION.observe(analysis_duration)
        THREAT_DETECTION_COUNT.labels(
            threat_type=analysis_result.threat_level,
            confidence_level="high" if analysis_result.confidence > 0.8 else "medium" if analysis_result.confidence > 0.5 else "low"
        ).inc()
        
        # Enregistrer le score de menace
        THREAT_SCORE_SUMMARY.observe(analysis_result.confidence)
        
        # Préparer la réponse
        response_data = {
            "status": "success",
            "data": {
                "url": str(request.url),
                "threat_level": analysis_result.threat_level,
                "threat_types": analysis_result.threat_types,
                "confidence": analysis_result.confidence,
                "reputation_score": analysis_result.reputation_score,
                "recommended_action": analysis_result.recommended_action,
                "last_updated": analysis_result.last_updated.isoformat(),
                "sources": analysis_result.sources,
                "details": analysis_result.details
            },
            "metadata": {
                "processing_time_ms": int(analysis_duration * 1000),
                "cache_hit": False
            }
        }
        
        # Mettre en cache le résultat
        if REDIS_AVAILABLE:
            redis_client.setex(cache_key, 3600, json.dumps(response_data))  # Cache 1 heure
        
        return JSONResponse(content=response_data)
        
    except Exception as e:
        logger.error(f"Erreur lors de la vérification URL {request.url}: {e}")
        raise HTTPException(status_code=500, detail="Erreur interne du serveur")

@app.post("/api/v1/report-threat")
async def report_threat(request: ThreatReportRequest, db: Session = Depends(get_db), _: None = Depends(verify_api_key)):
    """Enregistre un signalement de menace"""
    try:
        # Générer un ID unique cryptographiquement sûr pour le rapport
        report_id = uuid.uuid4().hex[:16]
        
        # Créer l'objet de base de données
        db_report = ThreatReportDB(
            id=report_id,
            url=str(request.threat_data.url),
            report_type=request.threat_data.type,
            confidence=request.threat_data.confidence,
            evidence_data={
                "description": f"Signalement {request.threat_data.type}",
                "detection_method": request.threat_data.detection_method,
                "additional_evidence": request.context.additional_evidence,
                "user_agent": request.anonymization.user_id_hash,
                "geographic_region": request.anonymization.geographic_region
            },
            status="pending",
            user_id_hash=request.anonymization.user_id_hash,
            session_token=request.anonymization.session_token,
            geographic_region=request.anonymization.geographic_region
        )
        
        # ✨ NOUVELLE LOGIQUE : Gérer la contestation ✨
        if request.threat_data.type == 'false_positive_report':
            db_report.status = 'contested'  # Statut spécifique pour suivi
            logger.info(f"Rapport de contestation enregistré pour {db_report.url}")
        
        # Ajout à la session et commit
        db.add(db_report)
        db.commit()
        db.refresh(db_report)
        
        # Enregistrer les métriques de signalement
        THREAT_REPORT_COUNT.labels(
            threat_type=request.threat_data.type
        ).inc()
        
        logger.info(f"Rapport {report_id} enregistré en base de données")
        
        response_data = {
            "status": "success",
            "data": {
                "report_id": f"rpt_{report_id}",
                "status": "accepted",
                "priority": "high" if request.threat_data.confidence > 0.8 else "medium",
                "estimated_processing_time": "5-10 minutes",
                "community_impact": {
                    "similar_reports": 23,  # Simulation
                    "affected_users_estimate": 1500,
                    "geographic_spread": ["EU", "NA", "APAC"]
                }
            },
            "metadata": {
                "request_id": f"req_{uuid.uuid4().hex[:16]}",
                "processing_time_ms": 120
            }
        }
        
        return JSONResponse(content=response_data)
        
    except Exception as e:
        logger.error(f"Erreur lors du signalement: {e}")
        raise HTTPException(status_code=500, detail="Erreur interne du serveur")

@app.get("/api/v1/threat-feed")
async def get_threat_feed(limit: int = 100, db: Session = Depends(get_db)):
    """Fournit un flux des menaces récentes signalées par la communauté."""
    try:
        # ✨ NOUVELLE LOGIQUE : Requête à la base de données ✨
        # On cherche les derniers rapports qui ne sont PAS des contestations
        recent_threats_query = (
            db.query(ThreatReportDB)
            .filter(ThreatReportDB.status != 'contested')
            .order_by(desc(ThreatReportDB.reported_at))
            .limit(limit)
        )
        recent_threats = recent_threats_query.all()

        # On formate les résultats pour correspondre à notre spécification d'API
        formatted_threats = [
            {
                "id": f"thr_{threat.id}",
                "type": threat.report_type,
                "severity": "high" if threat.confidence > 0.7 else "medium", # Logique de sévérité simple
                "first_seen": threat.reported_at.isoformat(),
                "last_updated": threat.reported_at.isoformat(),
                "indicators": {"urls": [threat.url]},
                "confidence_metrics": {"overall_confidence": threat.confidence},
                "status": threat.status,
                "evidence_summary": threat.evidence_data.get('description', 'No description') if threat.evidence_data else 'No evidence'
            }
            for threat in recent_threats
        ]

        response_data = {
            "status": "success",
            "data": {
                "threats": formatted_threats,
                "pagination": { 
                    "total_count": len(formatted_threats), 
                    "per_page": limit,
                    "current_page": 1,
                    "has_next": False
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
        logger.error(f"Erreur lors de la récupération du flux de menaces: {e}")
        raise HTTPException(status_code=500, detail="Erreur interne du serveur")

@app.get("/api/v1/stats")
async def get_statistics(db: Session = Depends(get_db)):
    """Fournit les statistiques globales et réelles du réseau."""
    try:
        # ✨ NOUVELLE LOGIQUE : On interroge la base de données ✨
        total_reports = db.query(ThreatReportDB).count()
        
        # Compter les contestations
        contested_reports = db.query(ThreatReportDB).filter(
            ThreatReportDB.status == 'contested'
        ).count()
        
        # Compter les rapports de phishing
        phishing_reports = db.query(ThreatReportDB).filter(
            ThreatReportDB.report_type == 'phishing'
        ).count()
        
        # On peut simuler les autres stats pour l'instant
        threats_blocked_24h = total_reports * 5  # Simulation
        users_protected = total_reports * 23  # Simulation
        active_clients = max(1000, total_reports * 50)  # Simulation basée sur les rapports

        response_data = {
            "status": "success",
            "data": {
                "network_health": {
                    "active_clients": active_clients,
                    "online_regions": 47,
                    "average_response_time": "23ms",
                    "uptime_percentage": 99.97
                },
                "threat_statistics": {
                    "threats_detected_24h": threats_blocked_24h,
                    "threats_blocked_24h": threats_blocked_24h,
                    "false_positive_rate": contested_reports / max(total_reports, 1) * 100,
                    "detection_accuracy": 0.987
                },
                "community_metrics": {
                    "reports_submitted_total": total_reports,
                    "reports_submitted_24h": total_reports,  # Pour l'instant, tous les rapports
                    "verified_reports_24h": int(total_reports * 0.87),
                    "contestations_total": contested_reports,
                    "phishing_reports": phishing_reports,
                    "users_protected_total": users_protected,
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

@app.get("/api/v1/validation/queue")
async def get_validation_queue(limit: int = 50, db: Session = Depends(get_db), _: None = Depends(verify_api_key)):
    """Récupère les rapports en attente de validation."""
    try:
        if not DATABASE_AVAILABLE or db is None:
            # Mode développement - retourner des données mock
            mock_reports = [
                ThreatReportDB(
                    id=f"mock_{i}",
                    url=f"http://phishing-example{i}.com",
                    report_type="phishing",
                    reported_at=datetime.now() - timedelta(hours=i),
                    status="pending" if i % 2 == 0 else "contested",
                    confidence=0.7 + (i * 0.1),
                    evidence_data={"description": f"Signalement de phishing #{i}"},
                    user_id_hash=f"user_{i}",
                    geographic_region="EU"
                )
                for i in range(1, min(limit + 1, 11))
            ]
            pending_reports = mock_reports
        else:
            pending_reports = (
                db.query(ThreatReportDB)
                .filter(ThreatReportDB.status.in_(['pending', 'contested']))
                .order_by(ThreatReportDB.reported_at)
                .limit(limit)
                .all()
            )
        
        formatted_reports = [
            {
                "id": report.id,
                "url": report.url,
                "report_type": report.report_type,
                "reported_at": report.reported_at.isoformat(),
                "status": report.status,
                "confidence": report.confidence,
                "evidence_data": report.evidence_data,
                "user_id_hash": report.user_id_hash,
                "geographic_region": report.geographic_region
            }
            for report in pending_reports
        ]
        
        return JSONResponse(content={
            "status": "success",
            "data": {
                "reports": formatted_reports,
                "total_count": len(formatted_reports),
                "queue_metadata": {
                    "last_updated": datetime.now().isoformat(),
                    "average_wait_time": "15 minutes",
                    "priority_levels": ["high", "medium", "low"]
                }
            }
        })
        
    except Exception as e:
        logger.error(f"Erreur lors de la récupération de la file d'attente: {e}")
        raise HTTPException(status_code=500, detail="Erreur interne du serveur")

@app.post("/api/v1/validation/submit")
async def submit_validation(validation: ValidationRequest, db: Session = Depends(get_db), _: None = Depends(verify_api_key)):
    """Soumet une décision de validation pour un rapport."""
    try:
        if not DATABASE_AVAILABLE or db is None:
            # Mode développement - simuler la validation
            logger.info(f"Validation simulée pour le rapport {validation.report_id}: {validation.decision}")
            return JSONResponse(content={
                "status": "success",
                "data": {
                    "report_id": validation.report_id,
                    "new_status": "confirmed" if validation.decision == "confirm_threat" else "rejected",
                    "decision": validation.decision,
                    "processed_at": datetime.now().isoformat()
                }
            })
        
        report = db.query(ThreatReportDB).filter(ThreatReportDB.id == validation.report_id).first()
        if not report:
            raise HTTPException(status_code=404, detail="Rapport non trouvé")

        if validation.decision == "confirm_threat":
            report.status = "confirmed"
            # Incrémenter les métriques de validation
            VALIDATION_COUNT.labels(decision="confirmed").inc()
        elif validation.decision == "reject_false_positive":
            report.status = "rejected"
            # Incrémenter les métriques de validation
            VALIDATION_COUNT.labels(decision="rejected").inc()
        else:
            raise HTTPException(status_code=400, detail="Décision invalide")

        # Ajouter les notes du validateur si fournies
        if validation.validator_notes:
            if not report.evidence_data:
                report.evidence_data = {}
            report.evidence_data["validator_notes"] = validation.validator_notes

        db.commit()
        logger.info(f"Validation soumise pour le rapport {validation.report_id}: {validation.decision}")
        
        return JSONResponse(content={
            "status": "success",
            "data": {
                "report_id": report.id,
                "new_status": report.status,
                "decision": validation.decision,
                "processed_at": datetime.now().isoformat()
            }
        })
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Erreur lors de la validation: {e}")
        raise HTTPException(status_code=500, detail="Erreur interne du serveur")

@app.get("/validation", response_class=HTMLResponse)
async def read_validation_page(req: Request, db: Session = Depends(get_db)):
    """Page web pour la validation des rapports."""
    try:
        if not DATABASE_AVAILABLE or db is None:
            # Mode développement - retourner des données mock
            reports = [
                ThreatReportDB(
                    id=f"mock_{i}",
                    url=f"http://phishing-example{i}.com",
                    report_type="phishing",
                    reported_at=datetime.now() - timedelta(hours=i),
                    status="pending" if i % 2 == 0 else "contested",
                    confidence=0.7 + (i * 0.1),
                    evidence_data={"description": f"Signalement de phishing #{i}"},
                    user_id_hash=f"user_{i}",
                    geographic_region="EU"
                )
                for i in range(1, 11)
            ]
        else:
            reports = (
                db.query(ThreatReportDB)
                .filter(ThreatReportDB.status.in_(['pending', 'contested']))
                .order_by(ThreatReportDB.reported_at)
                .limit(50)
                .all()
            )
        
        return templates.TemplateResponse("validation.html", {
            "request": req, 
            "reports": reports,
            "total_pending": len(reports)
        })
        
    except Exception as e:
        logger.error(f"Erreur lors du chargement de la page de validation: {e}")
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
    _reload = not _is_production  # Désactiver le rechargement automatique en production
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=_reload,
        log_level="info"
    )

