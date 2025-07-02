# Architecture Complète de Bastion Zero

**Auteur :** Manus AI  
**Date :** 1er Juillet 2025  
**Version :** 1.0  

## Résumé Exécutif

Bastion Zero représente une initiative révolutionnaire dans le domaine de la cybersécurité mondiale. Il s'agit de créer un système immunitaire numérique décentralisé, open-source et gratuit, conçu pour protéger les citoyens du monde entier contre les cybermenaces sophistiquées. Ce système repose sur trois piliers fondamentaux : la décentralisation pour éviter les points de défaillance uniques, l'anonymat pour protéger la vie privée des utilisateurs, et la gouvernance communautaire pour assurer la transparence et l'équité.

L'architecture proposée dans ce document établit les fondations techniques d'un écosystème de sécurité collaborative où chaque utilisateur devient un capteur dans un réseau mondial de détection des menaces. En partageant anonymement les informations sur les menaces détectées, le système crée une intelligence collective capable de s'adapter rapidement aux nouvelles formes d'attaques cybernétiques.

Cette approche collaborative s'inspire des principes de l'immunité collective en biologie, où la protection d'un groupe dépend de la participation active de ses membres. Dans le contexte numérique, cela signifie que plus le nombre d'utilisateurs participant au réseau Bastion Zero est élevé, plus la protection offerte à l'ensemble de la communauté est efficace.




## 1. Architecture Globale du Système

### 1.1 Vue d'Ensemble Architecturale

L'architecture de Bastion Zero s'articule autour de trois composants principaux interconnectés, formant un écosystème de sécurité distribué et résilient. Cette conception modulaire permet une évolutivité horizontale et une maintenance simplifiée, tout en garantissant la robustesse nécessaire pour un système de sécurité critique.

Le premier composant, le Client Sentinelle, agit comme l'interface utilisateur et le capteur de première ligne. Il s'intègre directement dans l'environnement de navigation de l'utilisateur sous forme d'extension de navigateur ou d'application mobile, collectant en temps réel les informations sur les menaces potentielles tout en préservant l'anonymat de l'utilisateur.

Le deuxième composant, l'API de Collecte et de Réponse, constitue la couche de communication centrale du système. Elle orchestre les échanges de données entre les clients et le noyau d'analyse, tout en gérant l'authentification, la validation des données et la distribution des alertes de sécurité.

Le troisième composant, le Noyau d'Analyse IA, représente le cerveau du système. Il traite les données collectées par l'ensemble du réseau, applique des algorithmes d'apprentissage automatique pour détecter les nouvelles menaces, et génère des signatures de sécurité distribuées à l'ensemble de la communauté.

### 1.2 Diagramme d'Architecture Système

```mermaid
graph TB
    subgraph "Couche Client"
        CE[Extension Chrome]
        MA[Application Mobile]
        WA[Application Web]
    end
    
    subgraph "Couche API"
        LB[Load Balancer]
        API1[API Instance 1]
        API2[API Instance 2]
        API3[API Instance N]
        CACHE[Cache Redis]
    end
    
    subgraph "Couche Analyse"
        AI[Noyau IA Principal]
        ML1[Module ML Phishing]
        ML2[Module ML Malware]
        ML3[Module ML Désinformation]
        QUEUE[Queue de Traitement]
    end
    
    subgraph "Couche Données"
        PG[(PostgreSQL Principal)]
        CH[(ClickHouse Analytics)]
        IPFS[(IPFS Décentralisé)]
        BACKUP[(Backup Distribué)]
    end
    
    subgraph "Couche Gouvernance"
        GOV[Comité Gouvernance]
        ETH[Comité Éthique]
        VOTE[Système Vote]
    end
    
    CE --> LB
    MA --> LB
    WA --> LB
    
    LB --> API1
    LB --> API2
    LB --> API3
    
    API1 --> CACHE
    API2 --> CACHE
    API3 --> CACHE
    
    API1 --> QUEUE
    API2 --> QUEUE
    API3 --> QUEUE
    
    QUEUE --> AI
    AI --> ML1
    AI --> ML2
    AI --> ML3
    
    AI --> PG
    AI --> CH
    AI --> IPFS
    
    PG --> BACKUP
    CH --> BACKUP
    
    GOV --> VOTE
    ETH --> VOTE
    VOTE --> AI
```

### 1.3 Flux de Données et Interactions

Le flux de données dans le système Bastion Zero suit un modèle bidirectionnel optimisé pour la performance et la sécurité. Lorsqu'un utilisateur navigue sur Internet, le Client Sentinelle analyse en continu les URLs visitées, les téléchargements initiés et les contenus affichés. Cette analyse locale permet de détecter immédiatement les menaces connues sans nécessiter de communication avec le serveur, préservant ainsi la vie privée et réduisant la latence.

Pour les éléments suspects ou inconnus, le client initie une requête sécurisée vers l'API de Collecte et de Réponse. Cette requête contient des données anonymisées et hachées, empêchant l'identification de l'utilisateur ou de ses habitudes de navigation. L'API valide la requête, consulte le cache pour les réponses récentes, et transmet les nouvelles menaces potentielles au Noyau d'Analyse IA.

Le Noyau d'Analyse IA traite les données reçues en utilisant des modèles d'apprentissage automatique spécialisés. Chaque type de menace (phishing, malware, désinformation) est analysé par des modules dédiés, permettant une spécialisation et une précision accrues. Les résultats de l'analyse sont ensuite propagés à l'ensemble du réseau, créant une mise à jour en temps réel des signatures de sécurité.

Cette architecture garantit que chaque nouvelle menace détectée par un utilisateur bénéficie rapidement à l'ensemble de la communauté, créant un effet de réseau où la sécurité collective s'améliore continuellement grâce à la participation de chaque membre.



## 2. Choix Technologiques et Stack Technique

### 2.1 Philosophie de Sélection Technologique

La sélection de la stack technologique pour Bastion Zero repose sur quatre critères fondamentaux : la performance, la sécurité, la maintenabilité et l'adoption communautaire. Chaque composant du système nécessite des technologies spécialisées optimisées pour ses fonctions spécifiques, tout en maintenant une cohérence architecturale globale.

La performance est cruciale car le système doit traiter des millions de requêtes simultanées provenant d'utilisateurs du monde entier. La latence doit être minimisée pour ne pas impacter l'expérience de navigation, tandis que le débit doit être maximisé pour gérer les pics de charge. La sécurité constitue le cœur même du projet, nécessitant des technologies éprouvées et régulièrement auditées. La maintenabilité assure la pérennité du projet open-source, favorisant des technologies avec une documentation complète et une communauté active. Enfin, l'adoption communautaire garantit la disponibilité de développeurs compétents et la continuité du support technique.

### 2.2 Stack Technologique du Client Sentinelle

**Frontend : JavaScript/TypeScript + React**

Le Client Sentinelle utilise une architecture basée sur JavaScript moderne avec TypeScript pour le typage statique, garantissant une meilleure robustesse du code. React est choisi pour sa maturité, sa performance et son écosystème riche en composants réutilisables. Cette combinaison permet de développer simultanément l'extension de navigateur, l'application web et l'application mobile avec un maximum de code partagé.

L'extension de navigateur utilise les APIs Web Extensions standardisées, assurant la compatibilité avec Chrome, Firefox, Safari et Edge. Le manifest V3 est privilégié pour sa sécurité renforcée et sa conformité aux standards futurs. Les Service Workers remplacent les scripts de background traditionnels, offrant de meilleures performances et une gestion d'énergie optimisée.

**Sécurité Client : WebAssembly (WASM) + Rust**

Les algorithmes de détection critiques sont implémentés en Rust et compilés en WebAssembly pour garantir des performances natives tout en maintenant la sécurité du sandbox navigateur. Cette approche protège la propriété intellectuelle des algorithmes de détection tout en offrant une exécution rapide des analyses locales.

**Communication : GraphQL + Apollo Client**

GraphQL est sélectionné pour sa flexibilité et son efficacité dans les requêtes de données. Apollo Client gère le cache local, la synchronisation hors-ligne et les mises à jour en temps réel via les subscriptions GraphQL. Cette architecture permet au client de fonctionner efficacement même avec une connectivité intermittente.

### 2.3 Stack Technologique de l'API de Collecte et de Réponse

**Backend : Go (Golang)**

Go est choisi pour l'API principale en raison de ses performances exceptionnelles en concurrence, sa simplicité de déploiement et sa robustesse pour les services haute disponibilité. Le runtime Go gère nativement des milliers de goroutines simultanées, idéal pour traiter les requêtes massives du réseau Bastion Zero.

Le framework Gin est utilisé pour sa légèreté et sa performance, complété par des middlewares personnalisés pour l'authentification, la limitation de débit et la journalisation sécurisée. La compilation statique de Go facilite le déploiement en conteneurs Docker et l'orchestration Kubernetes.

**API Design : GraphQL + gqlgen**

L'API expose un schéma GraphQL unifié généré automatiquement à partir des définitions Go via gqlgen. Cette approche garantit la cohérence entre le code et la documentation, tout en offrant aux clients la flexibilité de requêter exactement les données nécessaires.

**Cache et Session : Redis Cluster**

Redis Cluster assure la mise en cache distribuée et la gestion des sessions utilisateur. La réplication automatique et le partitioning horizontal garantissent la haute disponibilité et les performances constantes même lors de pannes de nœuds individuels.

**Message Queue : Apache Kafka**

Kafka gère les flux de données asynchrones entre l'API et le Noyau d'Analyse IA. Sa capacité de traitement de millions de messages par seconde et sa durabilité des données en font le choix idéal pour un système critique. Les topics Kafka sont partitionnés par type de menace pour optimiser le traitement parallèle.

### 2.4 Stack Technologique du Noyau d'Analyse IA

**Machine Learning : Python + PyTorch**

Python reste le langage de référence pour l'intelligence artificielle grâce à son écosystème riche et sa facilité de développement. PyTorch est privilégié pour sa flexibilité dans la recherche et son support natif de la production via TorchScript et TorchServe.

Les modèles de détection utilisent des architectures de deep learning spécialisées : Transformers pour l'analyse de texte et la détection de désinformation, CNN pour l'analyse d'images et la détection de phishing visuel, et RNN/LSTM pour l'analyse de séquences temporelles de navigation.

**Orchestration ML : Kubeflow + MLflow**

Kubeflow orchestre les pipelines d'entraînement et de déploiement des modèles sur Kubernetes, tandis que MLflow gère le versioning des modèles, le tracking des expériences et le déploiement en production. Cette combinaison assure la reproductibilité et la traçabilité complète du cycle de vie des modèles.

**Traitement Distribué : Apache Spark + Delta Lake**

Spark traite les gros volumes de données pour l'entraînement des modèles et l'analyse batch des tendances de menaces. Delta Lake apporte la fiabilité ACID aux données de formation, garantissant la cohérence lors des mises à jour concurrentes.

**Inference en Temps Réel : NVIDIA Triton + TensorRT**

Triton Inference Server optimise le déploiement des modèles pour l'inférence haute performance, supportant multiple frameworks simultanément. TensorRT accélère l'exécution sur GPU pour les modèles les plus complexes, réduisant la latence de prédiction.

### 2.5 Stack Technologique de Stockage de Données

**Base de Données Principale : PostgreSQL 15**

PostgreSQL est sélectionné pour sa robustesse, sa conformité ACID et ses fonctionnalités avancées de sécurité. Les extensions PostGIS gèrent les données géographiques pour l'analyse de propagation des menaces, tandis que pg_crypto assure le chiffrement au niveau colonne pour les données sensibles.

La réplication streaming avec failover automatique via Patroni garantit la haute disponibilité. Le partitioning horizontal distribue les données par région géographique et par période temporelle pour optimiser les performances des requêtes.

**Analytics et Time Series : ClickHouse**

ClickHouse traite les requêtes analytiques complexes sur les gros volumes de données de menaces. Sa compression columnar et ses index spécialisés permettent des analyses en temps réel sur des téraoctets de données historiques.

Les tables MergeTree optimisent l'insertion massive de nouvelles données de menaces, tandis que les vues matérialisées pré-calculent les agrégations fréquemment utilisées pour les tableaux de bord de monitoring.

**Stockage Décentralisé : IPFS + Filecoin**

IPFS stocke de manière décentralisée les signatures de menaces et les modèles d'IA, garantissant la disponibilité même en cas de censure ou de panne centralisée. Filecoin incite économiquement les nœuds de stockage à maintenir la redondance des données critiques.

Le contenu est adressé par hash cryptographique, assurant l'intégrité et permettant la déduplication automatique. Les gateways IPFS régionales optimisent l'accès selon la localisation géographique des utilisateurs.

### 2.6 Infrastructure et DevOps

**Orchestration : Kubernetes + Helm**

Kubernetes orchestre l'ensemble des services en production, offrant l'auto-scaling, la gestion des secrets et le déploiement sans interruption. Helm standardise les déploiements via des charts versionnés et paramétrables.

Les namespaces isolent les environnements de développement, test et production. Les Network Policies sécurisent les communications inter-services selon le principe du moindre privilège.

**Monitoring : Prometheus + Grafana + Jaeger**

Prometheus collecte les métriques de performance et de sécurité de tous les composants. Grafana visualise ces métriques via des tableaux de bord interactifs. Jaeger trace les requêtes distribuées pour diagnostiquer les problèmes de performance.

AlertManager gère les notifications d'incidents selon des règles sophistiquées, intégrant Slack, email et PagerDuty pour l'escalade automatique.

**CI/CD : GitLab CI + ArgoCD**

GitLab CI automatise les tests, la construction et la sécurisation du code. Les pipelines incluent l'analyse statique de sécurité via SonarQube, les tests de vulnérabilités via Snyk, et les tests de performance automatisés.

ArgoCD implémente le GitOps pour les déploiements, synchronisant automatiquement l'état des clusters avec les configurations versionnées dans Git. Cette approche garantit la traçabilité et la reproductibilité des déploiements.


## 3. Spécifications de l'API REST/GraphQL

### 3.1 Architecture API Hybride

Bastion Zero implémente une architecture API hybride combinant REST pour les opérations simples et GraphQL pour les requêtes complexes. Cette approche optimise les performances tout en offrant la flexibilité nécessaire aux différents types de clients.

L'API REST gère les opérations CRUD basiques et les endpoints haute fréquence nécessitant une latence minimale. GraphQL traite les requêtes complexes nécessitant l'agrégation de données multiples et les subscriptions temps réel. Cette séparation permet d'optimiser chaque protocole selon ses forces spécifiques.

### 3.2 Endpoints REST Principaux

#### 3.2.1 Vérification de Réputation URL

**POST /api/v1/check-url**

Vérifie la réputation d'une URL en temps réel contre la base de données des menaces connues.

```json
{
  "url": "https://example-suspicious-site.com",
  "context": {
    "referrer": "https://legitimate-site.com",
    "user_agent_hash": "sha256:abc123...",
    "timestamp": "2025-07-01T10:30:00Z"
  }
}
```

**Réponse :**
```json
{
  "status": "success",
  "data": {
    "reputation_score": 0.15,
    "threat_level": "HIGH",
    "threat_types": ["phishing", "credential_theft"],
    "confidence": 0.94,
    "last_updated": "2025-07-01T10:25:00Z",
    "sources": ["community_reports", "ml_analysis", "domain_analysis"],
    "recommended_action": "BLOCK",
    "details": {
      "domain_age": 2,
      "ssl_certificate": "invalid",
      "suspicious_keywords": ["secure-login", "verify-account"],
      "similarity_to_legitimate": {
        "target_brand": "PayPal",
        "visual_similarity": 0.87,
        "domain_similarity": 0.72
      }
    }
  },
  "metadata": {
    "request_id": "req_123456789",
    "processing_time_ms": 45,
    "cache_hit": false
  }
}
```

#### 3.2.2 Signalement de Menace

**POST /api/v1/report-threat**

Permet aux clients de signaler une nouvelle menace détectée localement.

```json
{
  "threat_data": {
    "type": "phishing",
    "url": "https://malicious-site.com",
    "content_hash": "sha256:def456...",
    "screenshot_hash": "sha256:ghi789...",
    "detection_method": "user_report",
    "confidence": 0.8
  },
  "context": {
    "client_version": "1.2.3",
    "detection_timestamp": "2025-07-01T10:30:00Z",
    "user_action": "blocked_and_reported",
    "additional_evidence": {
      "form_fields": ["username", "password", "credit_card"],
      "external_links": ["https://legitimate-bank.com"],
      "suspicious_scripts": ["keylogger.js", "form-stealer.js"]
    }
  },
  "anonymization": {
    "user_id_hash": "sha256:jkl012...",
    "session_token": "anonymous_session_345",
    "geographic_region": "EU-WEST"
  }
}
```

**Réponse :**
```json
{
  "status": "success",
  "data": {
    "report_id": "rpt_987654321",
    "status": "accepted",
    "priority": "high",
    "estimated_processing_time": "5-10 minutes",
    "community_impact": {
      "similar_reports": 23,
      "affected_users_estimate": 1500,
      "geographic_spread": ["EU", "NA", "APAC"]
    }
  },
  "metadata": {
    "request_id": "req_234567890",
    "processing_time_ms": 120
  }
}
```

#### 3.2.3 Flux de Menaces Globales

**GET /api/v1/threat-feed**

Fournit un flux en temps réel des nouvelles menaces détectées par le réseau.

**Paramètres de requête :**
- `since`: timestamp ISO 8601 pour les mises à jour incrémentales
- `threat_types`: filtrage par type de menace (phishing,malware,disinformation)
- `severity`: niveau de sévérité minimum (low,medium,high,critical)
- `region`: filtrage géographique (EU,NA,APAC,SA,AF)
- `limit`: nombre maximum d'entrées (défaut: 100, max: 1000)

```json
{
  "status": "success",
  "data": {
    "threats": [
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
          "expert_validation": true
        }
      }
    ],
    "pagination": {
      "total_count": 1247,
      "current_page": 1,
      "per_page": 100,
      "has_next": true,
      "next_cursor": "cursor_789abc123"
    },
    "feed_metadata": {
      "last_updated": "2025-07-01T10:30:00Z",
      "update_frequency": "real-time",
      "data_retention": "90 days",
      "quality_score": 0.94
    }
  }
}
```

#### 3.2.4 Statistiques et Métriques

**GET /api/v1/stats**

Fournit des statistiques globales sur l'état du réseau et l'efficacité de la détection.

```json
{
  "status": "success",
  "data": {
    "network_health": {
      "active_clients": 2847593,
      "online_regions": 47,
      "average_response_time": "23ms",
      "uptime_percentage": 99.97
    },
    "threat_statistics": {
      "threats_detected_24h": 15847,
      "threats_blocked_24h": 2847593,
      "false_positive_rate": 0.003,
      "detection_accuracy": 0.987
    },
    "community_metrics": {
      "reports_submitted_24h": 8934,
      "verified_reports_24h": 7821,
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
```

### 3.3 Schema GraphQL

#### 3.3.1 Types Principaux

```graphql
type Query {
  threatAnalysis(input: ThreatAnalysisInput!): ThreatAnalysisResult
  userDashboard(timeRange: TimeRange): UserDashboard
  communityStats(filters: CommunityFilters): CommunityStatistics
  threatIntelligence(query: ThreatQuery!): [ThreatIntelligence]
}

type Mutation {
  reportThreat(input: ThreatReportInput!): ThreatReportResult
  updateUserPreferences(input: UserPreferencesInput!): UserPreferences
  submitFeedback(input: FeedbackInput!): FeedbackResult
}

type Subscription {
  threatAlerts(filters: AlertFilters): ThreatAlert
  networkStatus: NetworkStatusUpdate
  personalizedRecommendations: SecurityRecommendation
}

type ThreatAnalysisResult {
  id: ID!
  threatLevel: ThreatLevel!
  confidence: Float!
  detectionMethods: [DetectionMethod!]!
  recommendations: [SecurityRecommendation!]!
  relatedThreats: [RelatedThreat!]!
  timeline: [ThreatEvent!]!
}

type UserDashboard {
  protectionStatus: ProtectionStatus!
  recentActivity: [SecurityEvent!]!
  threatsStopped: ThreatStatistics!
  communityContribution: ContributionMetrics!
  personalizedInsights: [SecurityInsight!]!
}

enum ThreatLevel {
  LOW
  MEDIUM
  HIGH
  CRITICAL
}

enum DetectionMethod {
  COMMUNITY_REPORT
  ML_ANALYSIS
  SIGNATURE_MATCH
  BEHAVIORAL_ANALYSIS
  EXPERT_VALIDATION
}
```

### 3.4 Authentification et Sécurité

#### 3.4.1 Authentification Anonyme

Bastion Zero implémente un système d'authentification anonyme basé sur des tokens cryptographiques rotatifs. Chaque client génère une paire de clés asymétriques locale, utilisant la clé publique comme identifiant anonyme et la clé privée pour signer les requêtes.

Les tokens d'accès sont générés via un protocole de preuve de travail léger, empêchant les attaques par déni de service tout en préservant l'anonymat. La rotation automatique des clés toutes les 24 heures empêche le tracking à long terme des utilisateurs.

#### 3.4.2 Chiffrement et Intégrité

Toutes les communications utilisent TLS 1.3 avec Perfect Forward Secrecy. Les données sensibles sont chiffrées au niveau application avec AES-256-GCM avant transmission. Les signatures ECDSA garantissent l'intégrité et l'authenticité des rapports de menaces.

Un système de merkle trees permet la vérification cryptographique de l'intégrité de la base de données des menaces, permettant aux clients de détecter toute manipulation malveillante des données.

#### 3.4.3 Limitation de Débit et Protection DDoS

L'API implémente une limitation de débit adaptative basée sur la réputation du client et le type de requête. Les clients avec un historique de contributions positives bénéficient de quotas plus élevés, encourageant la participation communautaire.

La protection DDoS combine filtrage au niveau réseau, analyse comportementale et challenges cryptographiques adaptatifs. Les attaques sophistiquées déclenchent automatiquement la distribution du trafic vers des nœuds de secours géographiquement distribués.


## 4. Schéma de Base de Données

### 4.1 Architecture de Données Multi-Modèle

Bastion Zero utilise une architecture de données multi-modèle optimisée pour différents types d'opérations. PostgreSQL gère les données transactionnelles et relationnelles, ClickHouse traite les analyses temporelles et les agrégations, tandis qu'IPFS stocke les données décentralisées et immuables.

Cette approche polyglotte permet d'optimiser chaque type de données selon ses caractéristiques d'accès et de performance. Les données chaudes (accès fréquent) restent en PostgreSQL, les données analytiques migrent vers ClickHouse, et les données d'archive sont distribuées sur IPFS.

### 4.2 Schéma PostgreSQL Principal

#### 4.2.1 Tables de Gestion des Menaces

```sql
-- Table principale des menaces détectées
CREATE TABLE threats (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    threat_type threat_type_enum NOT NULL,
    severity_level severity_enum NOT NULL,
    status threat_status_enum DEFAULT 'active',
    first_detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    confidence_score DECIMAL(3,2) CHECK (confidence_score >= 0 AND confidence_score <= 1),
    detection_method detection_method_enum[] NOT NULL,
    geographic_origin JSONB,
    target_regions TEXT[],
    metadata JSONB,
    created_by UUID REFERENCES anonymous_reporters(id),
    verified_by UUID REFERENCES validators(id),
    verification_timestamp TIMESTAMPTZ,
    
    -- Index pour les requêtes fréquentes
    INDEX idx_threats_type_severity (threat_type, severity_level),
    INDEX idx_threats_detected_at (first_detected_at),
    INDEX idx_threats_status (status),
    INDEX idx_threats_confidence (confidence_score),
    INDEX idx_threats_geographic (geographic_origin) USING GIN
);

-- Table des indicateurs de compromission
CREATE TABLE threat_indicators (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    threat_id UUID NOT NULL REFERENCES threats(id) ON DELETE CASCADE,
    indicator_type indicator_type_enum NOT NULL,
    indicator_value TEXT NOT NULL,
    indicator_hash SHA256 GENERATED ALWAYS AS (sha256(indicator_value::bytea)) STORED,
    confidence_score DECIMAL(3,2) CHECK (confidence_score >= 0 AND confidence_score <= 1),
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    occurrence_count INTEGER DEFAULT 1,
    additional_context JSONB,
    
    -- Contraintes d'unicité
    UNIQUE (threat_id, indicator_type, indicator_hash),
    
    -- Index optimisés pour la recherche
    INDEX idx_indicators_type_hash (indicator_type, indicator_hash),
    INDEX idx_indicators_value_hash (indicator_hash),
    INDEX idx_indicators_threat_id (threat_id),
    INDEX idx_indicators_context (additional_context) USING GIN
);

-- Table des rapports communautaires
CREATE TABLE community_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    reporter_id UUID NOT NULL REFERENCES anonymous_reporters(id),
    threat_id UUID REFERENCES threats(id),
    report_type report_type_enum NOT NULL,
    reported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    evidence_data JSONB NOT NULL,
    reporter_confidence DECIMAL(3,2) CHECK (reporter_confidence >= 0 AND reporter_confidence <= 1),
    validation_status validation_status_enum DEFAULT 'pending',
    validator_notes TEXT,
    processing_priority INTEGER DEFAULT 5,
    
    -- Partitioning par date pour les performances
    PARTITION BY RANGE (reported_at),
    
    INDEX idx_reports_reporter (reporter_id),
    INDEX idx_reports_threat (threat_id),
    INDEX idx_reports_status (validation_status),
    INDEX idx_reports_priority (processing_priority),
    INDEX idx_reports_evidence (evidence_data) USING GIN
);
```

#### 4.2.2 Tables de Gestion des Utilisateurs Anonymes

```sql
-- Table des reporters anonymes
CREATE TABLE anonymous_reporters (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    public_key_hash SHA256 NOT NULL UNIQUE,
    reputation_score DECIMAL(5,2) DEFAULT 50.00,
    total_reports INTEGER DEFAULT 0,
    verified_reports INTEGER DEFAULT 0,
    false_positive_reports INTEGER DEFAULT 0,
    registration_date TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    geographic_region region_enum,
    client_version TEXT,
    contribution_level contribution_level_enum DEFAULT 'newcomer',
    
    -- Contraintes de cohérence
    CHECK (verified_reports <= total_reports),
    CHECK (false_positive_reports <= total_reports),
    CHECK (reputation_score >= 0 AND reputation_score <= 100),
    
    INDEX idx_reporters_reputation (reputation_score),
    INDEX idx_reporters_activity (last_activity_at),
    INDEX idx_reporters_region (geographic_region),
    INDEX idx_reporters_contribution (contribution_level)
);

-- Table des sessions anonymes
CREATE TABLE anonymous_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    reporter_id UUID NOT NULL REFERENCES anonymous_reporters(id),
    session_token_hash SHA256 NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    client_ip_hash SHA256,
    user_agent_hash SHA256,
    is_active BOOLEAN DEFAULT TRUE,
    
    -- Nettoyage automatique des sessions expirées
    CHECK (expires_at > created_at),
    
    INDEX idx_sessions_token (session_token_hash),
    INDEX idx_sessions_reporter (reporter_id),
    INDEX idx_sessions_expires (expires_at),
    INDEX idx_sessions_active (is_active)
);
```

#### 4.2.3 Tables de Validation et Gouvernance

```sql
-- Table des validateurs experts
CREATE TABLE validators (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    validator_type validator_type_enum NOT NULL,
    public_key_hash SHA256 NOT NULL UNIQUE,
    expertise_domains expertise_domain_enum[] NOT NULL,
    validation_accuracy DECIMAL(5,2) DEFAULT 95.00,
    total_validations INTEGER DEFAULT 0,
    active_since TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_validation_at TIMESTAMPTZ,
    reputation_score DECIMAL(5,2) DEFAULT 80.00,
    governance_role governance_role_enum,
    
    CHECK (validation_accuracy >= 0 AND validation_accuracy <= 100),
    CHECK (reputation_score >= 0 AND reputation_score <= 100),
    
    INDEX idx_validators_type (validator_type),
    INDEX idx_validators_domains (expertise_domains) USING GIN,
    INDEX idx_validators_accuracy (validation_accuracy),
    INDEX idx_validators_reputation (reputation_score)
);

-- Table des décisions de gouvernance
CREATE TABLE governance_decisions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    decision_type governance_decision_enum NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    proposed_by UUID NOT NULL REFERENCES validators(id),
    proposed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    voting_deadline TIMESTAMPTZ NOT NULL,
    status governance_status_enum DEFAULT 'proposed',
    implementation_date TIMESTAMPTZ,
    affected_components TEXT[],
    impact_assessment JSONB,
    
    CHECK (voting_deadline > proposed_at),
    
    INDEX idx_governance_type (decision_type),
    INDEX idx_governance_status (status),
    INDEX idx_governance_deadline (voting_deadline),
    INDEX idx_governance_proposer (proposed_by)
);

-- Table des votes de gouvernance
CREATE TABLE governance_votes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    decision_id UUID NOT NULL REFERENCES governance_decisions(id),
    voter_id UUID NOT NULL REFERENCES validators(id),
    vote_value vote_value_enum NOT NULL,
    voting_weight DECIMAL(5,2) NOT NULL DEFAULT 1.00,
    voted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    justification TEXT,
    
    -- Un validateur ne peut voter qu'une fois par décision
    UNIQUE (decision_id, voter_id),
    
    CHECK (voting_weight > 0),
    
    INDEX idx_votes_decision (decision_id),
    INDEX idx_votes_voter (voter_id),
    INDEX idx_votes_value (vote_value)
);
```

### 4.3 Schéma ClickHouse pour Analytics

#### 4.3.1 Tables de Métriques Temporelles

```sql
-- Table des événements de sécurité pour analyse temporelle
CREATE TABLE security_events (
    event_id UUID,
    event_timestamp DateTime64(3),
    event_type LowCardinality(String),
    threat_type LowCardinality(String),
    severity_level LowCardinality(String),
    geographic_region LowCardinality(String),
    client_version LowCardinality(String),
    detection_method Array(LowCardinality(String)),
    confidence_score Float32,
    processing_time_ms UInt32,
    user_action LowCardinality(String),
    outcome LowCardinality(String),
    additional_metrics Map(String, String)
) ENGINE = MergeTree()
PARTITION BY toYYYYMM(event_timestamp)
ORDER BY (event_timestamp, event_type, geographic_region)
TTL event_timestamp + INTERVAL 2 YEAR;

-- Table agrégée des statistiques horaires
CREATE TABLE hourly_threat_stats (
    hour_timestamp DateTime,
    threat_type LowCardinality(String),
    geographic_region LowCardinality(String),
    total_detections UInt64,
    unique_threats UInt64,
    avg_confidence Float32,
    max_severity LowCardinality(String),
    false_positive_rate Float32,
    response_time_p95 UInt32
) ENGINE = SummingMergeTree()
PARTITION BY toYYYYMM(hour_timestamp)
ORDER BY (hour_timestamp, threat_type, geographic_region)
TTL hour_timestamp + INTERVAL 1 YEAR;

-- Vue matérialisée pour agrégation en temps réel
CREATE MATERIALIZED VIEW hourly_stats_mv TO hourly_threat_stats AS
SELECT
    toStartOfHour(event_timestamp) as hour_timestamp,
    threat_type,
    geographic_region,
    count() as total_detections,
    uniq(event_id) as unique_threats,
    avg(confidence_score) as avg_confidence,
    max(severity_level) as max_severity,
    countIf(outcome = 'false_positive') / count() as false_positive_rate,
    quantile(0.95)(processing_time_ms) as response_time_p95
FROM security_events
GROUP BY hour_timestamp, threat_type, geographic_region;
```

### 4.4 Structure IPFS Décentralisée

#### 4.4.1 Organisation des Données Décentralisées

```json
{
  "bastion_zero_network": {
    "threat_signatures": {
      "version": "1.0",
      "last_updated": "2025-07-01T10:30:00Z",
      "signature_sets": {
        "phishing_domains": {
          "ipfs_hash": "QmXxXxXxXxXxXxXxXxXxXxXxXxXxXxXxXxXxXxXx",
          "size_bytes": 15728640,
          "entry_count": 125000,
          "compression": "gzip",
          "checksum": "sha256:abc123def456..."
        },
        "malware_hashes": {
          "ipfs_hash": "QmYyYyYyYyYyYyYyYyYyYyYyYyYyYyYyYyYyYyYy",
          "size_bytes": 8388608,
          "entry_count": 75000,
          "compression": "lz4",
          "checksum": "sha256:def456ghi789..."
        },
        "ml_models": {
          "phishing_detector_v2": {
            "ipfs_hash": "QmZzZzZzZzZzZzZzZzZzZzZzZzZzZzZzZzZzZzZz",
            "model_format": "onnx",
            "size_bytes": 52428800,
            "accuracy_metrics": {
              "precision": 0.987,
              "recall": 0.983,
              "f1_score": 0.985
            },
            "training_date": "2025-06-28T00:00:00Z",
            "checksum": "sha256:ghi789jkl012..."
          }
        }
      }
    },
    "governance_records": {
      "constitution": {
        "ipfs_hash": "QmAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAa",
        "version": "1.2",
        "effective_date": "2025-07-01T00:00:00Z",
        "signatures": [
          {
            "validator_id": "val_123456",
            "signature": "ecdsa:abc123...",
            "timestamp": "2025-06-30T23:59:59Z"
          }
        ]
      },
      "decision_history": {
        "ipfs_hash": "QmBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBb",
        "entries": 247,
        "last_decision": "2025-06-30T15:30:00Z"
      }
    }
  }
}
```

### 4.5 Stratégies de Performance et Scalabilité

#### 4.5.1 Partitioning et Sharding

PostgreSQL utilise un partitioning temporel pour les tables à forte croissance comme `community_reports` et `security_events`. Les partitions sont créées automatiquement par mois et archivées après 2 ans vers un stockage froid.

Le sharding géographique distribue les données selon les régions d'origine, optimisant la latence d'accès et respectant les réglementations locales de protection des données. Chaque shard maintient une réplication synchrone locale et asynchrone inter-régions.

#### 4.5.2 Caching Multi-Niveau

Redis Cluster implémente un cache multi-niveau avec des TTL adaptatifs selon la fréquence d'accès. Les données chaudes (signatures récentes, statistiques temps réel) restent en mémoire, tandis que les données tièdes migrent vers un cache SSD distribué.

L'invalidation de cache utilise un système de tags hiérarchiques permettant l'invalidation sélective lors des mises à jour de signatures ou de modèles ML. Cette approche minimise les cache misses tout en garantissant la cohérence des données.

#### 4.5.3 Archivage et Rétention

Les données historiques suivent une politique de rétention en cascade : 90 jours en base chaude, 1 an en base tiède, archivage permanent sur IPFS avec compression. Cette stratégie optimise les coûts de stockage tout en préservant l'historique pour l'analyse de tendances à long terme.

L'archivage automatique utilise des jobs Kubernetes CronJob qui migrent les données selon leur âge et leur fréquence d'accès. Les métadonnées d'archivage permettent la récupération à la demande des données historiques pour les analyses forensiques.

