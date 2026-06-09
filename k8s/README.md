# Déploiement Kubernetes - Bastion Zero

Ce dossier contient tous les manifestes et configurations nécessaires pour déployer Bastion Zero sur Kubernetes en production.

## 🏗️ Architecture de Déploiement

```
┌─────────────────────────────────────────────────────────────┐
│                    Kubernetes Cluster                       │
├─────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐         │
│  │   Ingress   │  │ LoadBalancer│  │   Service   │         │
│  │ Controller  │  │   Service   │  │   Monitor   │         │
│  └─────────────┘  └─────────────┘  └─────────────┘         │
├─────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐         │
│  │ Bastion API │  │ PostgreSQL  │  │    Redis    │         │
│  │   (3 pods)  │  │   (1 pod)   │  │   (1 pod)   │         │
│  └─────────────┘  └─────────────┘  └─────────────┘         │
├─────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐         │
│  │   Backup    │  │   Log       │  │   Model     │         │
│  │   Jobs      │  │  Cleanup    │  │   Update    │         │
│  └─────────────┘  └─────────────┘  └─────────────┘         │
└─────────────────────────────────────────────────────────────┘
```

## 📁 Structure des Fichiers

- `deployment.yml` - Manifestes principaux (services, déploiements, HPA)
- `namespace.yml` - Namespace, politiques réseau et quotas
- `maintenance.yml` - Jobs de maintenance et monitoring
- `values.yaml` - Configuration Helm
- `deploy.sh` - Script de déploiement automatisé

## 🚀 Déploiement Rapide

### Prérequis

1. **Cluster Kubernetes** (minikube, k3d, GKE, EKS, AKS)
2. **kubectl** configuré
3. **Image Docker** construite et disponible

### Déploiement Automatique

```bash
# Rendre le script exécutable
chmod +x k8s/deploy.sh

# Lancer le déploiement
cd k8s
./deploy.sh
```

### Déploiement Manuel

```bash
# 1. Créer le namespace et les politiques
kubectl apply -f k8s/namespace.yml

# 2. Déployer les services principaux
kubectl apply -f k8s/deployment.yml

# 3. Configurer la maintenance
kubectl apply -f k8s/maintenance.yml

# 4. Vérifier le déploiement
kubectl get pods -n bastionzero
kubectl get services -n bastionzero
```

## 🔧 Configuration

### Variables d'Environnement

Les secrets sont définis dans `deployment.yml`. Pour la production, utilisez :

```bash
# Créer un secret Kubernetes
kubectl create secret generic bastionzero-secrets \
  --from-literal=DATABASE_URL="postgresql://user:pass@host/db" \
  --from-literal=REDIS_URL="redis://host:6379" \
  --from-literal=SECRET_KEY="your-secret-key" \
  --from-literal=ADMIN_API_KEY="your-admin-api-key" \
  -n bastionzero
```

### Ressources

- **API** : 3 réplicas, 500m-1000m CPU, 512Mi-1Gi RAM
- **PostgreSQL** : 1 réplica, 250m-500m CPU, 256Mi-512Mi RAM
- **Redis** : 1 réplica, 100m-200m CPU, 128Mi-256Mi RAM

### Autoscaling

L'API s'adapte automatiquement :
- **Minimum** : 3 pods
- **Maximum** : 10 pods
- **Seuil CPU** : 70%
- **Seuil Mémoire** : 80%

## 🔒 Sécurité

### Network Policies

- Isolation des pods API
- Accès limité aux bases de données
- Communication externe contrôlée

### Resource Quotas

- Limites CPU/Mémoire par namespace
- Contrôle du nombre de services
- Gestion des volumes persistants

### Secrets Management

- Variables sensibles dans Kubernetes Secrets
- Pas de secrets en dur dans le code
- Rotation automatique recommandée

## 📊 Monitoring

### Métriques Disponibles

- **API** : `/metrics` (Prometheus format)
- **Base de données** : Métriques PostgreSQL
- **Cache** : Métriques Redis

### Logs

```bash
# Logs de l'API
kubectl logs -f deployment/bastionzero-api -n bastionzero

# Logs de la base de données
kubectl logs -f deployment/bastionzero-db -n bastionzero

# Événements du cluster
kubectl get events -n bastionzero --sort-by='.lastTimestamp'
```

## 🔄 Maintenance

### Sauvegardes Automatiques

- **Fréquence** : Quotidienne à 2h du matin
- **Rétention** : 30 jours
- **Stockage** : Volume persistant 50Gi

### Mise à Jour des Modèles

- **Fréquence** : Hebdomadaire (dimanche 4h)
- **Processus** : Fine-tuning automatique
- **Validation** : Tests automatiques

### Nettoyage des Logs

- **Fréquence** : Hebdomadaire
- **Rétention** : 30 jours
- **Compression** : Automatique

## 🌐 Exposition Externe

### LoadBalancer

L'API est exposée via un service LoadBalancer :
```bash
kubectl get service bastionzero-api -n bastionzero
```

### Ingress (Recommandé)

Pour un domaine personnalisé avec SSL :
```bash
# Installer NGINX Ingress Controller
kubectl apply -f https://raw.githubusercontent.com/kubernetes/ingress-nginx/controller-v1.8.2/deploy/static/provider/cloud/deploy.yaml

# Installer cert-manager pour SSL
kubectl apply -f https://github.com/cert-manager/cert-manager/releases/download/v1.13.0/cert-manager.yaml
```

## 🚨 Dépannage

### Problèmes Courants

1. **Pods en CrashLoopBackOff**
   ```bash
   kubectl describe pod <pod-name> -n bastionzero
   kubectl logs <pod-name> -n bastionzero
   ```

2. **Services non accessibles**
   ```bash
   kubectl get endpoints -n bastionzero
   kubectl describe service <service-name> -n bastionzero
   ```

3. **Problèmes de stockage**
   ```bash
   kubectl get pvc -n bastionzero
   kubectl describe pvc <pvc-name> -n bastionzero
   ```

### Commandes Utiles

```bash
# Statut général
kubectl get all -n bastionzero

# Logs en temps réel
kubectl logs -f -l app=bastionzero-api -n bastionzero

# Accès direct à un pod
kubectl exec -it <pod-name> -n bastionzero -- /bin/bash

# Redémarrage forcé
kubectl rollout restart deployment/bastionzero-api -n bastionzero
```

## 📈 Évolutivité

### Scaling Horizontal

```bash
# Augmenter le nombre de réplicas API
kubectl scale deployment bastionzero-api --replicas=5 -n bastionzero

# Vérifier l'autoscaling
kubectl get hpa -n bastionzero
```

### Scaling Vertical

Modifier `deployment.yml` et redéployer :
```bash
kubectl apply -f k8s/deployment.yml
```

## 🔄 Mise à Jour

### Rolling Update

```bash
# Mettre à jour l'image
kubectl set image deployment/bastionzero-api api=bastionzero-ia:new-version -n bastionzero

# Surveiller la mise à jour
kubectl rollout status deployment/bastionzero-api -n bastionzero
```

### Rollback

```bash
# Annuler la dernière mise à jour
kubectl rollout undo deployment/bastionzero-api -n bastionzero

# Voir l'historique
kubectl rollout history deployment/bastionzero-api -n bastionzero
```

## 🌍 Déploiement Multi-Cloud

### Google Cloud (GKE)

```bash
# Créer un cluster
gcloud container clusters create bastionzero-cluster \
  --zone=europe-west1-b \
  --num-nodes=3 \
  --machine-type=e2-standard-2

# Déployer
kubectl apply -f k8s/
```

### Amazon Web Services (EKS)

```bash
# Créer un cluster
eksctl create cluster --name bastionzero-cluster --region eu-west-1

# Déployer
kubectl apply -f k8s/
```

### Azure (AKS)

```bash
# Créer un cluster
az aks create --resource-group bastionzero-rg --name bastionzero-cluster

# Déployer
kubectl apply -f k8s/
```

## 📚 Ressources Additionnelles

- [Documentation Kubernetes](https://kubernetes.io/docs/)
- [Best Practices](https://kubernetes.io/docs/concepts/configuration/overview/)
- [Security](https://kubernetes.io/docs/concepts/security/)
- [Monitoring](https://kubernetes.io/docs/tasks/debug-application-cluster/resource-usage-monitoring/)

---

**Bastion Zero** est maintenant prêt pour la production mondiale ! 🚀
