#!/bin/bash

# k8s/deploy.sh
# Script de déploiement automatisé pour Bastion Zero sur Kubernetes

set -e

# Couleurs pour les messages
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
NAMESPACE="bastionzero"
DEPLOYMENT_FILES=(
    "namespace.yml"
    "deployment.yml"
    "maintenance.yml"
)

echo -e "${BLUE}🚀 Déploiement de Bastion Zero sur Kubernetes${NC}"
echo "=================================================="

# Vérification de kubectl
if ! command -v kubectl &> /dev/null; then
    echo -e "${RED}❌ kubectl n'est pas installé. Veuillez l'installer d'abord.${NC}"
    exit 1
fi

# Vérification de la connexion au cluster
echo -e "${YELLOW}🔍 Vérification de la connexion au cluster Kubernetes...${NC}"
if ! kubectl cluster-info &> /dev/null; then
    echo -e "${RED}❌ Impossible de se connecter au cluster Kubernetes.${NC}"
    echo "Assurez-vous que votre cluster est en cours d'exécution et que kubectl est configuré."
    exit 1
fi

echo -e "${GREEN}✅ Connexion au cluster établie${NC}"

# Création du namespace et application des manifestes
echo -e "${YELLOW}📦 Création du namespace et déploiement des services...${NC}"

for file in "${DEPLOYMENT_FILES[@]}"; do
    if [ -f "$file" ]; then
        echo -e "${BLUE}📄 Application de $file...${NC}"
        kubectl apply -f "$file"
    else
        echo -e "${RED}❌ Fichier $file introuvable${NC}"
        exit 1
    fi
done

# Attente du déploiement
echo -e "${YELLOW}⏳ Attente du déploiement des pods...${NC}"
kubectl wait --for=condition=ready pod -l app=bastionzero-api -n $NAMESPACE --timeout=300s
kubectl wait --for=condition=ready pod -l app=bastionzero-db -n $NAMESPACE --timeout=300s
kubectl wait --for=condition=ready pod -l app=bastionzero-cache -n $NAMESPACE --timeout=300s

# Vérification du statut
echo -e "${YELLOW}🔍 Vérification du statut des services...${NC}"
kubectl get pods -n $NAMESPACE
kubectl get services -n $NAMESPACE

# Affichage des informations d'accès
echo -e "${GREEN}🎉 Déploiement terminé avec succès !${NC}"
echo ""
echo -e "${BLUE}📊 Informations d'accès :${NC}"
echo "=================================="

# Récupération de l'IP du LoadBalancer
LOADBALANCER_IP=$(kubectl get service bastionzero-api -n $NAMESPACE -o jsonpath='{.status.loadBalancer.ingress[0].ip}' 2>/dev/null || echo "En attente...")

if [ "$LOADBALANCER_IP" != "En attente..." ]; then
    echo -e "${GREEN}🌐 API accessible sur : http://$LOADBALANCER_IP${NC}"
    echo -e "${GREEN}📈 Interface de monitoring : http://$LOADBALANCER_IP/metrics${NC}"
else
    echo -e "${YELLOW}⏳ L'IP du LoadBalancer sera disponible dans quelques minutes...${NC}"
    echo "Utilisez 'kubectl get service bastionzero-api -n $NAMESPACE' pour vérifier"
fi

echo ""
echo -e "${BLUE}🔧 Commandes utiles :${NC}"
echo "=========================="
echo "kubectl get pods -n $NAMESPACE                    # Voir les pods"
echo "kubectl logs -f deployment/bastionzero-api -n $NAMESPACE  # Logs de l'API"
echo "kubectl describe service bastionzero-api -n $NAMESPACE    # Détails du service"
echo "kubectl get events -n $NAMESPACE                 # Événements récents"

echo ""
echo -e "${GREEN}✅ Bastion Zero est maintenant déployé et opérationnel !${NC}" 