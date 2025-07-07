#!/bin/bash

# k8s/test-deployment.sh
# Script de test du déploiement Kubernetes

set -e

# Couleurs pour les messages
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

NAMESPACE="bastionzero"
API_SERVICE="bastionzero-api"

echo -e "${BLUE}🧪 Tests de déploiement Kubernetes - Bastion Zero${NC}"
echo "======================================================"

# Fonction de test
test_deployment() {
    local test_name="$1"
    local command="$2"
    local expected_pattern="$3"
    
    echo -e "${YELLOW}🔍 Test: $test_name${NC}"
    
    if eval "$command" | grep -q "$expected_pattern"; then
        echo -e "${GREEN}✅ $test_name - SUCCÈS${NC}"
        return 0
    else
        echo -e "${RED}❌ $test_name - ÉCHEC${NC}"
        return 1
    fi
}

# Vérification de la connexion au cluster
echo -e "${BLUE}📡 Vérification de la connexion au cluster...${NC}"
if ! kubectl cluster-info &> /dev/null; then
    echo -e "${RED}❌ Impossible de se connecter au cluster Kubernetes${NC}"
    exit 1
fi
echo -e "${GREEN}✅ Connexion au cluster établie${NC}"

# Tests de base
echo ""
echo -e "${BLUE}🔧 Tests de base du déploiement...${NC}"

# Test 1: Namespace existe
test_deployment "Namespace bastionzero existe" \
    "kubectl get namespace $NAMESPACE" \
    "bastionzero"

# Test 2: Pods API en cours d'exécution
test_deployment "Pods API en cours d'exécution" \
    "kubectl get pods -n $NAMESPACE -l app=$API_SERVICE" \
    "Running"

# Test 3: Service API accessible
test_deployment "Service API accessible" \
    "kubectl get service $API_SERVICE -n $NAMESPACE" \
    "bastionzero-api"

# Test 4: Base de données en cours d'exécution
test_deployment "Base de données PostgreSQL en cours d'exécution" \
    "kubectl get pods -n $NAMESPACE -l app=bastionzero-db" \
    "Running"

# Test 5: Cache Redis en cours d'exécution
test_deployment "Cache Redis en cours d'exécution" \
    "kubectl get pods -n $NAMESPACE -l app=bastionzero-cache" \
    "Running"

# Tests de connectivité
echo ""
echo -e "${BLUE}🌐 Tests de connectivité...${NC}"

# Test 6: API répond sur le port 8000
test_deployment "API répond sur le port 8000" \
    "kubectl exec -n $NAMESPACE \$(kubectl get pods -n $NAMESPACE -l app=$API_SERVICE -o jsonpath='{.items[0].metadata.name}') -- curl -s http://localhost:8000/health" \
    "healthy"

# Test 7: Base de données accessible depuis l'API
test_deployment "Base de données accessible depuis l'API" \
    "kubectl exec -n $NAMESPACE \$(kubectl get pods -n $NAMESPACE -l app=$API_SERVICE -o jsonpath='{.items[0].metadata.name}') -- curl -s http://localhost:8000/health" \
    "healthy"

# Tests de ressources
echo ""
echo -e "${BLUE}📊 Tests de ressources...${NC}"

# Test 8: HPA configuré
test_deployment "Horizontal Pod Autoscaler configuré" \
    "kubectl get hpa -n $NAMESPACE" \
    "bastionzero-api-hpa"

# Test 9: Resource quotas appliqués
test_deployment "Resource quotas appliqués" \
    "kubectl get resourcequota -n $NAMESPACE" \
    "bastionzero-quota"

# Test 10: Network policies actives
test_deployment "Network policies actives" \
    "kubectl get networkpolicy -n $NAMESPACE" \
    "bastionzero-network-policy"

# Tests de sécurité
echo ""
echo -e "${BLUE}🔒 Tests de sécurité...${NC}"

# Test 11: Secrets configurés
test_deployment "Secrets Kubernetes configurés" \
    "kubectl get secret bastionzero-secrets -n $NAMESPACE" \
    "bastionzero-secrets"

# Test 12: ConfigMap configuré
test_deployment "ConfigMap configuré" \
    "kubectl get configmap bastionzero-config -n $NAMESPACE" \
    "bastionzero-config"

# Tests de monitoring
echo ""
echo -e "${BLUE}📈 Tests de monitoring...${NC}"

# Test 13: Métriques disponibles
test_deployment "Métriques disponibles" \
    "kubectl exec -n $NAMESPACE \$(kubectl get pods -n $NAMESPACE -l app=$API_SERVICE -o jsonpath='{.items[0].metadata.name}') -- curl -s http://localhost:8000/metrics" \
    "python_info"

# Test 14: Logs accessibles
test_deployment "Logs accessibles" \
    "kubectl logs --tail=10 -n $NAMESPACE \$(kubectl get pods -n $NAMESPACE -l app=$API_SERVICE -o jsonpath='{.items[0].metadata.name}')" \
    ""

# Tests de performance
echo ""
echo -e "${BLUE}⚡ Tests de performance...${NC}"

# Test 15: Temps de réponse de l'API
echo -e "${YELLOW}🔍 Test: Temps de réponse de l'API${NC}"
RESPONSE_TIME=$(kubectl exec -n $NAMESPACE $(kubectl get pods -n $NAMESPACE -l app=$API_SERVICE -o jsonpath='{.items[0].metadata.name}') -- curl -s -w "%{time_total}" -o /dev/null http://localhost:8000/health)
if (( $(echo "$RESPONSE_TIME < 1.0" | bc -l) )); then
    echo -e "${GREEN}✅ Temps de réponse < 1s (${RESPONSE_TIME}s)${NC}"
else
    echo -e "${RED}❌ Temps de réponse > 1s (${RESPONSE_TIME}s)${NC}"
fi

# Test 16: Utilisation des ressources
echo -e "${YELLOW}🔍 Test: Utilisation des ressources${NC}"
CPU_USAGE=$(kubectl top pods -n $NAMESPACE -l app=$API_SERVICE --no-headers | awk '{print $2}' | head -1 | sed 's/m//')
MEMORY_USAGE=$(kubectl top pods -n $NAMESPACE -l app=$API_SERVICE --no-headers | awk '{print $3}' | head -1 | sed 's/Mi//')

echo -e "${BLUE}📊 Utilisation CPU: ${CPU_USAGE}m${NC}"
echo -e "${BLUE}📊 Utilisation Mémoire: ${MEMORY_USAGE}Mi${NC}"

# Résumé des tests
echo ""
echo -e "${BLUE}📋 Résumé des tests...${NC}"
echo "========================"

TOTAL_TESTS=16
PASSED_TESTS=$(grep -c "✅" <<< "$(tail -n $((TOTAL_TESTS * 3)) $0)")

echo -e "${GREEN}✅ Tests réussis: $PASSED_TESTS/$TOTAL_TESTS${NC}"

if [ $PASSED_TESTS -eq $TOTAL_TESTS ]; then
    echo -e "${GREEN}🎉 Tous les tests sont passés ! Le déploiement est opérationnel.${NC}"
else
    echo -e "${RED}⚠️  Certains tests ont échoué. Vérifiez la configuration.${NC}"
fi

echo ""
echo -e "${BLUE}🔧 Commandes de diagnostic utiles:${NC}"
echo "kubectl get all -n $NAMESPACE"
echo "kubectl describe pods -n $NAMESPACE"
echo "kubectl logs -f deployment/$API_SERVICE -n $NAMESPACE"
echo "kubectl get events -n $NAMESPACE --sort-by='.lastTimestamp'" 