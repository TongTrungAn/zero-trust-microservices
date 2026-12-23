#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# End-to-end deployment script for the Zero Trust Microservices lab.
#
# Usage:
#   ./scripts/deploy.sh
#
# Optional overrides:
#   MINIKUBE_PROFILE=zt-lab   MINIKUBE_CPUS=4   MINIKUBE_MEMORY=6144
#   MINIKUBE_DRIVER=docker    ISTIO_SAMPLES_DIR=/path/to/istio/samples
# ---------------------------------------------------------------------------
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MINIKUBE_PROFILE="${MINIKUBE_PROFILE:-zt-lab}"
MINIKUBE_CPUS="${MINIKUBE_CPUS:-4}"
MINIKUBE_MEMORY="${MINIKUBE_MEMORY:-6144}"
MINIKUBE_DRIVER="${MINIKUBE_DRIVER:-docker}"
ISTIO_SAMPLES_DIR="${ISTIO_SAMPLES_DIR:-}"

log() { printf '\n==> %s\n' "$*"; }

for cmd in minikube kubectl istioctl helm openssl jq curl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Error: required tool '$cmd' is not installed or not in PATH." >&2
    exit 1
  fi
done

log "1/7 Starting Minikube cluster (profile: ${MINIKUBE_PROFILE})"
if ! minikube status -p "$MINIKUBE_PROFILE" >/dev/null 2>&1; then
  minikube start -p "$MINIKUBE_PROFILE" \
    --cpus "$MINIKUBE_CPUS" \
    --memory "$MINIKUBE_MEMORY" \
    --driver "$MINIKUBE_DRIVER"
else
  echo "Minikube profile '${MINIKUBE_PROFILE}' is already running."
fi
kubectl config use-context "$MINIKUBE_PROFILE"

log "2/7 Installing Istio service mesh (demo profile)"
istioctl install --set profile=demo -y
kubectl label namespace default istio-injection=enabled --overwrite

log "3/7 Deploying Bookinfo microservices & observability addons (Prometheus, Kiali)"
if [[ -n "$ISTIO_SAMPLES_DIR" && -d "$ISTIO_SAMPLES_DIR" ]]; then
  SAMPLES_BASE="$ISTIO_SAMPLES_DIR"
  kubectl apply -f "${SAMPLES_BASE}/bookinfo/platform/kube/bookinfo.yaml"
  kubectl apply -f "${SAMPLES_BASE}/bookinfo/networking/bookinfo-gateway.yaml"
  kubectl apply -f "${SAMPLES_BASE}/addons/prometheus.yaml"
  kubectl apply -f "${SAMPLES_BASE}/addons/kiali.yaml"
else
  ISTIO_VER="$(istioctl version --remote=false --short 2>/dev/null | head -n1 | tr -d '[:space:]')"
  SAMPLES_URL="https://raw.githubusercontent.com/istio/istio/${ISTIO_VER}/samples"
  echo "Fetching official Istio ${ISTIO_VER} sample manifests..."
  kubectl apply -f "${SAMPLES_URL}/bookinfo/platform/kube/bookinfo.yaml"
  kubectl apply -f "${SAMPLES_URL}/bookinfo/networking/bookinfo-gateway.yaml"
  kubectl apply -f "${SAMPLES_URL}/addons/prometheus.yaml"
  kubectl apply -f "${SAMPLES_URL}/addons/kiali.yaml"
fi

kubectl rollout status deployment/productpage-v1 -n default --timeout=180s
kubectl rollout status deployment/kiali -n istio-system --timeout=180s

log "4/7 Deploying Keycloak Identity Provider (namespace: iam)"
kubectl create namespace iam --dry-run=client -o yaml | kubectl apply -f -
if ! kubectl -n iam get secret keycloak-secrets >/dev/null 2>&1; then
  ADMIN_PASS="$(openssl rand -base64 18)"
  USER_PASS="$(openssl rand -base64 18)"
  kubectl -n iam create secret generic keycloak-secrets \
    --from-literal=admin-password="$ADMIN_PASS" \
    --from-literal=test-user-password="$USER_PASS"
  echo "Generated random credentials in Secret 'iam/keycloak-secrets'."
else
  echo "Reusing existing Secret 'iam/keycloak-secrets'."
fi

kubectl apply -f "${REPO_ROOT}/manifests/keycloak/realm-configmap.yaml"
kubectl apply -f "${REPO_ROOT}/manifests/keycloak/keycloak.yaml"
kubectl rollout status deployment/keycloak -n iam --timeout=300s

log "5/7 Installing OPA Gatekeeper via Helm"
helm repo add gatekeeper https://open-policy-agent.github.io/gatekeeper/charts >/dev/null
helm repo update >/dev/null
helm upgrade --install gatekeeper gatekeeper/gatekeeper \
  --namespace gatekeeper-system \
  --create-namespace \
  --wait

log "6/7 Applying OPA Gatekeeper ConstraintTemplates and Constraints"
kubectl apply -f "${REPO_ROOT}/manifests/opa/templates/"
kubectl wait --for=condition=established --timeout=90s \
  crd/k8sprivilegedcontainer.constraints.gatekeeper.sh \
  crd/k8shostnamespace.constraints.gatekeeper.sh \
  crd/k8sdisallowhostpath.constraints.gatekeeper.sh \
  crd/k8srunasnonroot.constraints.gatekeeper.sh
kubectl apply -f "${REPO_ROOT}/manifests/opa/constraints/"

log "7/7 Applying Istio Zero Trust policies (mTLS STRICT, JWT, AuthZ, Rate Limit)"
kubectl apply -f "${REPO_ROOT}/manifests/istio/"

cat <<'EOF'

Deployment complete. Next steps:

  1. Forward Keycloak in a separate terminal (keeps the JWT issuer pinned to localhost:8080):
       kubectl -n iam port-forward svc/keycloak 8080:8080

  2. Expose the Istio Ingress Gateway (choose one):
       minikube -p zt-lab service istio-ingressgateway -n istio-system --url
     or:
       kubectl -n istio-system port-forward svc/istio-ingressgateway 8081:80

  3. Run the automated verification suite:
       ./scripts/verify.sh http://127.0.0.1:8081

  4. Open the Kiali observability dashboard:
       istioctl dashboard kiali
EOF
