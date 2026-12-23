#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Automated security verification suite for the Zero Trust Microservices lab.
#
# Usage:
#   ./scripts/verify.sh [GATEWAY_URL] [--full]
#
# Example:
#   ./scripts/verify.sh http://127.0.0.1:8081
#   ./scripts/verify.sh http://127.0.0.1:8081 --full
#
# Checks:
#   1. Default-deny edge authz   : anonymous request  -> HTTP 403
#   2. JWT signature validation  : tampered token     -> HTTP 401
#   3. Valid Keycloak JWT        : authentic token    -> HTTP 200
#   4. Envoy local rate limit    : burst > 20 reqs    -> HTTP 429
#   5. STRICT mTLS configuration : PeerAuthentication mode == STRICT
#      (--full also runs a live plaintext probe from an uninjected namespace)
#   6. OPA Gatekeeper admission  : 5 attack pods DENIED, 1 compliant pod ALLOWED
# ---------------------------------------------------------------------------
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_URL="${1:-http://127.0.0.1:8081}"
FULL_MODE="false"
if [[ "${2:-}" == "--full" || "${1:-}" == "--full" ]]; then
  FULL_MODE="true"
  [[ "${1:-}" == "--full" ]] && GATEWAY_URL="http://127.0.0.1:8081"
fi
GATEWAY_URL="${GATEWAY_URL%/}"

PASS=0
FAIL=0

pass() { printf '  [PASS] %s\n' "$*"; PASS=$((PASS + 1)); }
fail() { printf '  [FAIL] %s\n' "$*"; FAIL=$((FAIL + 1)); }

echo "=== Zero Trust Verification Suite (Gateway: ${GATEWAY_URL}) ==="

# 1. Anonymous access must be rejected with 403
echo ""
echo "[1/6] Edge default-deny (no JWT)"
CODE="$(curl -s -o /dev/null -w '%{http_code}' "${GATEWAY_URL}/productpage")"
if [[ "$CODE" == "403" ]]; then
  pass "Anonymous request blocked with HTTP 403"
else
  fail "Expected HTTP 403 without token, got HTTP ${CODE}"
fi

# 2. Tampered / invalid JWT must be rejected with 401
echo ""
echo "[2/6] JWT validation (invalid token)"
FAKE_JWT="eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwOi8vbG9jYWxob3N0OjgwODAvcmVhbG1zL1plcm9UcnVzdExhYiIsInN1YiI6ImF0dGFja2VyIn0.invalidsignature"
CODE="$(curl -s -o /dev/null -w '%{http_code}' \
  -H "Authorization: Bearer ${FAKE_JWT}" \
  "${GATEWAY_URL}/productpage")"
if [[ "$CODE" == "401" ]]; then
  pass "Tampered JWT rejected with HTTP 401"
else
  fail "Expected HTTP 401 for invalid JWT, got HTTP ${CODE}"
fi

# 3. Valid JWT from Keycloak must succeed with 200
echo ""
echo "[3/6] Authenticated access (valid Keycloak JWT)"
TOKEN="$("${REPO_ROOT}/scripts/get-token.sh")"
CODE="$(curl -s -o /dev/null -w '%{http_code}' \
  -H "Authorization: Bearer ${TOKEN}" \
  "${GATEWAY_URL}/productpage")"
if [[ "$CODE" == "200" ]]; then
  pass "Valid Keycloak JWT accepted with HTTP 200"
else
  fail "Expected HTTP 200 with valid JWT, got HTTP ${CODE}"
fi

# 4. Envoy local rate limiting must return 429 once token bucket (20) empties
echo ""
echo "[4/6] Envoy local rate limiting (HTTP flood burst)"
GOT_429="false"
for _ in $(seq 1 25); do
  CODE="$(curl -s -o /dev/null -w '%{http_code}' \
    -H "Authorization: Bearer ${TOKEN}" \
    "${GATEWAY_URL}/productpage")"
  if [[ "$CODE" == "429" ]]; then
    GOT_429="true"
    break
  fi
done
if [[ "$GOT_429" == "true" ]]; then
  pass "Burst throttled by EnvoyFilter with HTTP 429 Too Many Requests"
else
  fail "Did not observe HTTP 429 after 25 rapid requests"
fi

# 5. STRICT mTLS
echo ""
echo "[5/6] STRICT mTLS enforcement"
MTLS_MODE="$(kubectl -n default get peerauthentication default -o jsonpath='{.spec.mtls.mode}' 2>/dev/null || true)"
if [[ "$MTLS_MODE" == "STRICT" ]]; then
  pass "PeerAuthentication default/default is set to STRICT"
else
  fail "Expected PeerAuthentication mode STRICT, got '${MTLS_MODE:-missing}'"
fi

if [[ "$FULL_MODE" == "true" ]]; then
  kubectl create namespace legacy-probe --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  if kubectl -n legacy-probe run mtls-probe --image=curlimages/curl:8.10.1 --restart=Never --rm -i --quiet \
       -- curl -sS --max-time 5 http://productpage.default.svc.cluster.local:9080/productpage >/dev/null 2>&1; then
    fail "Plaintext request from non-mesh namespace unexpectedly succeeded"
  else
    pass "Plaintext request from non-mesh namespace rejected by STRICT mTLS"
  fi
  kubectl delete namespace legacy-probe --ignore-not-found >/dev/null 2>&1 || true
fi

# 6. OPA Gatekeeper admission control (server-side dry-run leaves cluster clean)
echo ""
echo "[6/6] OPA Gatekeeper container-escape & least-privilege policies"
DENY_TESTS=(
  "tests/opa/privileged-pod.yaml"
  "tests/opa/privileged-init-pod.yaml"
  "tests/opa/sys-admin-pod.yaml"
  "tests/opa/hostpid-pod.yaml"
  "tests/opa/hostpath-pod.yaml"
)
for manifest in "${DENY_TESTS[@]}"; do
  if kubectl apply --dry-run=server -f "${REPO_ROOT}/${manifest}" >/dev/null 2>&1; then
    fail "OPA allowed unsafe manifest: ${manifest}"
  else
    pass "OPA denied unsafe manifest: ${manifest}"
  fi
done

if kubectl apply --dry-run=server -f "${REPO_ROOT}/tests/opa/compliant-pod.yaml" >/dev/null 2>&1; then
  pass "OPA allowed compliant hardened pod: tests/opa/compliant-pod.yaml"
else
  fail "OPA unexpectedly denied compliant pod: tests/opa/compliant-pod.yaml"
fi

echo ""
echo "=== Summary: ${PASS} passed, ${FAIL} failed ==="
[[ "$FAIL" -eq 0 ]]
