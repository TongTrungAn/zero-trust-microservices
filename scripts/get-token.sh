#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Fetch a short-lived JWT access token from Keycloak for CLI testing.
#
# Usage:
#   export MY_TOKEN=$(./scripts/get-token.sh)
#   curl -i -H "Authorization: Bearer $MY_TOKEN" "$GATEWAY_URL/productpage"
#
# Configuration (via environment variables):
#   KC_URL       Keycloak base URL        (default: http://localhost:8080)
#   KC_REALM     Keycloak realm           (default: ZeroTrustLab)
#   KC_CLIENT_ID OIDC client ID           (default: bookinfo-client)
#   KC_USERNAME  User to authenticate as  (default: trungan)
#   KC_PASSWORD  User password            (optional; falls back to the
#                                          keycloak-secrets K8s Secret or
#                                          an interactive hidden prompt)
#
# Security note:
#   Uses Resource Owner Password Credentials (grant_type=password) strictly
#   for automated CLI tests in this local lab. ROPC is deprecated in OAuth
#   2.1; interactive apps in production should use Authorization Code + PKCE.
# ---------------------------------------------------------------------------
set -euo pipefail

KC_URL="${KC_URL:-http://localhost:8080}"
KC_REALM="${KC_REALM:-ZeroTrustLab}"
KC_CLIENT_ID="${KC_CLIENT_ID:-bookinfo-client}"
KC_USERNAME="${KC_USERNAME:-trungan}"
KC_PASSWORD="${KC_PASSWORD:-}"

for cmd in curl jq; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Error: required command '$cmd' not found in PATH." >&2
    exit 1
  fi
done

if [[ -z "$KC_PASSWORD" ]]; then
  if command -v kubectl >/dev/null 2>&1; then
    KC_PASSWORD="$(kubectl -n iam get secret keycloak-secrets \
      -o jsonpath='{.data.test-user-password}' 2>/dev/null | base64 -d || true)"
  fi
fi

if [[ -z "$KC_PASSWORD" ]]; then
  read -rsp "Password for ${KC_USERNAME}@${KC_REALM}: " KC_PASSWORD
  echo >&2
fi

TOKEN_ENDPOINT="${KC_URL%/}/realms/${KC_REALM}/protocol/openid-connect/token"
echo "Requesting JWT for '${KC_USERNAME}' from ${TOKEN_ENDPOINT}..." >&2

RESPONSE="$(curl -sS -w '\n%{http_code}' -X POST "$TOKEN_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=password" \
  --data-urlencode "client_id=${KC_CLIENT_ID}" \
  --data-urlencode "username=${KC_USERNAME}" \
  --data-urlencode "password=${KC_PASSWORD}")"

HTTP_CODE="${RESPONSE##*$'\n'}"
BODY="${RESPONSE%$'\n'*}"

if [[ "$HTTP_CODE" != "200" ]]; then
  ERR="$(jq -r '.error_description // .error // "unknown error"' <<<"$BODY" 2>/dev/null || echo "$BODY")"
  echo "Error: token request failed (HTTP ${HTTP_CODE}): ${ERR}" >&2
  exit 1
fi

ACCESS_TOKEN="$(jq -r '.access_token // empty' <<<"$BODY")"
if [[ -z "$ACCESS_TOKEN" ]]; then
  echo "Error: Keycloak response did not contain an access_token." >&2
  exit 1
fi

printf '%s\n' "$ACCESS_TOKEN"
