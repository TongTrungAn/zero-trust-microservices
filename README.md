# Zero Trust Architecture for Cloud-Native Microservices

A hands-on implementation of **Zero Trust Architecture (ZTA)** on Kubernetes following **NIST SP 800-207** and **CISA Zero Trust Maturity Model v2.0**, built around the Istio Bookinfo microservices application.

It demonstrates end-to-end **identity-aware edge access control (Keycloak OIDC/JWT)**, **100% STRICT mutual TLS and least-privilege east-west micro-segmentation (Istio/Envoy)**, **L7 flood mitigation (Envoy local rate limiting)**, **container-escape prevention via Policy-as-Code (OPA Gatekeeper)**, and **mesh observability (Prometheus & Kiali)**.

---

## Architecture

The architecture separates identity management, policy/certificate distribution, data-plane enforcement, and cluster admission control:

1. **Identity Layer (IdP):** **Keycloak** (`iam` namespace) acts as the centralized Root of Trust for end-user identities (OIDC, RS256 JWTs, brute-force lockout, PVC-backed state).
2. **Control Plane (PA & CA):** **istiod** issues short-lived X.509 workload certificates (SPIFFE SVIDs) and distributes authentication/authorization configs to Envoy via xDS.
3. **Data Plane (PEP):** **Envoy** (Ingress Gateway + workload sidecars) evaluates JWTs, RBAC policies, rate limits, and STRICT mTLS locally on every request.
4. **Admission Control (Policy-as-Code):** **OPA Gatekeeper** validates Pod manifests at the Kubernetes API Server before scheduling to block container-escape primitives.
5. **Observability:** **Prometheus** scrapes Envoy telemetry and **Kiali** visualizes the live service graph and mTLS encryption coverage.

```mermaid
flowchart TD
    User(("User / CLI Client")) -->|"1. Authenticate (OIDC)"| KC["Keycloak IdP (ns: iam)<br/>Realm: ZeroTrustLab + PVC"]
    KC -->|"2. RS256 JWT"| User
    User -->|"3. HTTP + Bearer JWT"| GW["Istio Ingress Gateway (Envoy PEP)<br/>Rate Limit -> JWT -> Edge AuthZ"]

    subgraph Mesh["Service Mesh (ns: default | STRICT mTLS + Least-Privilege AuthZ)"]
        PP["productpage v1"]
        DT["details v1"]
        RV["reviews v1 / v2 / v3"]
        RT["ratings v1"]
        PP -->|"mTLS (productpage SA)"| DT
        PP -->|"mTLS (productpage SA)"| RV
        RV -->|"mTLS (reviews SA)"| RT
    end

    GW -->|"4. mTLS (Gateway SA)"| PP

    ISTIOD["istiod (Control Plane / CA)"] -.->|"Push xDS policies"| GW
    ISTIOD -.->|"Issue SPIFFE certs"| Mesh
    ISTIOD -.->|"Fetch JWKS (in-cluster DNS)"| KC
    GK["OPA Gatekeeper<br/>ValidatingAdmissionWebhook"] -.->|"Block unsafe Pods"| Mesh
    OBS["Prometheus & Kiali"] -.->|"Scrape metrics & graph"| Mesh
```

### NIST SP 800-207 Mapping

| NIST Component / Tenet | Implementation in This Repo | Manifest / Path |
|---|---|---|
| **Identity Provider (IdP)** | Keycloak OIDC realm with RS256 signing & brute-force lockout | [`manifests/keycloak/`](manifests/keycloak/) |
| **Policy Administrator & PKI** | `istiod` (CA issuing 24h SPIFFE SVIDs, xDS policy distribution) | Istio `demo` profile |
| **Policy Enforcement Point (PEP)** | Envoy Ingress Gateway & sidecars (local policy evaluation) | [`manifests/istio/`](manifests/istio/) |
| **Default-Deny Edge Access (L7)** | `RequestAuthentication` + `AuthorizationPolicy` on Gateway | [`request-auth.yaml`](manifests/istio/request-auth.yaml), [`auth-policy.yaml`](manifests/istio/auth-policy.yaml) |
| **Encrypted East-West Mesh (L4)** | `PeerAuthentication` (`STRICT` mTLS) for `default` namespace | [`mtls-strict.yaml`](manifests/istio/mtls-strict.yaml) |
| **East-West Least Privilege (L7)** | Default-deny + explicit SPIFFE `principals` call graph | [`authz-east-west.yaml`](manifests/istio/authz-east-west.yaml) |
| **L7 Flood Mitigation** | Envoy local Token Bucket rate limiter (`HTTP 429`) | [`rate-limit.yaml`](manifests/istio/rate-limit.yaml) |
| **Workload Integrity (Admission)** | OPA Gatekeeper Rego policies blocking container-escape vectors | [`manifests/opa/`](manifests/opa/) |
| **Continuous Visibility** | Prometheus metrics + Kiali mTLS topology graph | Istio addons |

---

## Key Security Implementations

### 1. Identity-Aware Edge Access Control (Layer 7)
- **JWT Verification ([`manifests/istio/request-auth.yaml`](manifests/istio/request-auth.yaml)):** Envoy validates asymmetric RS256 signatures, `iss`, `exp`, and `nbf` locally using Keycloak's JWKS fetched over in-cluster DNS. Tampered or expired tokens receive **HTTP 401**.
- **Default-Deny Posture ([`manifests/istio/auth-policy.yaml`](manifests/istio/auth-policy.yaml)):** Only requests with a verified `requestPrincipal` from `ZeroTrustLab` may cross the Ingress Gateway. Unauthenticated requests are rejected with **HTTP 403 (`RBAC: access denied`)**.
- **Optional Role & Audience Hardening ([`manifests/extras/strict-identity.yaml`](manifests/extras/strict-identity.yaml)):** Enforces `aud: bookinfo` and realm role `bookinfo-user` (demonstrated using the pre-seeded `trungan` vs `guest` users).

### 2. Micro-Segmentation (Layer 4 & Layer 7 East-West)
- **STRICT mTLS ([`manifests/istio/mtls-strict.yaml`](manifests/istio/mtls-strict.yaml)):** Rejects all plaintext east-west connections in `default`. Every workload authenticates with a cryptographic **SPIFFE ID** (`spiffe://cluster.local/ns/default/sa/<service-account>`), preventing internal sniffing and IP spoofing.
- **Least-Privilege Call Graph ([`manifests/istio/authz-east-west.yaml`](manifests/istio/authz-east-west.yaml)):** Because mTLS alone authenticates identity without restricting authorization, an empty `allow-nothing` policy denies all east-west traffic by default, and dedicated `ALLOW` policies permit only:
  `istio-ingressgateway` -> `productpage` -> `details` & `reviews` -> `ratings`.

### 3. Resilience & Attack Mitigation
- **L7 HTTP Flood Protection ([`manifests/istio/rate-limit.yaml`](manifests/istio/rate-limit.yaml)):** An `EnvoyFilter` injects `envoy.filters.http.local_ratelimit` at the start of the Gateway HTTP filter chain (`INSERT_FIRST`), dropping bursts above the Token Bucket budget (`20 req / 60s` per gateway pod) with **HTTP 429** before CPU-intensive RS256 verification runs.
  > *Scope note:* Local Envoy rate limiting mitigates application-layer (L7) HTTP floods and credential stuffing. Volumetric L3/L4 DDoS attacks must be absorbed upstream (e.g., Cloudflare, AWS Shield, Google Cloud Armor).
- **Brute-Force Defense ([`manifests/keycloak/realm-configmap.yaml`](manifests/keycloak/realm-configmap.yaml)):** Keycloak adaptive account lockout (`failureFactor: 5`, escalating wait up to 15 minutes).

### 4. Policy-as-Code / Container Escape Prevention (OPA Gatekeeper)
ConstraintTemplates in [`manifests/opa/templates/`](manifests/opa/templates/) and Constraints in [`manifests/opa/constraints/constraints.yaml`](manifests/opa/constraints/constraints.yaml) validate Pods across `containers`, `initContainers`, and `ephemeralContainers`:

| Constraint | Action | What It Blocks |
|---|---|---|
| `no-privileged-containers` | `deny` | `securityContext.privileged: true` and dangerous capabilities (`ALL`, `SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE`, `SYS_RAWIO`, `DAC_READ_SEARCH`, `BPF`) |
| `no-host-namespaces` | `deny` | `hostPID`, `hostIPC`, and `hostNetwork` |
| `no-hostpath-volumes` | `deny` | `hostPath` node filesystem mounts (e.g., `/`, `/var/run/docker.sock`) |
| `must-run-as-non-root` | `dryrun` | Containers lacking `runAsNonRoot: true` / `runAsUser > 0` (exempting `istio-init`; rolled out in audit mode first before switching to `deny`) |

Attack simulation fixtures and a hardened compliant Pod live in [`tests/opa/`](tests/opa/).

---

## Empirical Evidence

### 1. Edge Identity Access Control (HTTP 403 vs HTTP 200)
Unauthenticated probing is blocked at `istio-envoy` (`HTTP 403`, 19-byte body `RBAC: access denied`), while a valid Keycloak Bearer JWT passes through to `productpage` (`HTTP 200`):

![JWT Access Verification 403 vs 200](images/jwt-403-vs-200.png)

### 2. East-West Traffic Encryption Audit (Kiali Graph)
Every internal communication edge in the Bookinfo mesh displays a green mTLS padlock icon, confirming 100% encrypted east-west traffic:

![Kiali 100% mTLS Service Graph](images/kiali-mtls-graph.png)

### 3. Edge Rejection Telemetry Under Attack Traffic (Kiali 4xx Rate)
During unauthorized probing / flood testing, 99.43% of attack traffic is terminated at Envoy with `4xx` responses while keeping backend `5xx` errors at 0%:

![Kiali 4xx Blocked Traffic Ratio](images/kiali-4xx-blocked.png)

### 4. Container-Escape Admission Denial (OPA Gatekeeper)
Submitting a privileged Pod manifest is programmatically rejected by `validation.gatekeeper.sh` before the Pod reaches `etcd`:

![OPA Gatekeeper Privileged Pod Denial](images/opa-gatekeeper-denial.png)

---

## Repository Structure

```text
zero-trust-microservices/
├── images/                                    # Verification screenshots
│   ├── jwt-403-vs-200.png
│   ├── kiali-4xx-blocked.png
│   ├── kiali-mtls-graph.png
│   └── opa-gatekeeper-denial.png
├── manifests/
│   ├── extras/
│   │   └── strict-identity.yaml               # Optional aud + realm-role enforcement
│   ├── istio/
│   │   ├── auth-policy.yaml                   # Edge default-deny AuthorizationPolicy
│   │   ├── authz-east-west.yaml               # East-west SPIFFE least-privilege policies
│   │   ├── mtls-strict.yaml                   # Namespace STRICT PeerAuthentication
│   │   ├── rate-limit.yaml                    # Gateway EnvoyFilter local token bucket
│   │   └── request-auth.yaml                  # Edge JWT RequestAuthentication
│   ├── keycloak/
│   │   ├── keycloak.yaml                      # Keycloak Deployment, PVC & ClusterIP Service
│   │   └── realm-configmap.yaml               # ZeroTrustLab realm (OIDC + brute-force lockout)
│   └── opa/
│       ├── constraints/
│       │   └── constraints.yaml               # Gatekeeper Constraints
│       └── templates/
│           ├── host-namespace.yaml            # Block hostPID / hostIPC / hostNetwork
│           ├── host-path.yaml                 # Block hostPath volumes
│           ├── privileged-container.yaml      # Block privileged & dangerous capabilities
│           └── run-as-non-root.yaml           # Audit / enforce non-root containers
├── scripts/
│   ├── deploy.sh                              # Full cluster + Zero Trust setup script
│   ├── get-token.sh                           # Fetch JWT from Keycloak (no hardcoded secrets)
│   └── verify.sh                              # Automated 6-part security verification suite
└── tests/
    └── opa/                                   # Attack simulations + compliant Pod fixture
        ├── compliant-pod.yaml
        ├── hostpath-pod.yaml
        ├── hostpid-pod.yaml
        ├── privileged-init-pod.yaml
        ├── privileged-pod.yaml
        └── sys-admin-pod.yaml
```

---

## Setup & Reproduction

### Prerequisites
- Linux or Ubuntu 24.04 LTS on WSL2
- Docker Engine, `minikube`, `kubectl`, `istioctl`, `helm`, `jq`, `curl`, `openssl`

### Automated Quick Start

```bash
# 1. Start Minikube, install Istio, Bookinfo, Prometheus/Kiali, Keycloak, Gatekeeper & all policies
chmod +x scripts/*.sh
./scripts/deploy.sh

# 2. Terminal A — keep Keycloak reachable at localhost:8080 (matches pinned JWT issuer)
kubectl -n iam port-forward svc/keycloak 8080:8080

# 3. Terminal B — expose Istio Ingress Gateway
kubectl -n istio-system port-forward svc/istio-ingressgateway 8081:80

# 4. Terminal C — run the 6-part automated verification suite (403, 401, 200, 429, mTLS, OPA)
./scripts/verify.sh http://127.0.0.1:8081 --full

# 5. Open Kiali to inspect the live mTLS graph
istioctl dashboard kiali
```

### Manual Verification Commands

```bash
# Fetch a JWT (automatically reads the generated secret from iam/keycloak-secrets)
export MY_TOKEN="$(./scripts/get-token.sh)"

# Anonymous -> 403 Forbidden | Authenticated -> 200 OK
curl -i http://127.0.0.1:8081/productpage
curl -i -H "Authorization: Bearer $MY_TOKEN" http://127.0.0.1:8081/productpage

# Test OPA Gatekeeper without leaving objects behind
kubectl apply --dry-run=server -f tests/opa/privileged-pod.yaml        # Denied
kubectl apply --dry-run=server -f tests/opa/privileged-init-pod.yaml   # Denied
kubectl apply --dry-run=server -f tests/opa/compliant-pod.yaml         # Allowed

# Optional: switch edge AuthZ to require aud="bookinfo" and role="bookinfo-user"
kubectl apply -f manifests/extras/strict-identity.yaml
```

---

## Engineering Lessons Learned

1. **Issuer Synchronization (`iss` Mismatch in WSL2/Minikube):** Keycloak sets the JWT `iss` claim to the URL used by the client, while `istiod` runs inside the cluster where `localhost` refers to itself. Pinning `KC_HOSTNAME=http://localhost:8080` with `KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true` — and splitting `issuer` (public URL) from `jwksUri` (in-cluster service DNS `keycloak.iam.svc.cluster.local`) in `RequestAuthentication` — cleanly resolved `401 Jwt issuer is not configured`.
2. **Stateful Identity Resilience:** Keycloak's default container filesystem is ephemeral; pod restarts wipe the realm and regenerate RSA signing keys, invalidating all active tokens. Backing `/opt/keycloak/data` with a Kubernetes `PersistentVolumeClaim` (`strategy: Recreate`) preserves the Identity Root of Trust across restarts.
3. **Sidecar Overhead on Local Hardware:** Running Envoy sidecars alongside Keycloak, Prometheus, Kiali, and Gatekeeper on a single Minikube node required careful CPU/memory sizing (`4 vCPU / 6 GiB RAM`) and explicit resource requests/limits. For lower-overhead production clusters, **Istio Ambient Mesh** (node-level `ztunnel` without per-pod sidecars) is a compelling alternative.

---

## Known Limitations & Production Roadmap

This project targets a reproducible local Kubernetes lab. Moving it to production would require:

- **TLS at the Edge & IdP:** Terminate HTTPS on the Istio Ingress Gateway (e.g., `cert-manager` + Let's Encrypt) and run Keycloak behind HTTPS with an external PostgreSQL HA database instead of `start-dev` + H2.
- **OAuth 2.1 Grant Flow:** `scripts/get-token.sh` uses ROPC (`grant_type=password`) solely for CLI verification; interactive applications should use **Authorization Code + PKCE** and machine-to-machine callers should use **Client Credentials**.
- **Defense in Depth:** Add Kubernetes `NetworkPolicy` (Calico/Cilium) as an L3/L4 fallback, restrict outbound traffic via `REGISTRY_ONLY` + an Istio Egress Gateway, enforce image signing/scanning (Cosign + Trivy), and add runtime detection (Falco).
- **Distributed Rate Limiting & DDoS:** Replace per-pod local rate limiting with Envoy Global Rate Limiting backed by Redis, plus cloud-edge WAF/DDoS protection.
- **GitOps & Policy CI:** Manage manifests through Argo CD and run `istioctl analyze` + `gator test` in GitHub Actions.

---

## References

- [NIST Special Publication 800-207: Zero Trust Architecture](https://csrc.nist.gov/publications/detail/sp/800-207/final)
- [CISA Zero Trust Maturity Model Version 2.0](https://www.cisa.gov/zero-trust-maturity-model)
- [Istio Security Documentation](https://istio.io/latest/docs/concepts/security/)
- [Keycloak Documentation](https://www.keycloak.org/documentation)
- [OPA Gatekeeper Documentation](https://open-policy-agent.github.io/gatekeeper/website/)

---

Maintained by **Tong Trung An** — Information Systems Security Student | Cloud & Infrastructure Enthusiast
