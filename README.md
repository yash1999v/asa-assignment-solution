# VulnTracker — Security Automation Engineer Assignment Solution

This repository contains the completed **VulnTracker** application, security remediations, automated CI security gates, hardened containerization, Helm deployment manifests, and security documentation.

## Repository Structure

```text
.
├── .github/workflows/ci.yml   # Unit tests + SAST, SCA, Container, and IaC security gates
├── Dockerfile                 # Multi-stage hardened container for app/ (non-root, HEALTHCHECK)
├── app/                       # Hardened FastAPI REST API + Shared Report Link feature
├── notify/                    # Node.js/Express notification service (unchanged per scope)
├── tests/                     # Baseline, Shared Report Link, and security regression tests
├── helm/vulntracker/          # Kubernetes Helm chart (ExternalSecrets, NetworkPolicy, hardened pods)
├── scripts/run_scans.sh       # One-command local runner to generate raw JSON scan reports
├── reports/                   # Target folder for SAST, SCA, Container, and IaC JSON outputs
└── docs/
    ├── findings.md            # Prioritised security findings across all scan categories
    ├── remediation-plan.md    # Residual risk, effort, and compensating controls for deferred items
    └── executive-summary.md   # CISO-ready executive summary
```

## Task 1: Shared Report Link API

Two endpoints have been added to `app/main.py` backed by the `SharedReportLink` model in `app/models.py`:

* **`POST /scans/{scan_id}/share`** *(Auth: Bearer token)*
  * Verifies `scan.owner_id == current_user.id` (prevents IDOR).
  * Accepts an optional JSON body: `{ "password": "optional-secret" }` (stored as a `bcrypt` hash).
  * Generates a 256-bit cryptographically random token (`secrets.token_urlsafe(32)`) expiring in 24 hours (`SHARE_LINK_EXPIRE_HOURS`).
  * **Host / Base URL Choice:** Uses `SHARE_BASE_URL` if configured in the environment; otherwise derives the base URL from the incoming request (`request.base_url`, e.g., `http://localhost:8000` locally).
  * Returns `201 Created` with `{ "share_url": "...", "expires_at": "...", "password_protected": true|false }`.
* **`GET /share/{token}`** *(Auth: Public)*
  * Returns `404` for unknown tokens, `410 Gone` for expired tokens, and `401 Unauthorized` if password-protected and no valid password is supplied.
  * Supports `?password=<value>` per specification as well as the safer `X-Share-Password` request header.
  * Sets `Cache-Control: no-store`, `Pragma: no-cache`, and `Referrer-Policy: no-referrer` headers, and omits internal `owner_id` from the response.

## Local Development & Testing

### Python API (`app/`)
```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run tests (includes baseline, Shared Report Link, and security regression tests)
pytest tests/ -v

# Start local API at http://localhost:8000
cd app && uvicorn main:app --reload
```

### Notification Service (`notify/`)
```bash
cd notify
npm install
npm test      # Run with service stopped
npm start     # Serves at http://localhost:3001
```

## Docker Build & Run (Task 4)

The `Dockerfile` uses a multi-stage build on pinned `python:3.11.11-slim-bookworm`, runs as non-root UID/GID `10001`, defines a `HEALTHCHECK` against `/health`, and embeds zero secrets.

```bash
# Build the container image
docker build -t vulntracker-api:1.1.0 .

# Run locally (pass SECRET_KEY via environment variable; never bake secrets into images)
docker run --rm -p 8000:8000 \
  -e VULNTRACKER_ENV=production \
  -e SECRET_KEY="$(openssl rand -hex 32)" \
  vulntracker-api:1.1.0

# Verify health endpoint
curl http://localhost:8000/health
```

## Kubernetes / Helm Deployment (Task 4)

The Helm chart in `helm/vulntracker/` enforces:
* **External Secrets Management:** `templates/externalsecret.yaml` syncs `SECRET_KEY` and `DATABASE_URL` from AWS Secrets Manager via External Secrets Operator (zero hardcoded credentials).
* **Restricted Network Ingress/Egress:** `templates/networkpolicy.yaml` limits ingress to the ingress controller namespace on port `8000` and restricts egress to DNS, `vulntracker-notify:3001`, and PostgreSQL (`5432`).
* **Pod & Container Hardening:** Non-root UID `10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `RuntimeDefault` seccomp profile, `automountServiceAccountToken: false`, and explicit CPU/memory requests & limits.

```bash
helm lint helm/vulntracker
helm template vulntracker helm/vulntracker
```

## Generating Raw Security Scan Reports (`reports/`)

Because security scanner binaries (`bandit`, `trivy`, `docker`) run in CI or locally with internet access, generate the four raw JSON reports before final submission using either:

1. **Local one-command script** (requires `bandit`, `trivy`, and `docker`):
   ```bash
   ./scripts/run_scans.sh
   ```
   This writes:
   * `reports/sast.bandit.json`
   * `reports/sca.trivy.json`
   * `reports/container.trivy.json`
   * `reports/iac.trivy.json`

2. **GitHub Actions CI (`.github/workflows/ci.yml`):** Push to your fresh repository and download the four uploaded JSON artifacts (`sast.bandit.json`, `sca.trivy.json`, `container.trivy.json`, `iac.trivy.json`) from the green workflow run into `reports/`.
