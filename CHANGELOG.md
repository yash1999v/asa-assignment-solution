# VulnTracker Assignment — Quick Change & Deliverable Lookup

## 1. Feature Extension (`app/models.py`, `app/main.py`)

* Added `SharedReportLink` table (`token`, `scan_id`, `password_hash`, `expires_at`, `created_at`).

* Implemented `POST /scans/{scan_id}/share` (owner-checked, 256-bit random token, 24h expiry, optional bcrypt-hashed password).

* Implemented `GET /share/{token}` (public access, `410` on expiry, `401` on invalid/missing password via `?password=` or `X-Share-Password`, `no-store` & `no-referrer` headers, `owner_id` omitted).

## 2. Security Fixes (`app/`, `requirements.txt`)

* Fixed SQL Injection in `app/database.py` (`search_scans_by_query`) using parameterized queries, escaped `LIKE` wildcards, and `owner_id` filtering.

* Removed JWT `"none"` algorithm bypass in `app/auth.py` and switched from `python-jose` to `PyJWT==2.10.1`.

* Removed hardcoded secrets in `app/config.py`; enforced `SECRET_KEY` via env var in production and ephemeral random key in dev/test.

* Fixed IDOR on `GET /scans/{scan_id}` and `/scans/search` by enforcing `owner_id == current_user.id`.

* Removed plaintext password logging from `POST /auth/login`.

* Replaced permissive CORS origin reflection with explicit `ALLOWED_ORIGINS` allowlist.

* Replaced stack-trace 500 responses with a generic error handler.

* Upgraded pinned Python dependencies in `requirements.txt` (`fastapi==0.115.6`, `cryptography==44.0.0`, `python-multipart==0.0.18`, `PyJWT==2.10.1`).

* Kept `notify/` unchanged per assignment instructions.

## 3. Tests (`tests/test_api.py`)

* Added 19 `pytest` cases covering baseline CRUD, Shared Report Link behavior, and security regressions (SQLi, JWT `none`, IDOR, password log leakage, CORS).

## 4. Containerization & Kubernetes (`Dockerfile`, `.dockerignore`, `helm/vulntracker/`)

* Created multi-stage `Dockerfile` on `python:3.11.11-slim-bookworm` running as non-root UID `10001` with `/health` `HEALTHCHECK` and no embedded secrets.

* Added `.dockerignore` to exclude tests, docs, `notify/`, and `.env`.

* Created Helm chart (`helm/vulntracker/`) with `Deployment`, `Service`, `ServiceAccount` (`automountServiceAccountToken: false`), TLS `Ingress`, `ExternalSecret`, `NetworkPolicy`, and hardened `securityContext` (`readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `RuntimeDefault` seccomp, `ALL` capabilities dropped).

## 5. CI/CD & Security Scan Runner (`.github/workflows/ci.yml`, `scripts/run_scans.sh`)

* Configured GitHub Actions jobs for Python/Node tests plus Bandit (SAST), Trivy `fs` (SCA), Trivy `image` (container), and Trivy `config` (IaC), uploading `reports/*.json` and failing on `HIGH`/`CRITICAL` issues.

* Added `scripts/run_scans.sh` to run all four scans locally.

## 6. Documentation (`docs/`, `README.md`)

* `docs/findings.md`: 12 prioritized findings (`F-01` to `F-12`) across all scan categories and manual review.

* `docs/remediation-plan.md`: Residual risk, effort, timelines, and compensating controls for deferred items.

* `docs/executive-summary.md`: CISO-ready summary of posture improvements and top 3 residual risks.

* `README.md`: Updated setup, Docker, Helm, and scan instructions.

## 7. Remaining Local / CI Verification

* Syntax checks passed for all Python, Node.js, JSON, and YAML files; `pytest`, `docker`, `bandit`, and `trivy` were not installed in the offline sandbox, so run `pytest tests/ -v` and `./scripts/run_scans.sh` locally (or via GitHub Actions) to populate `reports/*.json`.