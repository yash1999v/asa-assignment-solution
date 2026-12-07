# Remediation Plan — Unfixed & Deferred Findings

This plan tracks security findings that were not fully remediated in code during the initial hardening sprint—primarily within `notify/` (kept unchanged per assignment scope) and architectural controls requiring infrastructure or API contract changes.

---

## 1. Notification Service (`notify/`): Unauthenticated Endpoints, SSRF & Vulnerable `axios` (F-11, F-03, F-08)

* **Residual Risk:** **High** (reduced from Critical when isolated behind Kubernetes `NetworkPolicy`). If an attacker gains network reachability to port `3001`, they can register arbitrary webhook URLs targeting cloud metadata endpoints (`169.254.169.254`) or internal services, trigger forged events, read stack traces, or exploit `axios==0.21.1` CVEs. Hardcoded `SERVICE_KEY` in `notify/src/config.js` also remains in source control.
* **Effort Required:** **Medium (2–3 engineering days)**
  1. Upgrade `axios` to `>=1.7.9` and refresh `notify/package-lock.json`.
  2. Enforce mutual TLS or shared-secret authentication (`X-Service-Key` loaded from External Secrets Manager) on `/notify` and `/webhooks`.
  3. Implement SSRF egress validation on webhook URLs: require `https://`, resolve DNS prior to connection, and block RFC 1918, loopback, link-local (`169.254.0.0/16`), and IPv6 ULA ranges.
  4. Strip `err.stack` from the Express global error handler.
* **Compensating Controls (Active Now):**
  * `helm/vulntracker/templates/networkpolicy.yaml` restricts ingress and egress so only the `vulntracker-api` pods can communicate with `vulntracker-notify:3001`.
  * Do not expose `notify` via any Kubernetes `Ingress` or `LoadBalancer`.
* **Target Timeline:** Prior to production launch (Sprint 1).

---

## 2. Share Link Password Passed in URL Query Parameter (F-10)

* **Residual Risk:** **Medium.** Because the API contract requires `GET /share/{token}?password=...`, passwords passed in the query string can appear in reverse-proxy access logs, browser history, or proxy caches.
* **Effort Required:** **Low (0.5–1 engineering day)**
  1. Migrate clients to pass share passwords via the already-implemented `X-Share-Password` header or transition retrieval to `POST /share/{token}` with the password in the JSON request body.
  2. Deprecate and remove the `password` query parameter once consumers migrate.
* **Compensating Controls (Active Now):**
  * `GET /share/{token}` already supports `X-Share-Password` as a preferred alternative.
  * Responses set `Cache-Control: no-store`, `Pragma: no-cache`, and `Referrer-Policy: no-referrer`.
  * Configure Ingress/NGINX access logs to redact query strings on `/share/*` routes.
* **Target Timeline:** Sprint 1 (with frontend/API consumer alignment).

---

## 3. Brute-Force & Abuse Protection on Authentication and Share Links (F-12)

* **Residual Risk:** **Medium.** Without rate limiting or account lockout, attackers can attempt high-frequency credential stuffing against `/auth/login` or dictionary attacks against password-protected `/share/{token}` links.
* **Effort Required:** **Low–Medium (1–2 engineering days)**
  1. Add distributed rate limiting (e.g., Redis-backed `slowapi` middleware or NGINX Ingress `limit-req` annotations) on `/auth/login`, `/auth/register`, and `/share/{token}`.
  2. Enforce minimum password complexity on share link passwords (e.g., 12+ characters) and automatic link lock/revocation after N consecutive failed password attempts.
* **Compensating Controls (Active Now):**
  * All passwords (user and share link) are hashed with `bcrypt`, introducing computational cost per guess.
  * Share tokens use 256-bit cryptographically random URL-safe strings (`secrets.token_urlsafe(32)`), making token enumeration infeasible.
  * Ingress restricts source CIDRs (`allowedCidrs: 10.0.0.0/8`) for internal deployments.
* **Target Timeline:** Sprint 1–2.

---

## 4. Production Database Migration & Token Lifecycle Management

* **Residual Risk:** **Low–Medium.** The prototype defaults to local SQLite (`sqlite:///./vulntracker.db`), which does not support multi-replica concurrent writes or encrypted-at-rest managed backups, and JWTs cannot be revoked prior to their 30-minute expiry.
* **Effort Required:** **Medium (2–3 engineering days)**
  1. Provision a managed PostgreSQL instance with TLS enforced (`sslmode=require`) and inject `DATABASE_URL` via External Secrets Operator (already wired in `helm/vulntracker/templates/externalsecret.yaml`).
  2. Add Alembic schema migrations instead of `Base.metadata.create_all()` on startup.
  3. Introduce short-lived access tokens (15 min) paired with revocable refresh tokens and an audit log table for share link creation/access events.
* **Target Timeline:** Sprint 2 (pre-GA production readiness).
