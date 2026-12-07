#!/usr/bin/env bash
set -euo pipefail

mkdir -p reports

echo "[1/4] Running SAST (Bandit)..."
bandit -r app/ -f json -o reports/sast.bandit.json || true

echo "[2/4] Running Dependency/SCA scan (Trivy fs)..."
trivy fs --format json --output reports/sca.trivy.json requirements.txt

echo "[3/4] Building image and running Container scan (Trivy image)..."
docker build -t vulntracker-api:local .
trivy image --format json --output reports/container.trivy.json vulntracker-api:local

echo "[4/4] Running IaC scan (Trivy config)..."
trivy config --format json --output reports/iac.trivy.json .

echo "Done! Raw JSON reports written to reports/:"
ls -lh reports/*.json
