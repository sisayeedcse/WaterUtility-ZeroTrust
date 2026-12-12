# Water Utility Zero Trust Security System

**Working Title:** *A Device-Aware and Process-Risk-Aware Zero Trust Access Control Framework for Secure Remote Maintenance in Water Utility OT Networks*

An end-to-end, reproducible research prototype and experimental evaluation platform combining:
- **User Identity & RBAC (Keycloak OIDC/PKCE)**
- **Cryptographic Device Identity (Local X.509 PKI + Dual-Port Nginx mTLS + PostgreSQL SHA-256 Device Registry + Instant Revocation/CRL)**
- **Physical Water-Process Anomaly Risk (BATADAL 43-Feature SCADA ML Pipeline + Replay Simulator)**
- **Graduated Resource-Level Authorization (Open Policy Agent — Rego v1 PDP + FastAPI PEP)**

> **Safety Notice:** This prototype runs exclusively in an isolated local Docker simulation. It is never connected to a live water utility or production PLC/SCADA network.

## Quick Start (Sprint 1 + Sprint 2 — Complete B3 Risk-Aware Zero Trust Backend)

1. Generate the reproducible Local PKI (`DEV-001`, `DEV-002`, `DEV-003`, `DEV-EXP`, Server SAN cert, `.p12`, `ca.crl`):
   ```powershell
   .\.venv\Scripts\python.exe pki\scripts\generate_pki.py
   ```
2. Download the official BATADAL benchmark datasets (`dataset03`, `dataset04`, `test_dataset` + attack tables):
   ```powershell
   .\.venv\Scripts\python.exe ml-service\src\download_batadal.py
   ```
3. Run OPA Rego policy unit tests (10 Hard Security Invariants):
   ```powershell
   docker run --rm -v "${PWD}\opa\policies:/policies:ro" openpolicyagent/opa:1.0.0 test /policies -v
   ```
4. Build & train the zero-leakage BATADAL ML models (`PCA-SPE + Isolation Forest Hybrid`) inside Docker:
   ```powershell
   docker compose build
   docker compose run --rm ml-service python /app/src/train_and_eval.py
   ```
5. Build the React + Vite Zero Trust Portal bundle (`frontend/dist` is mounted directly into Nginx at `https://localhost`):
   ```powershell
   cd frontend
   npm install
   npm run build
   cd ..
   ```
6. Start the full memory-tuned 6-container stack (~812 MiB peak RAM):
   ```powershell
   docker compose up -d
   ```
7. Run the complete reproducible Chapter 5 evaluation suite (`B0–B3` × `T1–T12`, Latency/CPU/RAM, 20-trial Revocation, and auto-generated 300-DPI figures + tables):
   ```powershell
   pwsh -File experiments\run_all_sprint4.ps1
   ```
8. Verify individual subsystems & live browser portal (`https://localhost`):
   ```powershell
   .\.venv\Scripts\python.exe simulator\verify_sprint3_ui.py
   .\.venv\Scripts\python.exe simulator\verify_sprint2_b3.py --attack attack_10
   .\.venv\Scripts\python.exe simulator\client_mtls.py --milestone-demo
   ```
   See `docs/DEFENSE_AND_DEMO_RUNBOOK.md` for the 5-minute live defense walkthrough and `docs/CHAPTER5_EXPERIMENTAL_RESULTS.md` for all generated thesis tables and figures.

## Repository Layout
- `docs/` — Supervisor Scope Confirmation Sheet, Literature Matrix, Threat Model (`T1–T12`), 3-Member Team Split
- `pki/` — Local CA & deterministic certificate generation script (private keys are gitignored!)
- `db/` — Unified normalized 7-table PostgreSQL schema (`init.sql`)
- `keycloak/` — Reproducible `water-utility` realm export (3 roles, 3 users, OIDC clients)
- `nginx/` — Dual-port mTLS gateway (`443` optional + full PEP audit; `8443` strict TLS-layer mTLS)
- `opa/` — Rego v1 graduated risk-aware policies (`B0`, `B1`, `B2_COARSE`, `B2`, `B3`) + unit tests
- `backend/` — FastAPI PEP (JWT JWKS verify, X.509 SHA-256 fingerprint, Registry/Enrollment/Revocation, OPA enforcement, full latency & audit logging)
- `simulator/` — Python mTLS multi-device test client & (Sprint 2) BATADAL 43-feature replay simulator
- `ml-service/` — (Sprint 2) BATADAL zero-leakage anomaly pipeline & risk API
- `frontend/` — (Sprint 3) React + Vite Technician Portal & Admin/Supervisor Dashboard
- `experiments/` — (Sprint 4) Automated `B0–B3` × `T1–T12` benchmark, latency/CPU/RAM collector, and thesis figure generator
