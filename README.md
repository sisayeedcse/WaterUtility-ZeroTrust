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
5. Start the full memory-tuned 6-container stack (~850 MiB total RAM):
   ```powershell
   docker compose up -d
   ```
6. Stream real 43-feature BATADAL telemetry scenarios & verify end-to-end:
   ```powershell
   # Replay normal C-Town operations or a real BATADAL cyber-attack (attack_8..attack_14)
   .\.venv\Scripts\python.exe simulator\water_replay.py --scenario normal
   .\.venv\Scripts\python.exe simulator\water_replay.py --scenario attack_10

   # Run full Sprint 2 B3 verification (T10, T11, B2 vs B3, Supervisor Approval, Hard Invariants)
   .\.venv\Scripts\python.exe simulator\verify_sprint2_b3.py --attack attack_10

   # Run Sprint 1 Security & PKI Milestone Suite (T1-T9, B1 vs B2 MAC Spoofing, Live Revocation)
   .\.venv\Scripts\python.exe simulator\client_mtls.py --milestone-demo
   ```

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
