# Water Utility Zero Trust Security System

**Working Title:** *A Device-Aware and Process-Risk-Aware Zero Trust Access Control Framework for Secure Remote Maintenance in Water Utility OT Networks*

An end-to-end, reproducible research prototype and experimental evaluation platform combining:
- **User Identity & RBAC (Keycloak OIDC/PKCE)**
- **Cryptographic Device Identity (Local X.509 PKI + Dual-Port Nginx mTLS + PostgreSQL SHA-256 Device Registry + Instant Revocation/CRL)**
- **Physical Water-Process Anomaly Risk (BATADAL 43-Feature SCADA ML Pipeline + Replay Simulator)**
- **Graduated Resource-Level Authorization (Open Policy Agent — Rego v1 PDP + FastAPI PEP)**

> **Safety Notice:** This prototype runs exclusively in an isolated local Docker simulation. It is never connected to a live water utility or production PLC/SCADA network.

## Quick Start (Sprint 1 — Core Security Spine)

1. Generate the reproducible Local PKI (Root CA, Rogue CA, Server SAN cert, `DEV-001`, `DEV-002`, `DEV-003`, `DEV-EXP`, `.p12`, `ca.crl`):
   ```bash
   python pki/scripts/generate_pki.py
   ```
2. Run OPA Rego policy unit tests (Hard Security Invariants):
   ```bash
   docker run --rm -v "${PWD}/opa/policies:/policies" openpolicyagent/opa:1.0.0 test /policies -v
   ```
3. Start the memory-tuned stack (~2.1 GB RAM):
   ```bash
   docker compose up -d --build
   ```
4. Run the First Milestone verification demo (`DEV-001` ALLOW, Copied MAC / Wrong Key DENY, Unknown `DEV-003` DENY, Expired `DEV-EXP` DENY, Instant Revoke DENY):
   ```bash
   python simulator/client_mtls.py --milestone-demo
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
