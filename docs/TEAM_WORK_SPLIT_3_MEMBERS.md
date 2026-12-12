# 3-Member Thesis Responsibility & Contribution Map

Even if one member leads core software integration, clearly documenting module ownership ensures smooth academic reporting, fair thesis defense questioning, and modular Git commits.

| Member | Primary Ownership | Core Deliverables | Thesis Chapters Supported |
| :--- | :--- | :--- | :--- |
| **Member 1 (Lead Architect — PKI, Gateway & Backend PEP)** | Local PKI (`generate_pki.py`), Nginx dual-port mTLS, PostgreSQL Device Registry & Schema, FastAPI PEP, Enrollment & Revocation, Docker Compose integration. | Working PKI + mTLS gateway + FastAPI PEP + Registry APIs + First Milestone Demo. | Ch. 1 (Problem/Aim), Ch. 3 (Threat Model), Ch. 4 (Architecture, PKI, Backend). |
| **Member 2 (ML, OPA Policy & Experimental Evaluation)** | BATADAL dataset audit & zero-leakage preprocessing, Threshold Baseline + Isolation Forest + Calibration (`dataset04`), `ml-service` API, `water_replay.py` simulator, OPA Rego v1 policies (`B0–B3`) & `opa test`, Automated `experiments/` suite & charts. | Trained calibrated BATADAL model + ML API + OPA unit tests + `B0–B3` results & figures. | Ch. 2 (ML/Risk Lit Review), Ch. 3 (ML & Eval Methodology), Ch. 5 (Results), Ch. 6 (Discussion). |
| **Member 3 (IAM, Frontend Portal & Documentation)** | Keycloak realm (`water-utility`, PKCE, roles, optional MFA), React + Vite Technician Portal & Admin/Supervisor Dashboard, Literature Review Matrix (`20-30` -> `8-10` papers vs NIST SP 1800-45), Final Thesis Formatting & Defense Runbook. | React Technician & Admin dashboards + Completed Literature Matrix + Final polished thesis & slides. | Ch. 2 (Zero Trust, Water OT & NIST SP 1800-45 Review), Ch. 4 (Frontend & IAM), Ch. 7 (Conclusion). |
