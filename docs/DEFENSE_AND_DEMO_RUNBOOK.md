# 5-Minute Live Thesis Defense & Supervisor Demonstration Runbook

## Pre-Demo 2-Minute Checklist (Before Entering the Defense Room)
1. Start **Docker Desktop** and confirm all 6 containers are healthy:
   ```powershell
   cd "D:\Softwares\Water Utility Zero Trust Thesis\WaterUtility-ZeroTrust"
   docker compose up -d
   docker compose ps
   ```
2. Reset live C-Town telemetry to calm `normal` (`LOW` risk) and verify `DEV-001` is `ACTIVE`:
   ```powershell
   .\.venv\Scripts\python.exe simulator\water_replay.py --scenario normal
   ```
3. Have **two browser profiles** ready (optional, makes live switching effortless):
   - **Profile A (Unenrolled Laptop — No Client Cert):** Shows `T2` Unknown Device denial live!
   - **Profile B (Enrolled Laptop — `DEV-001.p12` / `DEV-002.p12` imported, password `WaterLab2026!`):** Shows full mTLS Technician & Admin/Supervisor flows!
4. Keep one PowerShell terminal open in the repo folder for instant CLI proof of `T3` (Copied MAC), `T4` (Wrong Private Key), and `T12` (ML Down Fail-Safe).

---

## Live 5-Minute Presentation Script (Exact Step-by-Step Order)

### Scene 1 — Valid Technician Normal Access (`0:00 – 1:00`)
- Open `https://localhost` in **Profile B** (with `DEV-001.p12` selected) -> Sign in via Keycloak OIDC PKCE as `technician1` / `Tech@1234`.
- Point out the **Top Security Status Ribbon**: `User: technician1 (TECHNICIAN)` + `Device: DEV-001 (ACTIVE)` + `ML Risk: LOW (~0.058)` + `Window: OPEN` + `Mode: B3`.
- Click **Read Live Telemetry** -> Show real C-Town 7-tank Bar Chart (`T1–T7`), Pump Grid, and **OPA Decision Card**: `ALLOW`, `~18 ms` total latency broken down across `JWT + Registry + ML + OPA`.
- Open **My Device & History** -> Show the **64-char SHA-256 X.509 Certificate Fingerprint** verified directly from mTLS.

### Scene 2 — Unknown Device, Copied MAC (`T3`) & Wrong Private Key (`T4`) (`1:00 – 2:15`)
- **In Browser Profile A (No cert):** Log in as `technician1` -> click **Read Live Telemetry** -> show live red **`DENY (DEVICE_MTLS_FAILED)`** even though username & password are 100% valid!
- **In PowerShell (answer "What if an attacker copies the MAC or certificate?"):**
  ```powershell
  .\.venv\Scripts\python.exe simulator\client_mtls.py --milestone-demo
  ```
  Highlight **Check #5 (`T3`)**: `B1 (MAC-only): HTTP 200 (SPOOF SUCCEEDED!)` vs. `B2 (Cryptographic mTLS): HTTP 403 (DEVICE_MTLS_FAILED)` — and **Check #6 (`T4`)**: `TLS_KEY_MISMATCH_ERROR`!

### Scene 3 — Real-Time Device Revocation (`T6`) (`2:15 – 3:00`)
- Switch to `admin1` / `Admin@1234` (using `DEV-002`) -> open **Admin Registry & Replay Controls**.
- Click **Revoke** on `DEV-001` -> show DB status immediately switches to `REVOKED` (and X.509 CRL regenerates in `< 50 ms`).
- Attempt access with `DEV-001` -> immediate **`403 DENY (DEVICE_NOT_ACTIVE)`** logged in **Security Audit Logs**.
- Click **Reactivate** on `DEV-001` to restore for Scene 4.

### Scene 4 — Real BATADAL Cyber-Attack (`T10`), Graduated Usability & Dual-Control Approval (`3:00 – 4:30`)
- In **Admin Registry & Replay Controls**, click **T10: Attack #10 (Malicious PU3)**.
- Watch **ML Risk** jump from `LOW (0.058)` -> **`HIGH (0.835)`** and notice **`PU3 (Backup)` turns red** while **Top-5 PCA Deviating Sensors** pinpoints `F_PU3`!
- As `technician1` (`DEV-001`), demonstrate **Graduated Zero Trust** (your key research contribution vs. blind lockout!):
  1. Click **Read Live Telemetry** -> **`200 RESTRICT (HIGH_RISK_READ_ONLY_MONITORING)`** — operators keep monitoring visibility!
  2. Click **Update Critical Setpoint** -> **`403 DENY (HIGH_RISK_CRITICAL_WRITE_BLOCKED)`** — critical config writes blocked!
  3. Click **Pump OFF** -> **`403 MANUAL_REVIEW`** — automatically opens a **Supervisor Approval Ticket**!
- Open **Approval Queue** as `supervisor1` (`Super@1234`) -> click **Approve** -> copy the single-use `approval_token` -> paste into Technician's Pump Control -> **`200 ALLOW (SUPERVISOR_APPROVED_OVERRIDE)`**! Click a second time -> **`403`** (proving anti-replay!).

### Scene 5 — Fail-Safe ML Outage (`T12`) & Audit Trail (`4:30 – 5:00`)
- Mention (or run live): stopping `wuzt-ml-service` causes `risk = UNKNOWN` (never `LOW`!) -> writes fail-safe `DENY (ML_UNAVAILABLE_FAIL_SAFE_DENY)`, while safe read monitoring and Admin device revocation remain operational!
- Open **Security Audit Logs** -> show every single allowed, restricted, reviewed, and denied event recorded in PostgreSQL (`100%` audit completeness!).

---

## Emergency Recovery Command (If Anything Looks Out of Sync Before Demo)
```powershell
docker compose up -d
.\.venv\Scripts\python.exe simulator\water_replay.py --scenario normal
```
