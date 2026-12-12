# Threat Model & Security Test Matrix (`T1–T12`)

## 1. Protected Assets
1. **Simulated Water OT Telemetry (Read):** Tank levels (`L_T1..L_T7`), pump flows (`F_PU1..F_PU11`), junction pressures (`P_J*`), pump/valve states (`S_*`).
2. **Simulated Water OT Controls (Operational & Critical Write):** Pump start/stop control (`/api/water/pump/control`), critical pump/valve configuration (`/api/water/pump/configuration`).
3. **Device Trust Infrastructure:** Local CA private key, X.509 Device Registry, Maintenance Windows, Supervisor Approvals, Immutable Audit Logs.

## 2. Threat Actors
| Actor | Capability / Attack Vector |
| :--- | :--- |
| **External Attacker** | Possesses stolen technician credentials (`username/password` or leaked token) from an unenrolled device (`T1`). |
| **Unauthorized Endpoint** | Valid technician attempting access from a personal/unenrolled laptop (`T2`, `T5`). |
| **Local-LAN MAC Spoofer** | Clones a registered device's MAC address (`A4:B1:C1:22:33:44`) on the local network without possessing its private key (`T3`). |
| **Certificate Copier** | Steals a public `device_cert.pem` file without the corresponding `device_private.key` (`T4`). |
| **Compromised / Revoked Endpoint** | Previously trusted device whose certificate/status was revoked by Admin (`T6`), or attempts writes during an active physical process anomaly (`T10`). |
| **Malicious / Erroneous Insider** | Authenticated technician on a valid device trying to invoke Admin APIs (`T7`), unauthorized write roles (`T8`), or maintenance writes outside an approved maintenance window (`T9`). |

## 3. Explicit Security Assumptions
- Local Root CA private key is securely isolated (never distributed to endpoints or committed to VCS).
- Nginx gateway, FastAPI PEP, PostgreSQL, Keycloak, and OPA operate inside a trusted server network; FastAPI is unreachable directly from untrusted clients (`X-Proxy-Secret` + internal Docker network).
- TLS 1.3 (`RFC 9846`) mutual authentication is properly configured on Nginx.
- Private keys of legitimate enrolled devices are not exfiltrated (full endpoint malware compromise with live key usage is explicitly documented as a limitation mitigated partially via RBAC, Maintenance Windows, Process Risk gating, and rapid revocation).

## 4. Master Test Scenario Matrix (`T1–T12`)

| ID | Scenario | Client Setup | Expected in `B0` | Expected in `B1` (MAC-only) | Expected in `B2-coarse` | Expected in `B2` (Static ZT) | Expected in `B3` (Full Integrated) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **T1** | Stolen Creds, Unknown Device | `technician1` + `DEV-003` (Rogue CA / No Cert) | ALLOW (Vuln) | DENY | DENY | DENY | DENY |
| **T2** | Valid User, Unknown Device | `technician1` + No Cert | ALLOW (Vuln) | DENY | DENY | DENY | DENY |
| **T3** | Copied MAC, No Private Key | `technician1` + Spoofed `DEV-001` MAC, No Valid Key | ALLOW (Vuln) | **ALLOW (Vuln!)** | DENY | DENY | DENY |
| **T4** | Valid Cert, Wrong Private Key | `DEV-001` cert + `DEV-002` private key | N/A | N/A | **TLS Fail** | **TLS Fail** | **TLS Fail** |
| **T5** | Expired Certificate | `technician1` + `DEV-EXP` | ALLOW (Vuln) | ALLOW (if MAC matches) | DENY | DENY | DENY |
| **T6** | Revoked Device | `technician1` + Revoked `DEV-001` | ALLOW (Vuln) | ALLOW (unless MAC removed) | DENY | DENY | DENY |
| **T7** | Unauthorized Role | `technician1` + Valid `DEV-001` -> Admin API | DENY | DENY | DENY | DENY | DENY |
| **T8** | Unauthorized Write Action | `supervisor1` + Valid `DEV-001` -> Critical Config Write | ALLOW (if coarse) | ALLOW (if coarse) | **ALLOW (Vuln!)** | DENY | DENY |
| **T9** | Write Outside Maintenance Window | `technician1` + Valid `DEV-001` -> Config Write (Window Closed) | ALLOW | ALLOW | ALLOW | DENY / REVIEW | DENY / REVIEW |
| **T10** | High Process Anomaly (`BATADAL Attack`) | `technician1` + Valid `DEV-001` -> Read vs Config Write | ALLOW Both | ALLOW Both | ALLOW Both | ALLOW Both (Blind to Risk!) | **Read: RESTRICT (Allowed); Write: DENY / REVIEW** |
| **T11** | Benign Process Variation (`Normal Shift`) | `technician1` + Valid `DEV-001` -> Legitimate Read & Write | ALLOW | ALLOW | ALLOW | ALLOW | **Measure Legitimate Acceptance & False Denial Rate** |
| **T12** | ML Service Unavailable / Stale | `ml-service` stopped -> Read vs Critical Write | ALLOW Both | ALLOW Both | ALLOW Both | ALLOW Both | **Read: ALLOW (Fallback); Write: DENY (`RISK_UNKNOWN`)** |
