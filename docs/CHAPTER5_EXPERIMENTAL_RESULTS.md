# Chapter 5 — Experimental Results & Empirical Evaluation (Auto-Generated from Raw Logs)

*Generated automatically on `2026-12-12T14:48:06.489854+00:00` from immutable experiment artifacts in `experiments/results/` and `ml-service/artifacts/`.*

---

## 5.1 BATADAL Water-Process Anomaly Detection Performance (Zero-Leakage Evaluation)

- **Training Split:** `BATADAL_dataset03.csv` (8,761 hourly rows, 0 attacks — 100% normal C-Town operations).
- **Validation & Calibration Split:** `BATADAL_dataset04.csv` (4,177 hourly rows, 492 attack hours across Official Attacks #1–#7; thresholds calibrated with `FPR <= 3%`: `LOW < 0.2022 <= MEDIUM < 0.2300 <= HIGH`).
- **Held-Out Test Split (Untouched):** `BATADAL_test_dataset.csv` (2,089 hourly rows, 407 attack hours across Official Attacks #8–#14).

| Model | Precision | Recall | F1-Score | PR-AUC | FPR | Events Detected | Mean Delay (hrs) | Inference (ms/row) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **A. Statistical Z-Score Baseline** | 0.921 | 0.229 | 0.366 | 0.450 | 0.005 | 7/7 | 12.29 | 0.000 |
| **B1. Compact Isolation Forest** | 0.475 | 0.069 | 0.120 | 0.282 | 0.018 | 7/7 | 27.0 | 0.018 |
| **B2. PCA-SPE + Isolation Forest Hybrid (Primary)** | **0.783** | **0.346** | **0.480** | **0.579** | **0.023** | **7/7** | **4.29** | **0.022** |
| **C. Random Forest (Conditional Supervised)** | 0.324 | 0.057 | 0.096 | 0.294 | 0.029 | 5/7 | 9.0 | 0.032 |

![ML Comparison](../experiments/figures/fig2_ml_model_comparison.png)

---

## 5.2 Security & Usability Comparison Across Configurations (`B0`–`B3` + `B2-Coarse` Ablation)

Total controlled security & usability requests executed: **1700** (`N=20` independent trials per attack cell; `50` real chronological attack-free BATADAL test windows for `T11`). Each trial uses a distinct `session_id` and `request_id`.

| Configuration | Device Attacks Accepted (`T1`–`T6`) | Copied MAC Accepted (`T3`) | Role/Write/Window Accepted (`T7`–`T9`) | High-Risk / ML-Down Unsafe Writes (`T10`, `T12`) | Overall Unauthorized Success Rate | Normal Legitimate Acceptance (`L_READ`, `L_WRITE`) | `T11` Benign Read Acceptance | `T11` Benign Write False-Gate Rate |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`B0` (User-Only)** | 100.0% | 100.0% | 66.7% | 100.0% | 91.3% | 100.0% | N/A | N/A |
| **`B1` (Local-LAN MAC-Only)** | 66.7% | **100.0%** | 66.7% | 100.0% | 73.9% | 100.0% | N/A | N/A |
| **`B2-Coarse` (mTLS Only Ablation)** | 0.0% | 0.0% | **66.7%** | 100.0% | 39.1% | 100.0% | N/A | N/A |
| **`B2` (Static Device-Aware ZT)** | 0.0% | 0.0% | 0.0% | **100.0%** | 21.7% | 100.0% | 100.0% | 0.0% |
| **`B3` (Proposed Risk-Aware ZT)** | **0.0%** | **0.0%** | **0.0%** | **0.0%** | **0.0%** | **100.0%** | **100.0%** | **4.0%** |

- **Graduated Usability During `T10` (Active BATADAL Attack #10):** In `B3`, Read Monitoring remained **100.0% available (`RESTRICT` read-only mode)**, while Critical Configuration Writes were **100% blocked (`DENY`)** and Operational Pump Writes transitioned cleanly to **`MANUAL_REVIEW`** (requiring single-use Supervisor approval).
- **`T11` Benign Variation Breakdown in `B3`:** Read Monitoring stayed **100.0% available**, while Operational Write decisions across 50 real attack-free BATADAL windows were `{'ALLOW': 48, 'MANUAL_REVIEW': 2}` (**96.0%** immediately allowed; **4.0%** conservatively gated under transient benign anomalies).

![Security Baseline Comparison](../experiments/figures/fig1_security_baseline_comparison.png)
![Security vs Usability Trade-Off](../experiments/figures/fig4_security_usability_tradeoff.png)

---

## 5.3 Ablation Study Analysis

1. **Ablation 1 — `B1` (MAC-Only) vs. `B2` (Cryptographic mTLS + Registry):** Replacing local-LAN MAC matching with X.509 certificate + TLS `CertificateVerify` private-key proof + SHA-256 Registry verification reduced Copied-MAC acceptance (`T3`) from **100.0% -> 0.0%** and overall Device-Attack acceptance (`T1`–`T6`) from **66.7% -> 0.0%**, adding only **1.97 ms** median E2E latency.
2. **Ablation 2 — `B2-Coarse` vs. `B2` (Resource-Level OPA Policy):** Adding fine-grained resource/action/maintenance-window OPA rules reduced unauthorized write & out-of-window access (`T7`–`T9`) from **66.7% -> 0.0%**.
3. **Ablation 3 — `B2` (Static Device-Aware ZT) vs. `B3` (Integrated Process-Risk ZT):** Adding calibrated BATADAL ML process risk reduced unsafe sensitive writes during active cyber-attacks (`T10`) and ML outages (`T12`) from **100.0% -> 0.0%**, at an added median E2E latency of **0.21 ms** and a benign write false-gating trade-off of **4.0%** (with **0%** read-monitoring disruption!).

---

## 5.4 System Performance, Latency Breakdown, Revocation Time & Auditability

Measured over `N=250` steady-state requests per configuration (after `30` warm-up requests discarded):

| Configuration | Median E2E (ms) | p95 E2E (ms) | p99 E2E (ms) | Throughput (req/s) | JWT (ms) | Registry (ms) | ML Risk (ms) | OPA (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`B0`** | 21.82 | 31.82 | 40.29 | 41.7 | 0.20 | 2.03 | 0.00 | 6.43 |
| **`B1`** | 21.44 | 30.21 | 32.67 | 43.0 | 0.20 | 1.97 | 0.00 | 6.39 |
| **`B2-Coarse`** | 23.31 | 31.12 | 34.50 | 40.0 | 0.20 | 3.44 | 0.00 | 6.33 |
| **`B2`** | 23.41 | 30.88 | 33.09 | 40.0 | 0.20 | 3.43 | 0.00 | 6.33 |
| **`B3` (Proposed)** | **23.62** | **31.15** | **34.02** | **36.1** | 0.20 | 3.44 | 6.75 | 6.42 |

- **Total Added Latency (`B3` vs. `B0`):** **1.80 ms** median E2E overhead (and **+6.95 ms** inside the server PEP decision pipeline for `B3` vs. `B2` due to the live ML risk fetch, which `B3` amortizes E2E by reusing the fetched telemetry snapshot in the water route handler). Both remain well below interactive remote-maintenance usability thresholds.
- **Revocation Enforcement Time (`N=20` trials):** Median **329.02 ms** | p95 **348.53 ms** | Immediate first-probe block rate: **100.0%** (with live X.509 CRL regenerated on every revoke).
- **Total 6-Container Peak Memory Footprint:** **812.2 MiB** (< 1 GB RAM total across Postgres, Keycloak, OPA, ML Service, FastAPI PEP, and Nginx + React Portal).
- **Audit Completeness Rate:** **1814 / 1814** requests (**100.00%**) logged with complete user, device, resource, action, ML risk, OPA decision, reason code, policy version, and stage timings.

![Latency Breakdown](../experiments/figures/fig3_latency_stage_breakdown.png)
![Resource Overhead](../experiments/figures/fig5_resource_overhead.png)
![Revocation Enforcement Time](../experiments/figures/fig6_revocation_enforcement.png)

---

## 5.5 Hypothesis Evaluation Summary (`H1`–`H4`)

| Hypothesis | Verdict | Empirical Evidence |
| :--- | :---: | :--- |
| **H1** (Cryptographic device verification improves resistance over MAC-only & user-only baselines) | **Supported** | Device-attack acceptance dropped from `100.0%` (`B0`) and `66.7%` (`B1`, `100.0%` on `T3` MAC spoof) to **`0.0%`** in `B2`/`B3`. |
| **H2** (Resource-level OPA reduces unauthorized resource/write access vs. coarse-grained access) | **Supported** | Role/write/window attacks (`T7`–`T9`) dropped from `66.7%` (`B2-Coarse`) to **`0.0%`** (`B2`/`B3`). |
| **H3** (Validated process-anomaly signal improves suspicious-process handling vs. static ZT) | **Supported** | Unsafe writes during `T10` BATADAL attacks & `T12` ML outages dropped from `100.0%` (`B2`) to **`0.0%`** (`B3`), while preserving `100%` read-only operator visibility (`RESTRICT`) and dual-control Supervisor approval. |
| **H4** (Framework maintains acceptable legitimate acceptance & latency/resource overhead) | **Supported** | `100.0%` normal legitimate acceptance, `100.0%` benign read availability, `96.0%` benign write acceptance (`4.0%` conservative false-gating trade-off), `23.62 ms` median E2E latency (`+1.80 ms` over `B0`), and `812.2 MiB` total RAM. |
