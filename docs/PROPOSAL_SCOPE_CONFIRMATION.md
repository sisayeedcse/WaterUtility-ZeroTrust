# Thesis Proposal & Scope Confirmation Sheet (For Supervisor Sign-Off)

## 1. Proposed Title (Clarified)
**A Device-Aware and Process-Risk-Aware Zero Trust Access Control Framework for Secure Remote Maintenance in Water Utility OT Networks**

*(Note: Clarifies "Behaviour-Based" as **Process-Risk / Process-Behaviour-Aware** so examiners do not mistake SCADA physical telemetry anomaly detection for User/Entity Behaviour Analytics [UEBA].)*

## 2. Research Aim
To design, implement, and experimentally evaluate a lightweight, device-aware and process-risk-aware Zero Trust framework for controlling remote maintenance access to selected resources in a simulated Water Utility Operational Technology (OT) environment, quantifying security, legitimate maintenance usability, and system performance trade-offs.

## 3. Positioning Against NIST SP 1800-45 (June 2026) & Working Research Gap
- **Standards Foundation:** Aligned with **NIST SP 800-207** (Zero Trust Architecture: PDP/PEP separation), **NIST SP 800-82 Rev. 3** (OT Security), **NIST SP 1800-45 (June 2026)** (*Cybersecurity for the Water and Wastewater Sector: Build Architecture*), **RFC 5280** (X.509), **RFC 9846 (July 2026)** (TLS 1.3), and **RFC 10031 (August 2026)** (MAC in X.509).
- **Working Research Gap Statement:**
  > Although NIST SP 1800-45 (June 2026) demonstrates practical commercial architectures (On-Premise DMZ, Cloud-Based Remote Access, System-to-System Encryption) for securing water-sector OT remote access, and prior studies examine mTLS device identity and SCADA ML anomaly detection separately, systematic experimental evidence combining **cryptographic device verification**, **resource-level Zero Trust policy enforcement (OPA)**, and **calibrated ML water-process anomaly signals (BATADAL)**—while explicitly measuring **legitimate maintenance usability (false denial rate)** and **system latency/resource overhead**—remains limited under controlled, reproducible evaluations.

## 4. Research Questions & Working Hypotheses

| ID | Research Question | Corresponding Hypothesis |
| :--- | :--- | :--- |
| **RQ1** | How can cryptographic device identity be incorporated into resource-level Zero Trust remote access for a simulated water utility OT environment? | *(Design & Implementation Architecture evaluated via `T1–T6` + Revocation Enforcement Time)* |
| **RQ2** | How much does cryptographic device verification improve resistance to unauthorized-device access compared with MAC-only identification or user-only authentication? | **H1:** Cryptographic device verification reduces unauthorized-device acceptance compared to MAC-only (`B1`) and user-only (`B0`) baselines.<br>**H2:** Resource-level OPA Zero Trust (`B2`) reduces unauthorized resource/write access compared to coarse-grained device access (`B2-coarse`). |
| **RQ3** | Does process-behaviour anomaly information improve the security outcomes of device-aware Zero Trust compared with static device-aware Zero Trust? | **H3:** Integrating a calibrated ML process-anomaly risk signal (`B3`) improves handling of suspicious process scenarios (`T10`, `T12`) over static device-aware policies (`B2`). |
| **RQ4** | What trade-offs are introduced in legitimate access acceptance, decision latency, and computational overhead? | **H4:** The proposed framework maintains an acceptable legitimate-request acceptance rate under normal and benign variations (`T11`) while introducing measurable, acceptable latency and CPU/RAM overhead. |

## 5. Unified Experimental Matrix (`B0–B3` + Ablation)

| Config | Controls Enabled | Research Role |
| :--- | :--- | :--- |
| **`B0`** | Keycloak User Auth + Coarse Role Check | Traditional login baseline |
| **`B1`** | `B0` + Controlled Local-LAN Registered MAC Check | Demonstrates MAC spoofing weakness (`RQ2`, `H1`) |
| **`B2-coarse`** | `B0` + mTLS Client Cert + Private Key Proof + Device Registry (no fine-grained OPA) | Ablation isolating resource-level OPA benefit (`H2`) |
| **`B2`** | `B0` + mTLS + Device Registry + Static Resource/Action/Window OPA Policy | Static Device-Aware Zero Trust (`RQ1`, `RQ2`, `RQ3`) |
| **`B3`** | **`B2` + Calibrated BATADAL ML Process Risk + Graduated OPA Policy** | **Complete Proposed Framework (`RQ3`, `RQ4`, `H3`, `H4`)** |

## 6. Scope Boundaries & Ethical/Safety Commitments
- **In-Scope (Tier 1):** Isolated Docker simulation on local workstation; Local Root CA + X.509 + mTLS + PostgreSQL Registry + Instant Revocation; Keycloak OIDC/PKCE (3 roles); OPA Rego v1 graduated responses (`ALLOW`, `DENY`, `RESTRICT`, `STEP_UP_AUTH`, `MANUAL_REVIEW`); BATADAL zero-leakage ML pipeline (Train `dataset03`, Calibrate `dataset04`, Test `test_dataset`) + BATADAL 43-feature replay simulator; Technician & Admin/Supervisor React portal; Automated `T1–T12` × `B0–B3` benchmark & thesis evaluation.
- **Out-of-Scope / Future Work (Tier 3):** Connection to any live water utility or production PLC; enterprise HSM/TPM hardware attestation; deep-learning autoencoders or SWaT/WADI secondary dataset validation unless Tier 1 completes ahead of schedule.
- **Data Transparency:** Real BATADAL SCADA telemetry is used strictly for ML training/evaluation and live replay; synthetic user/device access requests (`T1–T12`) are explicitly documented as controlled experimental workloads, never as real utility incident logs.

---
**Supervisor Review / Approval Notes:**
- [ ] Title Approved / Revised: `_______________________________________________`
- [ ] Scope & Evaluation Matrix (`B0–B3`, `T1–T12`) Approved
- [ ] Date & Signature: `______________________________________________________`
