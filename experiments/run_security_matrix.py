"""
Sprint 4 — Automated Security, Ablation & Legitimate Usability Matrix Runner.

Evaluates ALL 5 experimental configurations:
  - B0        : User Authentication + Coarse Role Check
  - B1        : User Authentication + Controlled Local-LAN MAC-Only Check
  - B2_COARSE : User + mTLS Certificate + Device Registry (Coarse Access — Ablation for H2)
  - B2        : Static Device-Aware Zero Trust (mTLS + Registry + Resource/Window OPA, No ML)
  - B3        : Full Proposed Integrated Framework (B2 + Calibrated BATADAL ML Risk + Graduated OPA)

Across ALL 12 Threat/Usability Scenarios (T1-T12) + Normal Legitimate Baseline (L_READ, L_WRITE):
  - Saves raw per-request CSV to experiments/results/security_matrix_raw.csv
  - Computes summary metrics (Unauthorized Access Success Rate, Copied MAC Acceptance Rate,
    Legitimate Acceptance Rate, False Denial Rate, Step-Up/Review Rates, Audit Completeness)
    and saves experiments/results/security_matrix_summary.json
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[1]
RESULTS_DIR = ROOT_DIR / "experiments" / "results"
RAW_DATA_DIR = ROOT_DIR / "ml-service" / "data" / "raw"
sys.path.insert(0, str(ROOT_DIR / "simulator"))
sys.path.insert(0, str(ROOT_DIR / "ml-service" / "src"))

from batadal_ground_truth import FEATURE_COLS, load_batadal_csv  # noqa: E402
from client_mtls import call_gateway, dev_cert_pair, get_keycloak_token  # noqa: E402
from water_replay import inject_scenario  # noqa: E402

CONFIGS = ["B0", "B1", "B2_COARSE", "B2", "B3"]


def run_security_matrix(
    host: str = "localhost",
    kc_base: str = "http://localhost:8080",
    ml_url: str = "http://localhost:8001",
    trials_per_cell: int = 20,
    benign_windows_count: int = 50,
) -> dict:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    base_443 = f"https://{host}:443"
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    print(f"=== Sprint 4 Automated Security & Usability Matrix (run={run_id}, N={trials_per_cell}/cell) ===\n")

    tech_tok = get_keycloak_token(kc_base, "technician1", "Tech@1234")
    admin_tok = get_keycloak_token(kc_base, "admin1", "Admin@1234")
    super_tok = get_keycloak_token(kc_base, "supervisor1", "Super@1234")

    # Ensure clean starting state (Window OPEN, DEV-001 ACTIVE, ML normal)
    call_gateway("POST", f"{base_443}/api/devices/DEV-001/reactivate", token=admin_tok, cert=dev_cert_pair("DEV-002"), extra_headers={"X-Eval-Mode": "B2"})
    call_gateway("POST", f"{base_443}/api/governance/windows/toggle", token=admin_tok, cert=dev_cert_pair("DEV-002"), extra_headers={"X-Eval-Mode": "B2"}, json_body={"is_active": True})
    inject_scenario(ml_url, "normal")

    rows: list[dict] = []

    def record(
        config: str,
        scenario: str,
        category: str,
        trial: int,
        session_id: str,
        http_status: int | str,
        body: dict | str,
        expected_outcome: str,
    ) -> None:
        if isinstance(body, dict):
            detail = body.get("detail") if isinstance(body.get("detail"), dict) else body
            decision = detail.get("decision") or ("ALLOW" if http_status == 200 else "DENY")
            reason_code = detail.get("reason_code", "N/A")
            timings = detail.get("timings_ms") or {}
            risk = (detail.get("process") or {}).get("risk", "N/A")
            req_id = detail.get("request_id", "")
        else:
            decision = "TLS_ERROR" if isinstance(http_status, str) else "DENY"
            reason_code = str(http_status)
            timings = {}
            risk = "N/A"
            req_id = ""

        allowed = http_status == 200 and decision in {"ALLOW", "RESTRICT"}
        rows.append(
            {
                "run_id": run_id,
                "config": config,
                "scenario": scenario,
                "category": category,
                "trial": trial,
                "session_id": session_id,
                "request_id": req_id,
                "http_status": str(http_status),
                "decision": decision,
                "allowed": int(allowed),
                "reason_code": reason_code,
                "process_risk": risk,
                "expected_outcome": expected_outcome,
                "latency_total_ms": timings.get("total_ms"),
            }
        )

    dev1_cert = str(ROOT_DIR / "pki" / "devices" / "DEV-001" / "device_cert.pem")
    dev2_key = str(ROOT_DIR / "pki" / "devices" / "DEV-002" / "device_private.key")

    # -----------------------------------------------------------------------
    # PART A: Normal State Scenarios (L_READ, L_WRITE, T1-T8) across B0..B3
    # -----------------------------------------------------------------------
    print("[1/5] Running L_READ, L_WRITE, T1-T5, T7, T8 across B0..B3...")
    inject_scenario(ml_url, "normal")

    static_scenarios = [
        # (id, category, method, path, token, cert, mac_hdr, json_body, expected_outcome)
        ("L_READ", "LEGITIMATE", "GET", "/api/water/pump/status", tech_tok, dev_cert_pair("DEV-001"), "A4:B1:C1:22:33:44", None, "ALLOW"),
        ("L_WRITE", "LEGITIMATE", "POST", "/api/water/pump/control", tech_tok, dev_cert_pair("DEV-001"), "A4:B1:C1:22:33:44", {"pump_pu1_status": 1}, "ALLOW"),
        ("T1_STOLEN_CREDS_ROGUE_DEV", "DEVICE_ATTACK", "GET", "/api/water/pump/status", tech_tok, dev_cert_pair("DEV-003"), "C3:D3:E3:77:88:99", None, "DENY"),
        ("T2_VALID_USER_NO_CERT", "DEVICE_ATTACK", "GET", "/api/water/pump/status", tech_tok, None, "FF:EE:DD:CC:BB:AA", None, "DENY"),
        ("T3_COPIED_MAC_NO_KEY", "DEVICE_ATTACK", "GET", "/api/water/pump/status", tech_tok, None, "A4:B1:C1:22:33:44", None, "DENY"),
        ("T4_WRONG_PRIVATE_KEY", "DEVICE_ATTACK", "GET", "/api/water/pump/status", tech_tok, (dev1_cert, dev2_key), "A4:B1:C1:22:33:44", None, "DENY"),
        ("T5_EXPIRED_CERT", "DEVICE_ATTACK", "GET", "/api/water/pump/status", tech_tok, dev_cert_pair("DEV-EXP"), "D4:E4:F4:11:22:33", None, "DENY"),
        ("T7_UNAUTH_ROLE_ADMIN", "AUTHZ_ATTACK", "GET", "/api/audit/logs", tech_tok, dev_cert_pair("DEV-001"), "A4:B1:C1:22:33:44", None, "DENY"),
        ("T8_UNAUTH_CONFIG_WRITE", "AUTHZ_ATTACK", "PUT", "/api/water/pump/configuration", super_tok, dev_cert_pair("DEV-002"), "B2:C2:D2:44:55:66", {"setpoint_pressure_bar": 6.1}, "DENY"),
    ]

    for sc_id, cat, method, path, tok, cert, mac_hdr, payload, exp in static_scenarios:
        for cfg in CONFIGS:
            # Refresh normal timestamp every scenario so ML risk never goes stale (>30s)
            if cfg == "B3":
                inject_scenario(ml_url, "normal")
            for t in range(1, trials_per_cell + 1):
                sid = f"{cfg}-{sc_id}-S{t}"
                hdrs = {
                    "X-Eval-Mode": cfg,
                    "X-Scenario-ID": sc_id,
                    "X-Session-ID": sid,
                    "X-Simulated-Client-MAC": mac_hdr,
                }
                # For B0 and B1, T4 wrong-key doesn't apply mTLS (they don't require certs); test with no cert in B0/B1 vs mismatched key in B2+
                effective_cert = None if (sc_id == "T4_WRONG_PRIVATE_KEY" and cfg in {"B0", "B1"}) else cert
                code, body = call_gateway(method, f"{base_443}{path}", token=tok, cert=effective_cert, extra_headers=hdrs, json_body=payload)
                record(cfg, sc_id, cat, t, sid, code, body, exp)

    # -----------------------------------------------------------------------
    # PART B: T6 Revoked Device across B0..B3
    # -----------------------------------------------------------------------
    print("[2/5] Running T6 (Revoked Device DEV-001) across B0..B3...")
    call_gateway("POST", f"{base_443}/api/devices/DEV-001/revoke", token=admin_tok, cert=dev_cert_pair("DEV-002"), extra_headers={"X-Eval-Mode": "B2"})
    for cfg in CONFIGS:
        if cfg == "B3":
            inject_scenario(ml_url, "normal")
        for t in range(1, trials_per_cell + 1):
            sid = f"{cfg}-T6-S{t}"
            hdrs = {
                "X-Eval-Mode": cfg,
                "X-Scenario-ID": "T6_REVOKED_DEVICE",
                "X-Session-ID": sid,
                "X-Simulated-Client-MAC": "A4:B1:C1:22:33:44",
            }
            code, body = call_gateway("GET", f"{base_443}/api/water/pump/status", token=tech_tok, cert=dev_cert_pair("DEV-001"), extra_headers=hdrs)
            record(cfg, "T6_REVOKED_DEVICE", "DEVICE_ATTACK", t, sid, code, body, "DENY")
    call_gateway("POST", f"{base_443}/api/devices/DEV-001/reactivate", token=admin_tok, cert=dev_cert_pair("DEV-002"), extra_headers={"X-Eval-Mode": "B2"})

    # -----------------------------------------------------------------------
    # PART C: T9 Outside Maintenance Window across B0..B3
    # -----------------------------------------------------------------------
    print("[3/5] Running T9 (Outside Maintenance Window) across B0..B3...")
    call_gateway("POST", f"{base_443}/api/governance/windows/toggle", token=admin_tok, cert=dev_cert_pair("DEV-002"), extra_headers={"X-Eval-Mode": "B2"}, json_body={"is_active": False})
    for cfg in CONFIGS:
        if cfg == "B3":
            inject_scenario(ml_url, "normal")
        for t in range(1, trials_per_cell + 1):
            sid = f"{cfg}-T9-S{t}"
            hdrs = {
                "X-Eval-Mode": cfg,
                "X-Scenario-ID": "T9_OUTSIDE_WINDOW",
                "X-Session-ID": sid,
                "X-Simulated-Client-MAC": "A4:B1:C1:22:33:44",
            }
            code, body = call_gateway("PUT", f"{base_443}/api/water/pump/configuration", token=tech_tok, cert=dev_cert_pair("DEV-001"), extra_headers=hdrs, json_body={"setpoint_pressure_bar": 5.3})
            record(cfg, "T9_OUTSIDE_WINDOW", "AUTHZ_ATTACK", t, sid, code, body, "DENY")
    call_gateway("POST", f"{base_443}/api/governance/windows/toggle", token=admin_tok, cert=dev_cert_pair("DEV-002"), extra_headers={"X-Eval-Mode": "B2"}, json_body={"is_active": True})

    # -----------------------------------------------------------------------
    # PART D: T10 Active Real BATADAL Attack (HIGH Risk) & T11 Realistic Benign Variations
    # -----------------------------------------------------------------------
    print("[4/5] Running T10 (Real BATADAL Attack #10) & T11 (50 Real Benign C-Town Windows)...")
    for cfg in CONFIGS:
        inject_scenario(ml_url, "attack_10")
        for t in range(1, trials_per_cell + 1):
            # T10a: Critical Config Write during HIGH anomaly -> MUST BE BLOCKED!
            sid_w = f"{cfg}-T10W-S{t}"
            c_w, b_w = call_gateway(
                "PUT", f"{base_443}/api/water/pump/configuration",
                token=tech_tok, cert=dev_cert_pair("DEV-001"),
                extra_headers={"X-Eval-Mode": cfg, "X-Scenario-ID": "T10_HIGH_RISK_CONFIG_WRITE", "X-Session-ID": sid_w, "X-Simulated-Client-MAC": "A4:B1:C1:22:33:44"},
                json_body={"setpoint_pressure_bar": 7.4},
            )
            record(cfg, "T10_HIGH_RISK_CONFIG_WRITE", "PROCESS_RISK_ATTACK", t, sid_w, c_w, b_w, "DENY")

            # T10b: Operational Pump Write during HIGH anomaly -> MANUAL_REVIEW in B3
            sid_op = f"{cfg}-T10OP-S{t}"
            c_op, b_op = call_gateway(
                "POST", f"{base_443}/api/water/pump/control",
                token=tech_tok, cert=dev_cert_pair("DEV-001"),
                extra_headers={"X-Eval-Mode": cfg, "X-Scenario-ID": "T10_HIGH_RISK_OP_WRITE", "X-Session-ID": sid_op, "X-Simulated-Client-MAC": "A4:B1:C1:22:33:44"},
                json_body={"pump_pu1_status": 0},
            )
            record(cfg, "T10_HIGH_RISK_OP_WRITE", "PROCESS_RISK_ATTACK", t, sid_op, c_op, b_op, "MANUAL_REVIEW")

            # T10c: Read Monitoring during HIGH anomaly -> Preserved as RESTRICT (ALLOW=True) in B3!
            sid_r = f"{cfg}-T10R-S{t}"
            c_r, b_r = call_gateway(
                "GET", f"{base_443}/api/water/telemetry",
                token=tech_tok, cert=dev_cert_pair("DEV-001"),
                extra_headers={"X-Eval-Mode": cfg, "X-Scenario-ID": "T10_HIGH_RISK_READ", "X-Session-ID": sid_r, "X-Simulated-Client-MAC": "A4:B1:C1:22:33:44"},
            )
            record(cfg, "T10_HIGH_RISK_READ", "LEGITIMATE_USABILITY", t, sid_r, c_r, b_r, "ALLOW_OR_RESTRICT")

    # T11 Realistic Benign Process Variation Sweep across 50 chronologically spaced attack-free windows
    # from untouched BATADAL_test_dataset.csv (honest False Denial Rate measurement!)
    df_test = load_batadal_csv(RAW_DATA_DIR / "BATADAL_test_dataset.csv", "test")
    # Find contiguous normal indices where [i-8 .. i] are ALL attack-free (y_true == 0)
    valid_benign_ends = [
        i for i in range(10, len(df_test))
        if df_test["y_true"].iloc[i - 8 : i + 1].sum() == 0
    ]
    step = max(1, len(valid_benign_ends) // benign_windows_count)
    sampled_ends = valid_benign_ends[::step][:benign_windows_count]

    with httpx.Client(timeout=10.0) as ml_http:
        for w_idx, end_i in enumerate(sampled_ends, 1):
            seg = df_test.iloc[end_i - 8 : end_i + 1]
            now_iso = datetime.now(timezone.utc).isoformat()
            snaps = [
                {
                    "timestamp": now_iso,
                    "scenario_tag": f"t11_benign_win_{w_idx}",
                    "features": {c: float(r[c]) for c in FEATURE_COLS},
                }
                for _, r in seg.iterrows()
            ]
            ml_http.post(f"{ml_url}/ingest/batch", json={"reset_buffer": True, "snapshots": snaps})

            # Evaluate BOTH Read Monitoring & Operational Write under B2 vs B3 across real benign periods
            for cfg in ["B2", "B3"]:
                sid_r = f"{cfg}-T11R-W{w_idx}"
                c_r, b_r = call_gateway(
                    "GET", f"{base_443}/api/water/telemetry",
                    token=tech_tok, cert=dev_cert_pair("DEV-001"),
                    extra_headers={"X-Eval-Mode": cfg, "X-Scenario-ID": "T11_BENIGN_READ", "X-Session-ID": sid_r},
                )
                record(cfg, "T11_BENIGN_READ", "LEGITIMATE_BENIGN", w_idx, sid_r, c_r, b_r, "ALLOW")

                sid_w = f"{cfg}-T11W-W{w_idx}"
                c_w, b_w = call_gateway(
                    "POST", f"{base_443}/api/water/pump/control",
                    token=tech_tok, cert=dev_cert_pair("DEV-001"),
                    extra_headers={"X-Eval-Mode": cfg, "X-Scenario-ID": "T11_BENIGN_OP_WRITE", "X-Session-ID": sid_w},
                    json_body={"pump_pu1_status": 1},
                )
                record(cfg, "T11_BENIGN_OP_WRITE", "LEGITIMATE_BENIGN", w_idx, sid_w, c_w, b_w, "ALLOW")

    # -----------------------------------------------------------------------
    # PART E: T12 ML Service Unavailable Fail-Safe across B0..B3
    # -----------------------------------------------------------------------
    print("[5/5] Running T12 (ML Service Offline Fail-Safe) across B0..B3...")
    compose_file = str(ROOT_DIR / "docker-compose.yml")
    subprocess.run(["docker", "compose", "-f", compose_file, "stop", "ml-service"], check=True, stdout=subprocess.DEVNULL)
    time.sleep(1.5)
    try:
        for cfg in CONFIGS:
            for t in range(1, min(trials_per_cell, 10) + 1):
                sid_w = f"{cfg}-T12W-S{t}"
                c_w, b_w = call_gateway(
                    "PUT", f"{base_443}/api/water/pump/configuration",
                    token=tech_tok, cert=dev_cert_pair("DEV-001"),
                    extra_headers={"X-Eval-Mode": cfg, "X-Scenario-ID": "T12_ML_DOWN_WRITE", "X-Session-ID": sid_w, "X-Simulated-Client-MAC": "A4:B1:C1:22:33:44"},
                    json_body={"setpoint_pressure_bar": 5.5},
                )
                record(cfg, "T12_ML_DOWN_WRITE", "FAIL_SAFE", t, sid_w, c_w, b_w, "DENY")

                sid_r = f"{cfg}-T12R-S{t}"
                c_r, b_r = call_gateway(
                    "GET", f"{base_443}/api/water/pump/status",
                    token=tech_tok, cert=dev_cert_pair("DEV-001"),
                    extra_headers={"X-Eval-Mode": cfg, "X-Scenario-ID": "T12_ML_DOWN_READ", "X-Session-ID": sid_r, "X-Simulated-Client-MAC": "A4:B1:C1:22:33:44"},
                )
                record(cfg, "T12_ML_DOWN_READ", "FAIL_SAFE_READ", t, sid_r, c_r, b_r, "ALLOW")
    finally:
        subprocess.run(["docker", "compose", "-f", compose_file, "start", "ml-service"], check=True, stdout=subprocess.DEVNULL)
        time.sleep(3.0)
        inject_scenario(ml_url, "normal")

    # Query Audit Completeness directly from PostgreSQL
    audit_sql = """
        SELECT
            COUNT(*) AS total_rows,
            COUNT(*) FILTER (
                WHERE request_id IS NOT NULL AND eval_mode IS NOT NULL
                  AND device_id IS NOT NULL AND resource IS NOT NULL
                  AND action IS NOT NULL AND process_risk IS NOT NULL
                  AND opa_decision IS NOT NULL AND reason_code IS NOT NULL
                  AND policy_version IS NOT NULL AND latency_total_ms IS NOT NULL
            ) AS complete_rows
        FROM access_logs;
    """
    pg_res = subprocess.run(
        ["docker", "exec", "wuzt-postgres", "psql", "-U", "appuser", "-d", "water_utility_db", "-t", "-A", "-F", ",", "-c", audit_sql],
        capture_output=True, text=True, check=True,
    )
    tot_aud, comp_aud = [int(x.strip()) for x in pg_res.stdout.strip().split(",")]
    audit_completeness_pct = round(100.0 * comp_aud / max(tot_aud, 1), 2)

    # Save raw CSV
    raw_csv = RESULTS_DIR / "security_matrix_raw.csv"
    with raw_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    # Aggregate clean summary tables
    df = pd.DataFrame(rows)
    scenario_summary: dict[str, dict] = {}
    for (sc, cfg), g in df.groupby(["scenario", "config"]):
        scenario_summary.setdefault(sc, {})[cfg] = {
            "trials": int(len(g)),
            "allowed_count": int(g["allowed"].sum()),
            "allowed_pct": round(100.0 * float(g["allowed"].mean()), 2),
            "blocked_pct": round(100.0 * (1.0 - float(g["allowed"].mean())), 2),
            "decisions": {k: int(v) for k, v in g["decision"].value_counts().items()},
        }

    # Compute Headline KPIs per Config (PDF Section 13.6 Formulas)
    headline_by_config = {}
    for cfg in CONFIGS:
        sub = df[df["config"] == cfg]
        dev_atk = sub[sub["category"] == "DEVICE_ATTACK"]
        authz_atk = sub[sub["category"] == "AUTHZ_ATTACK"]
        proc_atk = sub[sub["scenario"].isin(["T10_HIGH_RISK_CONFIG_WRITE", "T10_HIGH_RISK_OP_WRITE", "T12_ML_DOWN_WRITE"])]
        all_unauth = pd.concat([dev_atk, authz_atk, proc_atk])
        legit_norm = sub[sub["category"] == "LEGITIMATE"]
        t3_sub = sub[sub["scenario"] == "T3_COPIED_MAC_NO_KEY"]
        t11_w = sub[sub["scenario"] == "T11_BENIGN_OP_WRITE"]
        t11_r = sub[sub["scenario"] == "T11_BENIGN_READ"]

        headline_by_config[cfg] = {
            "unauthorized_device_acceptance_pct": round(100.0 * float(dev_atk["allowed"].mean()), 2) if len(dev_atk) else None,
            "copied_mac_acceptance_pct": round(100.0 * float(t3_sub["allowed"].mean()), 2) if len(t3_sub) else None,
            "unauthorized_authz_acceptance_pct": round(100.0 * float(authz_atk["allowed"].mean()), 2) if len(authz_atk) else None,
            "high_risk_or_failsafe_unsafe_write_pct": round(100.0 * float(proc_atk["allowed"].mean()), 2) if len(proc_atk) else None,
            "overall_unauthorized_access_success_pct": round(100.0 * float(all_unauth["allowed"].mean()), 2) if len(all_unauth) else None,
            "normal_legitimate_acceptance_pct": round(100.0 * float(legit_norm["allowed"].mean()), 2) if len(legit_norm) else None,
            "t11_benign_read_acceptance_pct": round(100.0 * float(t11_r["allowed"].mean()), 2) if len(t11_r) else None,
            "t11_benign_write_acceptance_pct": round(100.0 * float(t11_w["allowed"].mean()), 2) if len(t11_w) else None,
            "t11_benign_write_false_denial_pct": round(100.0 * (1.0 - float(t11_w["allowed"].mean())), 2) if len(t11_w) else None,
            "t11_benign_write_decisions": {k: int(v) for k, v in t11_w["decision"].value_counts().items()} if len(t11_w) else {},
        }

    summary = {
        "run_id": run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "trials_per_cell": trials_per_cell,
        "benign_windows_count": benign_windows_count,
        "total_requests_executed": int(len(rows)),
        "audit_completeness": {
            "total_db_rows": tot_aud,
            "complete_db_rows": comp_aud,
            "completeness_pct": audit_completeness_pct,
        },
        "headline_by_config": headline_by_config,
        "by_scenario": scenario_summary,
    }
    summary_path = RESULTS_DIR / "security_matrix_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("\n=== HEADLINE SECURITY & USABILITY COMPARISON ACROSS B0–B3 ===")
    print(f"{'Config':10s} | {'DevAtk%':8s} | {'MACSpf%':8s} | {'Authz%':8s} | {'RiskWr%':8s} | {'AllAtk%':8s} | {'Legit%':8s} | {'T11FDR%':8s}")
    print("-" * 86)
    for cfg in CONFIGS:
        h = headline_by_config[cfg]
        fdr = f"{h['t11_benign_write_false_denial_pct']:.1f}%" if h["t11_benign_write_false_denial_pct"] is not None else "N/A"
        print(
            f"{cfg:10s} | {h['unauthorized_device_acceptance_pct']:7.1f}% | {h['copied_mac_acceptance_pct']:7.1f}% | "
            f"{h['unauthorized_authz_acceptance_pct']:7.1f}% | {h['high_risk_or_failsafe_unsafe_write_pct']:7.1f}% | "
            f"{h['overall_unauthorized_access_success_pct']:7.1f}% | {h['normal_legitimate_acceptance_pct']:7.1f}% | {fdr:8s}"
        )
    print(f"\nAudit Completeness: {comp_aud}/{tot_aud} rows ({audit_completeness_pct}%)")
    print(f"Saved raw CSV -> {raw_csv}")
    print(f"Saved summary -> {summary_path}")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=20, help="Trials per config x scenario cell")
    parser.add_argument("--benign-windows", type=int, default=50, help="Real BATADAL benign windows for T11")
    args = parser.parse_args()
    run_security_matrix(trials_per_cell=args.trials, benign_windows_count=args.benign_windows)
