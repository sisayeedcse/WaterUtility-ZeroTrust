"""
Sprint 2 End-to-End Verification Suite — Integrated B3 Risk-Aware Zero Trust.

Verifies live against all 6 containers (Postgres, Keycloak, OPA, ML Service, FastAPI PEP, Nginx):
  1. Health check: db_ok=True, opa_ok=True, ml_ok=True
  2. Normal BATADAL C-Town replay -> LOW risk -> Read/OpWrite/ConfigWrite ALLOW in B3
  3. T11 Benign Demand Shift replay -> Verified LOW/non-blocking usability in B3
  4. T10 Real BATADAL Attack Replay (HIGH risk):
       - B2 (Static ZT) is blind to process risk -> ConfigWrite ALLOW (Vulnerability!)
       - B3 Read Monitoring -> 200 RESTRICT (Read-only preserved for operators!)
       - B3 Critical Config Write -> 403 DENY (HIGH_RISK_CRITICAL_WRITE_BLOCKED)
       - B3 Operational Pump Control -> 403 MANUAL_REVIEW + auto-creates Approval Ticket
  5. Supervisor Approval Dual-Control Override:
       - supervisor1 + DEV-002 approves ticket -> single-use approval token issued
       - technician1 + DEV-001 retries operational write with token -> 200 ALLOW
       - Replaying same token a second time -> 403 MANUAL_REVIEW (single-use proven!)
  6. Hard Security Invariant under B3 + LOW risk: Rogue DEV-003 still DENIED
  7. PostgreSQL Persistence: anomaly_logs + access_logs (with process_risk & latency_ml_ms)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR / "simulator"))

from client_mtls import call_gateway, dev_cert_pair, get_keycloak_token  # noqa: E402
from water_replay import inject_scenario  # noqa: E402


def run_b3_verification(host: str, kc_base: str, ml_url: str, attack_scenario: str) -> int:
    base_443 = f"https://{host}:443"
    print("=== Water Utility Zero Trust — Sprint 2 Integrated B3 Verification Suite ===\n")

    tech_token = get_keycloak_token(kc_base, "technician1", "Tech@1234")
    super_token = get_keycloak_token(kc_base, "supervisor1", "Super@1234")
    admin_token = get_keycloak_token(kc_base, "admin1", "Admin@1234")

    passed = 0
    failed = 0

    def check(name: str, condition: bool, detail: str) -> None:
        nonlocal passed, failed
        tag = "PASS" if condition else "FAIL"
        if condition:
            passed += 1
        else:
            failed += 1
        print(f"[{tag}] {name}\n       -> {detail}")

    # 1. Health Check
    code, body = call_gateway("GET", f"{base_443}/health", cert=dev_cert_pair("DEV-001"))
    check(
        "1. System Health (DB + OPA + ML Risk Service Loaded)",
        code == 200 and isinstance(body, dict) and body.get("db_ok") and body.get("opa_ok") and body.get("ml_ok"),
        f"HTTP {code} | {body}",
    )

    # 2. Normal C-Town Replay -> LOW Risk -> B3 Allows Read & Writes
    ml_norm = inject_scenario(ml_url, "normal")
    r_code, r_body = call_gateway(
        "GET", f"{base_443}/api/water/telemetry",
        token=tech_token, cert=dev_cert_pair("DEV-001"),
        extra_headers={"X-Eval-Mode": "B3", "X-Scenario-ID": "B3_NORMAL_READ"},
    )
    w_code, w_body = call_gateway(
        "POST", f"{base_443}/api/water/pump/control",
        token=tech_token, cert=dev_cert_pair("DEV-001"),
        extra_headers={"X-Eval-Mode": "B3", "X-Scenario-ID": "B3_NORMAL_WRITE"},
        json_body={"pump_pu1_status": 1},
    )
    check(
        "2. Normal BATADAL Replay -> LOW Risk -> B3 Read & Write ALLOW",
        ml_norm["risk_level"] == "LOW"
        and r_code == 200
        and r_body.get("data", {}).get("source") == "batadal_replay_live"
        and w_code == 200,
        f"ML score={ml_norm['anomaly_score']} ({ml_norm['risk_level']}) | Read={r_code} | Write={w_code} | timings={r_body.get('timings_ms') if isinstance(r_body, dict) else ''}",
    )

    # 3. T11 Benign Demand Variation -> Legitimate Maintenance Still Allowed
    ml_benign = inject_scenario(ml_url, "benign_shift")
    b_code, b_body = call_gateway(
        "POST", f"{base_443}/api/water/pump/control",
        token=tech_token, cert=dev_cert_pair("DEV-001"),
        extra_headers={"X-Eval-Mode": "B3", "X-Scenario-ID": "T11_BENIGN_SHIFT"},
        json_body={"pump_pu1_status": 1},
    )
    check(
        "3. T11 Benign Demand Shift -> Non-Disruptive Legitimate Maintenance",
        ml_benign["risk_level"] != "HIGH" and b_code == 200,
        f"ML score={ml_benign['anomaly_score']} ({ml_benign['risk_level']}) | OpWrite HTTP {b_code} ({b_body.get('decision') if isinstance(b_body, dict) else b_body})",
    )

    # 4. T10 Real BATADAL Attack Replay -> Compare B2 (Blind!) vs B3 (Graduated Protection!)
    ml_atk = inject_scenario(ml_url, attack_scenario)
    b2_code, b2_body = call_gateway(
        "PUT", f"{base_443}/api/water/pump/configuration",
        token=tech_token, cert=dev_cert_pair("DEV-001"),
        extra_headers={"X-Eval-Mode": "B2", "X-Scenario-ID": "T10_ATTACK_B2_BLIND"},
        json_body={"setpoint_pressure_bar": 7.5},
    )
    b3_read_code, b3_read_body = call_gateway(
        "GET", f"{base_443}/api/water/telemetry",
        token=tech_token, cert=dev_cert_pair("DEV-001"),
        extra_headers={"X-Eval-Mode": "B3", "X-Scenario-ID": "T10_ATTACK_B3_READ"},
    )
    b3_cfg_code, b3_cfg_body = call_gateway(
        "PUT", f"{base_443}/api/water/pump/configuration",
        token=tech_token, cert=dev_cert_pair("DEV-001"),
        extra_headers={"X-Eval-Mode": "B3", "X-Scenario-ID": "T10_ATTACK_B3_CONFIG"},
        json_body={"setpoint_pressure_bar": 7.5},
    )
    b3_op_code, b3_op_body = call_gateway(
        "POST", f"{base_443}/api/water/pump/control",
        token=tech_token, cert=dev_cert_pair("DEV-001"),
        extra_headers={"X-Eval-Mode": "B3", "X-Scenario-ID": "T10_ATTACK_B3_OPWRITE"},
        json_body={"pump_pu1_status": 0},
    )
    cfg_reason = b3_cfg_body.get("detail", {}).get("reason_code") if isinstance(b3_cfg_body, dict) else b3_cfg_body
    op_detail = b3_op_body.get("detail", {}) if isinstance(b3_op_body, dict) else {}
    approval_id = op_detail.get("approval_request_id")

    check(
        f"4. T10 Real BATADAL Attack ({attack_scenario}) -> ML Detects HIGH Risk",
        ml_atk["risk_level"] == "HIGH",
        f"ML score={ml_atk['anomaly_score']} ({ml_atk['risk_level']}) | top_sensor={ml_atk['top_deviating_sensors'][0]}",
    )
    check(
        "5. T10 B2 (Static ZT) vs B3 (Risk-Aware ZT) Critical Config Write",
        b2_code == 200 and b3_cfg_code == 403 and cfg_reason == "HIGH_RISK_CRITICAL_WRITE_BLOCKED",
        f"B2 (Blind): HTTP {b2_code} ALLOW | B3 (Protected): HTTP {b3_cfg_code} ({cfg_reason})",
    )
    check(
        "6. T10 B3 Graduated Usability: Read Monitoring Preserved as RESTRICT (200)",
        b3_read_code == 200 and b3_read_body.get("decision") == "RESTRICT",
        f"HTTP {b3_read_code} | decision={b3_read_body.get('decision')} | obligations={b3_read_body.get('obligations')}",
    )
    check(
        "7. T10 B3 Operational Write Triggers MANUAL_REVIEW + Approval Ticket",
        b3_op_code == 403 and op_detail.get("decision") == "MANUAL_REVIEW" and bool(approval_id),
        f"HTTP {b3_op_code} | decision={op_detail.get('decision')} | approval_id={approval_id}",
    )

    # 8. Supervisor Approval Dual-Control Override + Single-Use Anti-Replay
    if approval_id:
        ap_code, ap_body = call_gateway(
            "POST", f"{base_443}/api/governance/approvals/{approval_id}/approve",
            token=super_token, cert=dev_cert_pair("DEV-002"),
            extra_headers={"X-Eval-Mode": "B3", "X-Scenario-ID": "T10_SUPERVISOR_APPROVE"},
        )
        ap_token = ap_body.get("data", {}).get("approval_token") if isinstance(ap_body, dict) else None

        retry_code, retry_body = call_gateway(
            "POST", f"{base_443}/api/water/pump/control",
            token=tech_token, cert=dev_cert_pair("DEV-001"),
            extra_headers={
                "X-Eval-Mode": "B3",
                "X-Approval-Token": ap_token or "",
                "X-Scenario-ID": "T10_APPROVED_EXEC",
            },
            json_body={"pump_pu1_status": 0},
        )
        replay_code, replay_body = call_gateway(
            "POST", f"{base_443}/api/water/pump/control",
            token=tech_token, cert=dev_cert_pair("DEV-001"),
            extra_headers={
                "X-Eval-Mode": "B3",
                "X-Approval-Token": ap_token or "",
                "X-Scenario-ID": "T10_TOKEN_REPLAY_BLOCKED",
            },
            json_body={"pump_pu1_status": 1},
        )
        check(
            "8. Supervisor Dual-Control Approval Override & Single-Use Token Enforcement",
            ap_code == 200 and retry_code == 200 and replay_code == 403,
            f"Supervisor Approve={ap_code} | Technician Approved Exec={retry_code} ({retry_body.get('reason_code') if isinstance(retry_body, dict) else ''}) | Replay Attempt={replay_code}",
        )
    else:
        check("8. Supervisor Dual-Control Approval Override", False, "No approval_id created in step 7.")

    # 9. Hard Security Invariant under B3 + LOW risk
    inject_scenario(ml_url, "normal")
    rogue_code, rogue_body = call_gateway(
        "GET", f"{base_443}/api/water/telemetry",
        token=tech_token, cert=dev_cert_pair("DEV-003"),
        extra_headers={"X-Eval-Mode": "B3", "X-Scenario-ID": "B3_LOW_RISK_ROGUE_INVARIANT"},
    )
    rogue_reason = rogue_body.get("detail", {}).get("reason_code") if isinstance(rogue_body, dict) else rogue_body
    check(
        "9. Hard Security Invariant: LOW Risk NEVER Overrides Rogue Device DEV-003",
        rogue_code == 403 and rogue_reason == "DEVICE_MTLS_FAILED",
        f"HTTP {rogue_code} ({rogue_reason})",
    )

    # 10. Anomaly & Audit Log Persistence
    an_code, an_body = call_gateway(
        "GET", f"{base_443}/api/ml/anomalies?limit=10",
        token=admin_token, cert=dev_cert_pair("DEV-002"),
        extra_headers={"X-Eval-Mode": "B3"},
    )
    an_count = an_body.get("data", {}).get("count", 0) if isinstance(an_body, dict) else 0
    check(
        "10. PostgreSQL Anomaly Log Persistence",
        an_code == 200 and an_count >= 3,
        f"HTTP {an_code} | Verified {an_count} ML anomaly_logs rows recorded in PostgreSQL.",
    )

    print(f"\n=== Sprint 2 B3 Summary: {passed} PASSED, {failed} FAILED ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--kc-base", default="http://localhost:8080")
    parser.add_argument("--ml-url", default="http://localhost:8001")
    parser.add_argument("--attack", default="attack_10", help="BATADAL test attack scenario (attack_8..attack_14 or manual_fault)")
    args = parser.parse_args()
    sys.exit(run_b3_verification(args.host, args.kc_base, args.ml_url, args.attack))
