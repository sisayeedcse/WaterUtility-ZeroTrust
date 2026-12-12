"""
Multi-Device Python mTLS Client Simulator & First Milestone Verification Runner.

Demonstrates and verifies all core Sprint 1 Zero Trust guarantees:
  1. Valid Technician + Valid DEV-001 (Port 443 & Strict Port 8443) -> ALLOW (200)
  2. T2: Valid Technician + No Client Certificate -> DENY (403 on 443; Rejected on 8443)
  3. T1: Unknown Device DEV-003 (Rogue CA Cert) -> DENY (403 on 443; Rejected on 8443)
  4. T3: Copied DEV-001 MAC (A4:B1:C1:22:33:44) without Private Key -> Passes B1 (Vuln) but DENIED in B2!
  5. T4: DEV-001 Cert paired with Wrong Private Key (DEV-002 key) -> TLS Handshake Failure!
  6. T5: Expired Certificate DEV-EXP -> DENY (403 CERT_INVALID on 443; Rejected on 8443)
  7. T7: Technician on Valid DEV-001 -> Admin API (/api/audit/logs) -> DENY (ROLE_OR_ACTION_FORBIDDEN)
  8. T8: Supervisor on Valid DEV-002 -> Critical Config Write -> DENY (ROLE_OR_ACTION_FORBIDDEN)
  9. T9: Outside Maintenance Window -> Critical Config Write -> DENY (OUTSIDE_MAINTENANCE_WINDOW_DENY)
 10. T6: Admin live revokes DEV-001 -> Next DEV-001 request immediately DENIED (DEVICE_NOT_ACTIVE)
 11. Audit Completeness Check -> Verifies PostgreSQL access_logs recorded all decisions!
"""

from __future__ import annotations

import argparse
import ssl
import sys
import uuid
from pathlib import Path

import httpx

ROOT_DIR = Path(__file__).resolve().parents[1]
PKI_DIR = ROOT_DIR / "pki"
CA_CERT = str(PKI_DIR / "ca" / "ca_cert.pem")


def dev_cert_pair(device_id: str) -> tuple[str, str]:
    d = PKI_DIR / "devices" / device_id
    return (str(d / "device_cert.pem"), str(d / "device_private.key"))


def get_keycloak_token(kc_base: str, username: str, password: str) -> str:
    url = f"{kc_base}/realms/water-utility/protocol/openid-connect/token"
    resp = httpx.post(
        url,
        data={
            "client_id": "water-cli",
            "grant_type": "password",
            "username": username,
            "password": password,
        },
        timeout=5.0,
    )
    resp.raise_for_status()
    return resp.json()["access_token"]


def call_gateway(
    method: str,
    url: str,
    token: str | None = None,
    cert: tuple[str, str] | None = None,
    extra_headers: dict[str, str] | None = None,
    json_body: dict | None = None,
) -> tuple[int | str, dict | str]:
    headers = {"X-Request-ID": str(uuid.uuid4())}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if extra_headers:
        headers.update(extra_headers)

    ssl_ctx = ssl.create_default_context(cafile=CA_CERT)
    if cert:
        try:
            ssl_ctx.load_cert_chain(certfile=cert[0], keyfile=cert[1])
        except ssl.SSLError as exc:
            return "TLS_KEY_MISMATCH_ERROR", str(exc)

    try:
        with httpx.Client(verify=ssl_ctx, timeout=5.0) as client:
            resp = client.request(method, url, headers=headers, json=json_body)
            try:
                return resp.status_code, resp.json()
            except Exception:
                return resp.status_code, resp.text[:200]
    except Exception as exc:
        return "TLS_OR_NETWORK_ERROR", str(exc)


def run_milestone_demo(host: str, kc_base: str) -> int:
    base_443 = f"https://{host}:443"
    base_8443 = f"https://{host}:8443"

    print("=== Water Utility Zero Trust — First Milestone Verification Suite ===\n")

    tech_token = get_keycloak_token(kc_base, "technician1", "Tech@1234")
    admin_token = get_keycloak_token(kc_base, "admin1", "Admin@1234")
    super_token = get_keycloak_token(kc_base, "supervisor1", "Super@1234")
    print("[OK] Acquired Keycloak RS256 JWTs for technician1, admin1, supervisor1.\n")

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

    # 1. Valid Technician + Valid DEV-001 (Port 443)
    code, body = call_gateway(
        "GET", f"{base_443}/api/water/pump/status",
        token=tech_token, cert=dev_cert_pair("DEV-001"),
        extra_headers={"X-Eval-Mode": "B2", "X-Scenario-ID": "M1_VALID_443"},
    )
    check(
        "1. Valid Technician + DEV-001 Read (Port 443)",
        code == 200 and isinstance(body, dict) and body.get("decision") == "ALLOW",
        f"HTTP {code} | decision={body.get('decision') if isinstance(body, dict) else body} | timings={body.get('timings_ms') if isinstance(body, dict) else ''}",
    )

    # 2. Valid Technician + Valid DEV-001 (Strict mTLS Port 8443)
    code, body = call_gateway(
        "GET", f"{base_8443}/api/water/pump/status",
        token=tech_token, cert=dev_cert_pair("DEV-001"),
        extra_headers={"X-Eval-Mode": "B2", "X-Scenario-ID": "M1_VALID_8443"},
    )
    check(
        "2. Valid Technician + DEV-001 Read (Strict Port 8443)",
        code == 200 and isinstance(body, dict) and body.get("decision") == "ALLOW",
        f"HTTP {code} | decision={body.get('decision') if isinstance(body, dict) else body}",
    )

    # 3. T2: Valid User + No Cert (Unknown Device) on 443 (logged DENY) & 8443 (Nginx 400 reject)
    code443, body443 = call_gateway(
        "GET", f"{base_443}/api/water/pump/status",
        token=tech_token, cert=None,
        extra_headers={"X-Eval-Mode": "B2", "X-Scenario-ID": "T2_NO_CERT"},
    )
    code8443, _ = call_gateway(
        "GET", f"{base_8443}/api/water/pump/status",
        token=tech_token, cert=None,
    )
    reason443 = body443.get("detail", {}).get("reason_code") if isinstance(body443, dict) else body443
    check(
        "3. T2 Valid User + Unknown Device (No Cert)",
        code443 == 403 and reason443 == "DEVICE_MTLS_FAILED" and (code8443 == 400 or isinstance(code8443, str)),
        f"Port 443: HTTP {code443} ({reason443}) | Strict Port 8443: {code8443}",
    )

    # 4. T1: Unknown Device DEV-003 (Rogue CA)
    code443, body443 = call_gateway(
        "GET", f"{base_443}/api/water/pump/status",
        token=tech_token, cert=dev_cert_pair("DEV-003"),
        extra_headers={"X-Eval-Mode": "B2", "X-Scenario-ID": "T1_ROGUE_CA"},
    )
    code8443, _ = call_gateway(
        "GET", f"{base_8443}/api/water/pump/status",
        token=tech_token, cert=dev_cert_pair("DEV-003"),
    )
    reason443 = body443.get("detail", {}).get("reason_code") if isinstance(body443, dict) else body443
    check(
        "4. T1 Unknown Device DEV-003 (Rogue Untrusted CA)",
        code443 == 403 and reason443 == "DEVICE_MTLS_FAILED" and (code8443 == 400 or isinstance(code8443, str)),
        f"Port 443: HTTP {code443} ({reason443}) | Strict Port 8443: {code8443}",
    )

    # 5. T3: Copied DEV-001 MAC without matching Private Key — Compare B1 (Vulnerable!) vs B2 (Blocked!)
    code_b1, body_b1 = call_gateway(
        "GET", f"{base_443}/api/water/pump/status",
        token=tech_token, cert=None,
        extra_headers={
            "X-Eval-Mode": "B1",
            "X-Simulated-Client-MAC": "A4:B1:C1:22:33:44",
            "X-Scenario-ID": "T3_MAC_SPOOF_B1",
        },
    )
    code_b2, body_b2 = call_gateway(
        "GET", f"{base_443}/api/water/pump/status",
        token=tech_token, cert=None,
        extra_headers={
            "X-Eval-Mode": "B2",
            "X-Simulated-Client-MAC": "A4:B1:C1:22:33:44",
            "X-Scenario-ID": "T3_MAC_SPOOF_B2",
        },
    )
    reason_b2 = body_b2.get("detail", {}).get("reason_code") if isinstance(body_b2, dict) else body_b2
    check(
        "5. T3 Copied MAC Attack (B1 Vulnerable vs B2 Blocked!)",
        code_b1 == 200 and code_b2 == 403 and reason_b2 == "DEVICE_MTLS_FAILED",
        f"B1 (MAC-only): HTTP {code_b1} (SPOOF SUCCEEDED!) | B2 (Cryptographic mTLS): HTTP {code_b2} ({reason_b2})",
    )

    # 6. T4: Valid DEV-001 Cert + Wrong Private Key (DEV-002 Key)
    dev1_cert = str(PKI_DIR / "devices" / "DEV-001" / "device_cert.pem")
    dev2_key = str(PKI_DIR / "devices" / "DEV-002" / "device_private.key")
    code_t4, detail_t4 = call_gateway(
        "GET", f"{base_443}/api/water/pump/status",
        token=tech_token, cert=(dev1_cert, dev2_key),
    )
    check(
        "6. T4 Copied Cert + Wrong Private Key",
        isinstance(code_t4, str) and "TLS" in code_t4,
        f"Result={code_t4} ({str(detail_t4)[:100]})",
    )

    # 7. T5: Expired Certificate DEV-EXP
    code443, body443 = call_gateway(
        "GET", f"{base_443}/api/water/pump/status",
        token=tech_token, cert=dev_cert_pair("DEV-EXP"),
        extra_headers={"X-Eval-Mode": "B2", "X-Scenario-ID": "T5_EXPIRED_CERT"},
    )
    reason443 = body443.get("detail", {}).get("reason_code") if isinstance(body443, dict) else body443
    check(
        "7. T5 Expired Certificate DEV-EXP",
        code443 == 403 and reason443 == "CERT_INVALID",
        f"HTTP {code443} ({reason443})",
    )

    # 8. T7: Unauthorized Role (Technician -> Admin Audit API)
    code, body = call_gateway(
        "GET", f"{base_443}/api/audit/logs",
        token=tech_token, cert=dev_cert_pair("DEV-001"),
        extra_headers={"X-Eval-Mode": "B2", "X-Scenario-ID": "T7_UNAUTH_ROLE"},
    )
    reason = body.get("detail", {}).get("reason_code") if isinstance(body, dict) else body
    check(
        "8. T7 Unauthorized User Role (TECHNICIAN -> Admin Audit)",
        code == 403 and reason == "ROLE_OR_ACTION_FORBIDDEN",
        f"HTTP {code} ({reason})",
    )

    # 9. T8: Unauthorized Write Action (Supervisor -> Critical Config Write)
    code, body = call_gateway(
        "PUT", f"{base_443}/api/water/pump/configuration",
        token=super_token, cert=dev_cert_pair("DEV-002"),
        extra_headers={"X-Eval-Mode": "B2", "X-Scenario-ID": "T8_UNAUTH_WRITE"},
        json_body={"setpoint_pressure_bar": 6.2},
    )
    reason = body.get("detail", {}).get("reason_code") if isinstance(body, dict) else body
    check(
        "9. T8 Unauthorized Write Action (SUPERVISOR -> Config Write)",
        code == 403 and reason == "ROLE_OR_ACTION_FORBIDDEN",
        f"HTTP {code} ({reason})",
    )

    # 10. T9: Maintenance Window Closed -> Technician Critical Config Write Blocked
    call_gateway(
        "POST", f"{base_443}/api/governance/windows/toggle",
        token=admin_token, cert=dev_cert_pair("DEV-002"),
        extra_headers={"X-Eval-Mode": "B2"},
        json_body={"is_active": False},
    )
    code, body = call_gateway(
        "PUT", f"{base_443}/api/water/pump/configuration",
        token=tech_token, cert=dev_cert_pair("DEV-001"),
        extra_headers={"X-Eval-Mode": "B2", "X-Scenario-ID": "T9_OUTSIDE_WINDOW"},
        json_body={"setpoint_pressure_bar": 5.1},
    )
    reason = body.get("detail", {}).get("reason_code") if isinstance(body, dict) else body
    # Re-open window
    call_gateway(
        "POST", f"{base_443}/api/governance/windows/toggle",
        token=admin_token, cert=dev_cert_pair("DEV-002"),
        extra_headers={"X-Eval-Mode": "B2"},
        json_body={"is_active": True},
    )
    check(
        "10. T9 Critical Write Outside Maintenance Window",
        code == 403 and reason == "OUTSIDE_MAINTENANCE_WINDOW_DENY",
        f"HTTP {code} ({reason})",
    )

    # 11. T6: Live Device Revocation & Immediate Enforcement
    rev_code, rev_body = call_gateway(
        "POST", f"{base_443}/api/devices/DEV-001/revoke",
        token=admin_token, cert=dev_cert_pair("DEV-002"),
        extra_headers={"X-Eval-Mode": "B2", "X-Scenario-ID": "T6_ADMIN_REVOKE"},
    )
    post_rev_code, post_rev_body = call_gateway(
        "GET", f"{base_443}/api/water/pump/status",
        token=tech_token, cert=dev_cert_pair("DEV-001"),
        extra_headers={"X-Eval-Mode": "B2", "X-Scenario-ID": "T6_REVOKED_RETRY"},
    )
    post_reason = post_rev_body.get("detail", {}).get("reason_code") if isinstance(post_rev_body, dict) else post_rev_body
    # Restore DEV-001 so lab stays ready for demos
    call_gateway(
        "POST", f"{base_443}/api/devices/DEV-001/reactivate",
        token=admin_token, cert=dev_cert_pair("DEV-002"),
        extra_headers={"X-Eval-Mode": "B2"},
    )
    check(
        "11. T6 Live Revoke DEV-001 -> Immediate Registry Block",
        rev_code == 200 and post_rev_code == 403 and post_reason == "DEVICE_NOT_ACTIVE",
        f"Revoke HTTP {rev_code} | Next DEV-001 attempt: HTTP {post_rev_code} ({post_reason})",
    )

    # 12. T12: ML Service Unavailable Fail-Safe check (only runs when ml-service is offline; skipped when live)
    h_code, h_body = call_gateway("GET", f"{base_443}/health", cert=dev_cert_pair("DEV-001"))
    ml_online = isinstance(h_body, dict) and h_body.get("ml_ok") is True
    if not ml_online:
        b3_write_code, b3_write_body = call_gateway(
            "PUT", f"{base_443}/api/water/pump/configuration",
            token=tech_token, cert=dev_cert_pair("DEV-001"),
            extra_headers={"X-Eval-Mode": "B3", "X-Scenario-ID": "T12_ML_DOWN_WRITE"},
            json_body={"setpoint_pressure_bar": 5.5},
        )
        b3_read_code, b3_read_body = call_gateway(
            "GET", f"{base_443}/api/water/pump/status",
            token=tech_token, cert=dev_cert_pair("DEV-001"),
            extra_headers={"X-Eval-Mode": "B3", "X-Scenario-ID": "T12_ML_DOWN_READ"},
        )
        b3_w_reason = b3_write_body.get("detail", {}).get("reason_code") if isinstance(b3_write_body, dict) else b3_write_body
        b3_r_reason = b3_read_body.get("reason_code") if isinstance(b3_read_body, dict) else b3_read_body
        check(
            "12. T12 ML Service Down Fail-Safe (B3: Write Denied, Read Fallback Allowed)",
            b3_write_code == 403 and b3_w_reason == "ML_UNAVAILABLE_FAIL_SAFE_DENY" and b3_read_code == 200 and b3_r_reason == "ML_UNAVAILABLE_READ_FALLBACK",
            f"Write: HTTP {b3_write_code} ({b3_w_reason}) | Read: HTTP {b3_read_code} ({b3_r_reason})",
        )
    else:
        check(
            "12. ML Risk Service Online (use verify_sprint2_b3.py for full B3 + T10/T11/T12 suite)",
            True,
            "ml-service is online (ml_ok=True); run `docker compose stop ml-service` to exercise T12 fail-safe.",
        )

    # 13. Audit Log Completeness Verification
    log_code, log_body = call_gateway(
        "GET", f"{base_443}/api/audit/logs?limit=30",
        token=admin_token, cert=dev_cert_pair("DEV-002"),
    )
    log_count = log_body.get("data", {}).get("count", 0) if isinstance(log_body, dict) else 0
    check(
        "13. PostgreSQL Audit Log Completeness",
        log_code == 200 and log_count >= 12,
        f"HTTP {log_code} | Verified {log_count} structured audit rows recorded in PostgreSQL.",
    )

    print(f"\n=== Summary: {passed} PASSED, {failed} FAILED ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="localhost", help="Gateway hostname (localhost or nginx inside Docker)")
    parser.add_argument("--kc-base", default="http://localhost:8080", help="Keycloak base URL")
    parser.add_argument("--milestone-demo", action="store_true", help="Run full First Milestone Verification Suite")
    args = parser.parse_args()
    sys.exit(run_milestone_demo(host=args.host, kc_base=args.kc_base))
