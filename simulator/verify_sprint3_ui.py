"""
Sprint 3 End-to-End Verification Suite — React SPA Portal & UI APIs.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR / "simulator"))

from client_mtls import call_gateway, dev_cert_pair, get_keycloak_token  # noqa: E402


def main() -> int:
    base = "https://localhost:443"
    kc = "http://localhost:8080"
    print("=== Water Utility Zero Trust — Sprint 3 Portal & UI API Verification ===\n")

    tech_tok = get_keycloak_token(kc, "technician1", "Tech@1234")
    admin_tok = get_keycloak_token(kc, "admin1", "Admin@1234")

    passed = 0
    failed = 0

    def check(name: str, cond: bool, detail: str) -> None:
        nonlocal passed, failed
        if cond:
            passed += 1
        else:
            failed += 1
        print(f"[{'PASS' if cond else 'FAIL'}] {name}\n       -> {detail}")

    # 1. React SPA served at https://localhost/ even without mTLS cert (and JS bundle loads 200)
    import re
    import ssl
    import httpx
    from client_mtls import CA_CERT

    ssl_ctx = ssl.create_default_context(cafile=CA_CERT)
    with httpx.Client(verify=ssl_ctx, timeout=5.0) as client:
        r_html = client.get(f"{base}/")
        html = r_html.text
        m = re.search(r'src="(/assets/[^"]+\.js)"', html)
        js_status = client.get(f"{base}{m.group(1)}").status_code if m else 0
    check(
        "1. React SPA Index & JS Bundle Served via Nginx HTTPS (No Cert Required to Load UI)",
        r_html.status_code == 200 and "Water Utility Zero Trust OT Security Portal" in html and js_status == 200,
        f"HTML HTTP {r_html.status_code} ({len(html)} bytes) | JS bundle {m.group(1) if m else 'missing'} HTTP {js_status}",
    )

    # 2. /api/me/context WITHOUT mTLS cert reports authenticated user + unverified device clearly
    c, b = call_gateway("GET", f"{base}/api/me/context", token=tech_tok, cert=None)
    check(
        "2. /api/me/context Without Client Cert Reports User OK + Device Unverified",
        c == 200 and b["user"]["authenticated"] is True and b["device"]["presented"] is False,
        f"HTTP {c} | user={b.get('user', {}).get('username')} | device_presented={b.get('device', {}).get('presented')}",
    )

    # 3. /api/me/context WITH DEV-001 reports full verified identity + SHA-256 fingerprint
    c, b = call_gateway("GET", f"{base}/api/me/context", token=tech_tok, cert=dev_cert_pair("DEV-001"))
    check(
        "3. /api/me/context With DEV-001 Reports Verified mTLS + SHA-256 Fingerprint",
        c == 200 and b["device"]["authenticated"] is True and b["device"]["status"] == "ACTIVE" and len(b["device"]["sha256_fingerprint"] or "") == 64,
        f"HTTP {c} | device={b['device']['device_id']} | sha256={str(b['device']['sha256_fingerprint'])[:16]}...",
    )

    # 4. One-Click Admin Scenario Switcher -> attack_10 -> ML Risk becomes HIGH!
    c, b = call_gateway(
        "POST", f"{base}/api/simulator/scenario",
        token=admin_tok, cert=dev_cert_pair("DEV-002"),
        json_body={"scenario": "attack_10"},
    )
    ml_risk = b.get("data", {}).get("ml_result", {}).get("risk_level") if isinstance(b, dict) else None
    check(
        "4. One-Click Admin BATADAL Scenario Switcher (attack_10 -> HIGH)",
        c == 200 and ml_risk == "HIGH",
        f"HTTP {c} | ml_risk={ml_risk} | score={b.get('data', {}).get('ml_result', {}).get('anomaly_score') if isinstance(b, dict) else ''}",
    )

    # 5. Technician attempting Scenario Switcher is DENIED (RBAC least privilege!)
    c, b = call_gateway(
        "POST", f"{base}/api/simulator/scenario",
        token=tech_tok, cert=dev_cert_pair("DEV-001"),
        json_body={"scenario": "normal"},
    )
    reason = b.get("detail", {}).get("reason_code") if isinstance(b, dict) else b
    check(
        "5. Technician Blocked From Tampering With Simulator Scenario (RBAC)",
        c == 403 and reason == "ROLE_OR_ACTION_FORBIDDEN",
        f"HTTP {c} ({reason})",
    )

    # 6. Admin restores normal scenario -> LOW risk
    c, b = call_gateway(
        "POST", f"{base}/api/simulator/scenario",
        token=admin_tok, cert=dev_cert_pair("DEV-002"),
        json_body={"scenario": "normal"},
    )
    ml_risk = b.get("data", {}).get("ml_result", {}).get("risk_level") if isinstance(b, dict) else None
    check(
        "6. One-Click Admin Restores Normal C-Town Scenario (normal -> LOW)",
        c == 200 and ml_risk == "LOW",
        f"HTTP {c} | ml_risk={ml_risk}",
    )

    # 7. Dashboard Summary KPIs + Live 7-Tank Telemetry
    c, b = call_gateway("GET", f"{base}/api/dashboard/summary", token=tech_tok, cert=dev_cert_pair("DEV-001"))
    tanks = b.get("data", {}).get("telemetry", {}).get("tank_levels_m", {}) if isinstance(b, dict) else {}
    check(
        "7. Dashboard Summary KPIs + Live 7-Tank BATADAL Telemetry",
        c == 200 and len(tanks) == 7 and b["data"]["devices"]["total"] >= 3,
        f"HTTP {c} | devices={b['data']['devices']} | requests={b['data']['requests']} | tanks={list(tanks.keys())}",
    )

    # 8. Technician Personal Request History (/api/audit/my-logs)
    c, b = call_gateway("GET", f"{base}/api/audit/my-logs?limit=10", token=tech_tok, cert=dev_cert_pair("DEV-001"))
    check(
        "8. Technician Personal Audit Log Endpoint (/api/audit/my-logs)",
        c == 200 and b["data"]["count"] >= 1,
        f"HTTP {c} | personal_logs={b['data']['count']}",
    )

    print(f"\n=== Sprint 3 UI/API Summary: {passed} PASSED, {failed} FAILED ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
