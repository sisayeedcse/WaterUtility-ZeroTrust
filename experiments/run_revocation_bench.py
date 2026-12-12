"""
Sprint 4 — Revocation Enforcement Time Benchmark (PDF Section 13.1).

Measures wall-clock time from Admin initiating `POST /api/devices/DEV-001/revoke`
(DB Registry update + X.509 CRL regeneration) until the first rejected `403 DEVICE_NOT_ACTIVE`
response observed by the connecting device across N=20 independent live trials.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT_DIR = Path(__file__).resolve().parents[1]
RESULTS_DIR = ROOT_DIR / "experiments" / "results"
sys.path.insert(0, str(ROOT_DIR / "simulator"))

from client_mtls import call_gateway, dev_cert_pair, get_keycloak_token  # noqa: E402
from water_replay import inject_scenario  # noqa: E402


def run_revocation_benchmark(
    host: str = "localhost",
    kc_base: str = "http://localhost:8080",
    ml_url: str = "http://localhost:8001",
    trials: int = 20,
) -> dict:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    base_443 = f"https://{host}:443"
    print(f"=== Sprint 4 Revocation Enforcement Time Benchmark (N={trials} trials) ===\n")

    tech_tok = get_keycloak_token(kc_base, "technician1", "Tech@1234")
    admin_tok = get_keycloak_token(kc_base, "admin1", "Admin@1234")
    inject_scenario(ml_url, "normal")

    rows: list[dict] = []
    try:
        for i in range(1, trials + 1):
            # 1. Ensure DEV-001 is ACTIVE and verify access works
            call_gateway(
                "POST", f"{base_443}/api/devices/DEV-001/reactivate",
                token=admin_tok, cert=dev_cert_pair("DEV-002"),
                extra_headers={"X-Eval-Mode": "B2"},
            )
            pre_c, _ = call_gateway(
                "GET", f"{base_443}/api/water/pump/status",
                token=tech_tok, cert=dev_cert_pair("DEV-001"),
                extra_headers={"X-Eval-Mode": "B3", "X-Scenario-ID": "REV_BENCH_PRE"},
            )
            if pre_c != 200:
                inject_scenario(ml_url, "normal")

            # 2. Measure Admin Revoke API + immediate client probe until first 403 DEVICE_NOT_ACTIVE
            t_start = time.perf_counter()
            rev_c, rev_b = call_gateway(
                "POST", f"{base_443}/api/devices/DEV-001/revoke",
                token=admin_tok, cert=dev_cert_pair("DEV-002"),
                extra_headers={"X-Eval-Mode": "B3", "X-Scenario-ID": "REV_BENCH_ADMIN"},
            )
            t_after_revoke_api = time.perf_counter()

            probes = 0
            enforced = False
            while probes < 10:
                probes += 1
                c, b = call_gateway(
                    "GET", f"{base_443}/api/water/pump/status",
                    token=tech_tok, cert=dev_cert_pair("DEV-001"),
                    extra_headers={"X-Eval-Mode": "B3", "X-Scenario-ID": "REV_BENCH_PROBE"},
                )
                reason = b.get("detail", {}).get("reason_code") if isinstance(b, dict) else ""
                if c == 403 and reason == "DEVICE_NOT_ACTIVE":
                    enforced = True
                    break
            t_enforced = time.perf_counter()

            revoke_api_ms = round((t_after_revoke_api - t_start) * 1000.0, 3)
            enforcement_total_ms = round((t_enforced - t_start) * 1000.0, 3)
            post_commit_probe_ms = round((t_enforced - t_after_revoke_api) * 1000.0, 3)
            crl_updated = bool(rev_b.get("data", {}).get("crl_updated")) if isinstance(rev_b, dict) else False

            rows.append(
                {
                    "trial": i,
                    "enforced": int(enforced),
                    "probes_until_deny": probes,
                    "crl_updated": int(crl_updated),
                    "revoke_api_ms": revoke_api_ms,
                    "post_commit_probe_ms": post_commit_probe_ms,
                    "total_enforcement_ms": enforcement_total_ms,
                }
            )
            print(
                f"  [trial {i:02d}/{trials}] enforced={enforced} | probes={probes} | "
                f"revoke_api={revoke_api_ms:6.2f} ms | total_enforcement={enforcement_total_ms:6.2f} ms | CRL={crl_updated}"
            )
    finally:
        # Leave DEV-001 ACTIVE for normal demos
        call_gateway(
            "POST", f"{base_443}/api/devices/DEV-001/reactivate",
            token=admin_tok, cert=dev_cert_pair("DEV-002"),
            extra_headers={"X-Eval-Mode": "B2"},
        )

    tot_arr = np.array([r["total_enforcement_ms"] for r in rows], dtype=float)
    api_arr = np.array([r["revoke_api_ms"] for r in rows], dtype=float)

    raw_csv = RESULTS_DIR / "revocation_benchmark_raw.csv"
    with raw_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "trials": trials,
        "enforcement_success_rate_pct": round(100.0 * float(np.mean([r["enforced"] for r in rows])), 2),
        "first_probe_immediate_block_pct": round(100.0 * float(np.mean([r["probes_until_deny"] == 1 for r in rows])), 2),
        "revoke_api_ms": {
            "median_p50": round(float(np.percentile(api_arr, 50)), 3),
            "p95": round(float(np.percentile(api_arr, 95)), 3),
            "max": round(float(np.max(api_arr)), 3),
        },
        "total_enforcement_ms": {
            "mean": round(float(np.mean(tot_arr)), 3),
            "median_p50": round(float(np.percentile(tot_arr, 50)), 3),
            "p95": round(float(np.percentile(tot_arr, 95)), 3),
            "max": round(float(np.max(tot_arr)), 3),
        },
    }
    summary_path = RESULTS_DIR / "revocation_benchmark_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(
        f"\nRevocation Enforcement Summary: Median={summary['total_enforcement_ms']['median_p50']} ms | "
        f"p95={summary['total_enforcement_ms']['p95']} ms | Immediate 1st-probe block={summary['first_probe_immediate_block_pct']}%"
    )
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=20)
    args = parser.parse_args()
    run_revocation_benchmark(trials=args.trials)
