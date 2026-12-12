"""
Sprint 4 — Latency, Stage Breakdown, Throughput & Docker Resource Overhead Profiler.

Runs across all 5 configurations (B0, B1, B2_COARSE, B2, B3):
  - 30 warm-up requests (discarded)
  - 250 measured requests per configuration (1,250 total measured requests)
  - Captures client End-to-End wall-clock latency (including HTTPS / mTLS),
    server PEP stage timings (JWT, Registry, ML, OPA, Total), Throughput (req/s),
    and Added Latency L_added = L_proposed - L_baseline
  - Simultaneously samples `docker stats --no-stream` every 1.0s to measure
    container CPU% and Memory (MiB) across all 6 microservices.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import ssl
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
import numpy as np

ROOT_DIR = Path(__file__).resolve().parents[1]
RESULTS_DIR = ROOT_DIR / "experiments" / "results"
sys.path.insert(0, str(ROOT_DIR / "simulator"))

from client_mtls import CA_CERT, dev_cert_pair, get_keycloak_token  # noqa: E402
from water_replay import inject_scenario  # noqa: E402

CONFIGS = ["B0", "B1", "B2_COARSE", "B2", "B3"]


def _parse_mem_mib(mem_str: str) -> float:
    """Parses strings like '146.8MiB / 512MiB' or '1.05GiB / 2GiB' -> MiB float."""
    first = mem_str.split("/")[0].strip()
    m = re.match(r"([0-9.]+)\s*(B|KiB|MiB|GiB|kB|MB|GB)", first)
    if not m:
        return 0.0
    val = float(m.group(1))
    unit = m.group(2)
    if unit in {"GiB", "GB"}:
        return val * 1024.0
    if unit in {"KiB", "kB"}:
        return val / 1024.0
    if unit == "B":
        return val / (1024.0 * 1024.0)
    return val


def _parse_cpu_pct(cpu_str: str) -> float:
    try:
        return float(cpu_str.replace("%", "").strip())
    except ValueError:
        return 0.0


def _sample_docker_stats(stop_event: threading.Event, records: list[dict], current_phase: list[str]) -> None:
    while not stop_event.is_set():
        try:
            out = subprocess.run(
                ["docker", "stats", "--no-stream", "--format", "{{.Name}},{{.CPUPerc}},{{.MemUsage}}"],
                capture_output=True, text=True, timeout=5,
            )
            ts = datetime.now(timezone.utc).isoformat()
            for line in out.stdout.strip().splitlines():
                parts = line.split(",")
                if len(parts) == 3 and parts[0].startswith("wuzt-"):
                    records.append(
                        {
                            "timestamp": ts,
                            "phase": current_phase[0],
                            "container": parts[0],
                            "cpu_pct": _parse_cpu_pct(parts[1]),
                            "mem_mib": round(_parse_mem_mib(parts[2]), 2),
                        }
                    )
        except Exception:
            pass
        stop_event.wait(1.0)


def run_latency_benchmark(
    host: str = "localhost",
    kc_base: str = "http://localhost:8080",
    ml_url: str = "http://localhost:8001",
    warmup: int = 30,
    measured: int = 250,
) -> dict:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    base_443 = f"https://{host}:443"
    print(f"=== Sprint 4 Latency, Throughput & Resource Overhead Benchmark (warmup={warmup}, N={measured}/config) ===\n")

    tech_tok = get_keycloak_token(kc_base, "technician1", "Tech@1234")
    inject_scenario(ml_url, "normal")

    # Background container CPU/RAM sampler
    stop_evt = threading.Event()
    stat_records: list[dict] = []
    phase_ref = ["idle"]
    sampler = threading.Thread(target=_sample_docker_stats, args=(stop_evt, stat_records, phase_ref), daemon=True)
    sampler.start()

    raw_rows: list[dict] = []
    summary_configs: dict[str, dict] = {}

    try:
        for cfg in CONFIGS:
            phase_ref[0] = cfg
            inject_scenario(ml_url, "normal")

            ssl_ctx = ssl.create_default_context(cafile=CA_CERT)
            if cfg in {"B2_COARSE", "B2", "B3"}:
                c_path, k_path = dev_cert_pair("DEV-001")
                ssl_ctx.load_cert_chain(certfile=c_path, keyfile=k_path)

            base_headers = {
                "Authorization": f"Bearer {tech_tok}",
                "X-Eval-Mode": cfg,
                "X-Scenario-ID": f"LAT_BENCH_{cfg}",
                "X-Simulated-Client-MAC": "A4:B1:C1:22:33:44",
            }

            with httpx.Client(verify=ssl_ctx, timeout=5.0) as client:
                # Warm-up (discarded)
                for _ in range(warmup):
                    client.get(f"{base_443}/api/water/pump/status", headers={**base_headers, "X-Request-ID": str(uuid.uuid4())})

                # Measured run (refresh normal telemetry mid-way so B3 stays strictly fresh < 30s!)
                e2e_list, tot_list, jwt_list, reg_list, ml_list, opa_list = [], [], [], [], [], []
                t_wall_start = time.perf_counter()
                for i in range(1, measured + 1):
                    if cfg == "B3" and i % 100 == 0:
                        inject_scenario(ml_url, "normal")
                    req_id = str(uuid.uuid4())
                    t0 = time.perf_counter()
                    resp = client.get(f"{base_443}/api/water/pump/status", headers={**base_headers, "X-Request-ID": req_id})
                    e2e_ms = (time.perf_counter() - t0) * 1000.0
                    body = resp.json()
                    tm = body.get("timings_ms", {})

                    e2e_list.append(e2e_ms)
                    tot_list.append(float(tm.get("total_ms", 0.0)))
                    jwt_list.append(float(tm.get("jwt_ms", 0.0)))
                    reg_list.append(float(tm.get("registry_ms", 0.0)))
                    ml_list.append(float(tm.get("ml_ms", 0.0)))
                    opa_list.append(float(tm.get("opa_ms", 0.0)))

                    raw_rows.append(
                        {
                            "config": cfg,
                            "trial": i,
                            "http_status": resp.status_code,
                            "e2e_ms": round(e2e_ms, 3),
                            "pep_total_ms": tm.get("total_ms"),
                            "jwt_ms": tm.get("jwt_ms"),
                            "registry_ms": tm.get("registry_ms"),
                            "ml_ms": tm.get("ml_ms"),
                            "opa_ms": tm.get("opa_ms"),
                        }
                    )
                t_wall_elapsed = time.perf_counter() - t_wall_start
                throughput = measured / max(t_wall_elapsed, 1e-6)

            def stats(arr: list[float]) -> dict:
                a = np.array(arr, dtype=float)
                return {
                    "mean": round(float(np.mean(a)), 3),
                    "median_p50": round(float(np.percentile(a, 50)), 3),
                    "p95": round(float(np.percentile(a, 95)), 3),
                    "p99": round(float(np.percentile(a, 99)), 3),
                }

            summary_configs[cfg] = {
                "measured_requests": measured,
                "throughput_rps": round(throughput, 2),
                "e2e_ms": stats(e2e_list),
                "pep_total_ms": stats(tot_list),
                "stages_median_ms": {
                    "jwt_ms": round(float(np.median(jwt_list)), 3),
                    "registry_ms": round(float(np.median(reg_list)), 3),
                    "ml_ms": round(float(np.median(ml_list)), 3),
                    "opa_ms": round(float(np.median(opa_list)), 3),
                },
            }
            print(
                f"  [{cfg:9s}] E2E p50={summary_configs[cfg]['e2e_ms']['median_p50']:6.2f} ms | "
                f"p95={summary_configs[cfg]['e2e_ms']['p95']:6.2f} ms | "
                f"PEP p50={summary_configs[cfg]['pep_total_ms']['median_p50']:6.2f} ms | "
                f"Throughput={throughput:6.1f} req/s"
            )
    finally:
        stop_evt.set()
        sampler.join(timeout=3.0)

    # Compute formal Added Latency L_added = L_proposed - L_baseline (PDF Section 13.6)
    b0_p50 = summary_configs["B0"]["e2e_ms"]["median_p50"]
    b1_p50 = summary_configs["B1"]["e2e_ms"]["median_p50"]
    b2_p50 = summary_configs["B2"]["e2e_ms"]["median_p50"]
    b3_p50 = summary_configs["B3"]["e2e_ms"]["median_p50"]

    added_latency = {
        "B2_minus_B1_cryptographic_device_overhead_ms": round(b2_p50 - b1_p50, 3),
        "B3_minus_B2_ml_risk_integration_overhead_ms": round(b3_p50 - b2_p50, 3),
        "B3_minus_B0_total_framework_overhead_ms": round(b3_p50 - b0_p50, 3),
    }

    # Aggregate Docker resource stats per container
    container_stats: dict[str, dict] = {}
    if stat_records:
        by_c: dict[str, list[dict]] = {}
        for r in stat_records:
            by_c.setdefault(r["container"], []).append(r)
        for cname, items in sorted(by_c.items()):
            cpus = [x["cpu_pct"] for x in items]
            mems = [x["mem_mib"] for x in items]
            container_stats[cname] = {
                "samples": len(items),
                "cpu_mean_pct": round(float(np.mean(cpus)), 2),
                "cpu_peak_pct": round(float(np.max(cpus)), 2),
                "mem_mean_mib": round(float(np.mean(mems)), 2),
                "mem_peak_mib": round(float(np.max(mems)), 2),
            }

    total_mem_peak = round(sum(v["mem_peak_mib"] for v in container_stats.values()), 2)

    # Save raw CSVs & summary JSON
    lat_csv = RESULTS_DIR / "latency_benchmark_raw.csv"
    with lat_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(raw_rows[0].keys()))
        w.writeheader()
        w.writerows(raw_rows)

    res_csv = RESULTS_DIR / "docker_resources_raw.csv"
    if stat_records:
        with res_csv.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(stat_records[0].keys()))
            w.writeheader()
            w.writerows(stat_records)

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "warmup_requests": warmup,
        "measured_requests_per_config": measured,
        "configs": summary_configs,
        "added_latency_e2e_median_ms": added_latency,
        "container_resources": container_stats,
        "total_stack_peak_mem_mib": total_mem_peak,
    }
    summary_path = RESULTS_DIR / "latency_and_resources_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("\nAdded Latency (Median E2E):", added_latency)
    print(f"Total 6-Container Peak Memory: {total_mem_peak} MiB")
    print(f"Saved latency & resource summary -> {summary_path}")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--warmup", type=int, default=30)
    parser.add_argument("--measured", type=int, default=250)
    args = parser.parse_args()
    run_latency_benchmark(warmup=args.warmup, measured=args.measured)
