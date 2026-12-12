"""
43-Feature BATADAL Replay Water Process Simulator.

Replays REAL chronological 43-feature C-Town SCADA windows from the official BATADAL
datasets into the live ML Risk Service (http://localhost:8001) so the live Zero Trust
framework evaluates the EXACT SAME trained model reported in Chapter 5!

Supported Scenarios:
  - normal        : Clean normal operation window from BATADAL_dataset03.csv
  - benign_shift  : Normal peak-demand variation window from BATADAL_test_dataset.csv (for T11!)
  - attack_8..14  : Real labeled cyber-attack windows from BATADAL_test_dataset.csv (for T10!)
  - manual_fault  : Injects explicit hydraulic fault (pressure drop + illegal PU3 activation)
                    on top of a real normal baseline row for live defense demonstrations.
"""

from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[1]
ML_SRC = ROOT_DIR / "ml-service" / "src"
RAW_DIR = ROOT_DIR / "ml-service" / "data" / "raw"
sys.path.insert(0, str(ML_SRC))

from batadal_ground_truth import FEATURE_COLS, TEST_DATASET_ATTACKS, load_batadal_csv  # noqa: E402


def _row_to_snapshot(row: pd.Series, scenario_tag: str) -> dict:
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scenario_tag": scenario_tag,
        "features": {c: float(row[c]) for c in FEATURE_COLS},
    }


def extract_scenario_window(scenario: str, window_len: int = 12) -> list[dict]:
    if scenario == "normal":
        df = load_batadal_csv(RAW_DIR / "BATADAL_dataset03.csv", "dataset03")
        # Calm mid-year normal segment
        seg = df.iloc[2000 : 2000 + window_len]
        return [_row_to_snapshot(r, "normal_c_town") for _, r in seg.iterrows()]

    if scenario == "benign_shift":
        df = load_batadal_csv(RAW_DIR / "BATADAL_test_dataset.csv", "test")
        # Strictly attack-free normal window with natural diurnal demand shift (rows 100..150 are y_true==0)
        normal_df = df[df["y_true"] == 0].reset_index(drop=True)
        seg = normal_df.iloc[120 : 120 + window_len]
        return [_row_to_snapshot(r, "benign_demand_shift") for _, r in seg.iterrows()]

    if scenario.startswith("attack_"):
        atk_id = int(scenario.split("_")[1])
        df = load_batadal_csv(RAW_DIR / "BATADAL_test_dataset.csv", "test")
        atk_idxs = df.index[df["attack_id"] == atk_id].tolist()
        if not atk_idxs:
            raise ValueError(f"Attack ID {atk_id} not found in BATADAL_test_dataset.csv (valid: 8..14).")
        # Take 6 pre-attack hours + attack hours into peak of attack so causal window captures the onset cleanly
        start_i = max(0, atk_idxs[0] - 4)
        end_i = min(len(df), atk_idxs[0] + max(window_len, 16))
        seg = df.iloc[start_i:end_i]
        return [_row_to_snapshot(r, f"batadal_attack_{atk_id}") for _, r in seg.iterrows()]

    if scenario == "manual_fault":
        df = load_batadal_csv(RAW_DIR / "BATADAL_dataset03.csv", "dataset03")
        seg = df.iloc[2000 : 2000 + window_len].copy()
        # Inject clear multi-sensor hydraulic anomaly in last 4 steps (illegal PU3 activation + pressure drop + tank overflow)
        seg.iloc[-4:, seg.columns.get_loc("S_PU3")] = 1.0
        seg.iloc[-4:, seg.columns.get_loc("F_PU3")] = 95.0
        seg.iloc[-4:, seg.columns.get_loc("P_J269")] = 11.5
        seg.iloc[-4:, seg.columns.get_loc("L_T2")] = 7.8
        seg.iloc[-4:, seg.columns.get_loc("P_J14")] = 55.0
        return [_row_to_snapshot(r, "manual_fault_injection") for _, r in seg.iterrows()]

    raise ValueError(
        f"Unknown scenario '{scenario}'. Use: normal, benign_shift, attack_8..attack_14, manual_fault"
    )


def inject_scenario(ml_url: str, scenario: str, stream: bool = False, interval: float = 1.5) -> dict:
    snapshots = extract_scenario_window(scenario)
    with httpx.Client(timeout=10.0) as client:
        if not stream:
            resp = client.post(
                f"{ml_url}/ingest/batch",
                json={"reset_buffer": True, "snapshots": snapshots},
            )
            resp.raise_for_status()
            return resp.json()
        else:
            client.post(f"{ml_url}/reset")
            last = {}
            for i, snap in enumerate(snapshots, 1):
                resp = client.post(f"{ml_url}/ingest", json=snap)
                resp.raise_for_status()
                last = resp.json()
                print(
                    f"[step {i:02d}/{len(snapshots)}] scenario={scenario} | "
                    f"score={last['anomaly_score']:.4f} | risk={last['risk_level']} | "
                    f"top={last['top_deviating_sensors'][0]['sensor']}"
                )
                time.sleep(interval)
            return last


def main() -> None:
    parser = argparse.ArgumentParser(description="BATADAL 43-Feature Water Process Replay Simulator")
    parser.add_argument("--ml-url", default="http://localhost:8001", help="ML Risk Service base URL")
    parser.add_argument(
        "--scenario",
        default="normal",
        help="Scenario: normal | benign_shift | attack_8..attack_14 | manual_fault",
    )
    parser.add_argument("--stream", action="store_true", help="Stream step-by-step instead of instant batch")
    parser.add_argument("--interval", type=float, default=1.5, help="Seconds between steps in --stream mode")
    args = parser.parse_args()

    result = inject_scenario(args.ml_url, args.scenario, stream=args.stream, interval=args.interval)
    print("\n=== Live ML Process-Risk State Updated ===")
    print(f"Scenario        : {result.get('scenario_tag')}")
    print(f"Anomaly Score   : {result.get('anomaly_score')}")
    print(f"Risk Level      : {result.get('risk_level')}")
    print(f"Model Version   : {result.get('model_version')}")
    print(f"Inference Time  : {result.get('inference_ms')} ms")
    print(f"Top Deviating   : {result.get('top_deviating_sensors')}")


if __name__ == "__main__":
    main()
