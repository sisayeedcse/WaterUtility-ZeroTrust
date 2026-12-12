"""
Official BATADAL Feature Taxonomy & Verbatim Ground-Truth Attack Schedules.

Source: Official BATADAL Competition Benchmark (https://www.batadal.net/data.html,
Attacks_TrainingDataset2.png, Attacks_TestDataset.png; Taormina et al., 2018).

Note on dataset04 raw ATT_FLAG:
  In the competition release, Attacks #2 (24h) and #7 (110h) had 0 labeled hours in ATT_FLAG,
  and Attacks #1, #4, #5, #6 were only partially labeled (-999 masks unlabeled timestamps).
  Using the official post-competition attack intervals prevents mislabeling 273+ attack hours
  as normal during threshold calibration and evaluation.
"""

from __future__ import annotations

from pathlib import Path

import pandas as pd

# Exact 43 C-Town SCADA feature columns in canonical order
TANK_COLS = ["L_T1", "L_T2", "L_T3", "L_T4", "L_T5", "L_T6", "L_T7"]
PUMP_FLOW_COLS = [f"F_PU{i}" for i in range(1, 12)]
PUMP_STATUS_COLS = [f"S_PU{i}" for i in range(1, 12)]
VALVE_COLS = ["F_V2", "S_V2"]
PRESSURE_COLS = [
    "P_J280", "P_J269", "P_J300", "P_J256", "P_J289", "P_J415",
    "P_J302", "P_J306", "P_J307", "P_J317", "P_J14", "P_J422",
]

FEATURE_COLS: list[str] = [
    "L_T1", "L_T2", "L_T3", "L_T4", "L_T5", "L_T6", "L_T7",
    "F_PU1", "S_PU1", "F_PU2", "S_PU2", "F_PU3", "S_PU3",
    "F_PU4", "S_PU4", "F_PU5", "S_PU5", "F_PU6", "S_PU6",
    "F_PU7", "S_PU7", "F_PU8", "S_PU8", "F_PU9", "S_PU9",
    "F_PU10", "S_PU10", "F_PU11", "S_PU11",
    "F_V2", "S_V2",
    "P_J280", "P_J269", "P_J300", "P_J256", "P_J289", "P_J415",
    "P_J302", "P_J306", "P_J307", "P_J317", "P_J14", "P_J422",
]

CONTINUOUS_COLS: list[str] = TANK_COLS + PUMP_FLOW_COLS + ["F_V2"] + PRESSURE_COLS

# Official Attacks #1-#7 in Training Dataset 2 (BATADAL_dataset04.csv)
# Format: (attack_id, start_str, end_str, description) — inclusive hourly timestamps (dd/mm/YYYY HH)
DATASET04_ATTACKS: list[tuple[int, str, str, str]] = [
    (1, "13/09/2016 23", "16/09/2016 00", "PLC9 L_T7 threshold change + L_T7 replay (low T7)"),
    (2, "26/09/2016 11", "27/09/2016 10", "Like Attack #1 + PU10/PU11 flow/status replay"),
    (3, "09/10/2016 09", "11/10/2016 20", "L_T1 altered to PLC1 (PU1/PU2 ON -> T1 overflow)"),
    (4, "29/10/2016 19", "02/11/2016 16", "Like Attack #3 + L_T1, PU1/PU2 & outlet pressure replay"),
    (5, "26/11/2016 17", "29/11/2016 04", "PU7 speed reduced to 0.9x nominal (low T4)"),
    (6, "06/12/2016 07", "10/12/2016 04", "PU7 speed reduced to 0.7x nominal + L_T4 replay"),
    (7, "14/12/2016 15", "19/12/2016 04", "Like Attack #6 + L_T1, PU1/PU2 flow/status replay"),
]

# Official Attacks #8-#14 in Test Dataset (BATADAL_test_dataset.csv)
TEST_DATASET_ATTACKS: list[tuple[int, str, str, str]] = [
    (8, "16/01/2017 09", "19/01/2017 06", "PLC3 L_T3 threshold change + L_T3/PU4/PU5 replay (low T3)"),
    (9, "30/01/2017 08", "02/02/2017 00", "L_T2 altered to PLC3 -> V2 open -> T2 overflow + polyline"),
    (10, "09/02/2017 03", "10/02/2017 09", "Malicious activation of pump PU3"),
    (11, "12/02/2017 01", "13/02/2017 07", "Malicious activation of pump PU3 (repeat)"),
    (12, "24/02/2017 05", "28/02/2017 08", "T2 overflow + L_T2, V2, P_J14, P_J422 replay"),
    (13, "10/03/2017 14", "13/03/2017 21", "PLC5 L_T7 threshold manipulation -> PU10/PU11 cycling + replay"),
    (14, "25/03/2017 20", "27/03/2017 01", "T4 signal altered to PLC6 -> T6 overflow"),
]


def load_batadal_csv(csv_path: Path, split_name: str) -> pd.DataFrame:
    """Loads a raw BATADAL CSV, strips column whitespace, parses timestamps, and attaches exact ground truth."""
    df = pd.read_csv(csv_path)
    df.columns = [c.strip() for c in df.columns]

    missing_cols = [c for c in ["DATETIME", *FEATURE_COLS] if c not in df.columns]
    if missing_cols:
        raise ValueError(f"{csv_path.name} missing required columns: {missing_cols}")

    df["DATETIME"] = pd.to_datetime(df["DATETIME"].astype(str).str.strip(), format="%d/%m/%y %H")
    df = df.sort_values("DATETIME").reset_index(drop=True)

    for col in FEATURE_COLS:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    df["y_true"] = 0
    df["attack_id"] = 0

    schedule = []
    if split_name == "dataset04":
        schedule = DATASET04_ATTACKS
    elif split_name == "test":
        schedule = TEST_DATASET_ATTACKS

    for atk_id, start_s, end_s, _ in schedule:
        start_dt = pd.to_datetime(start_s, format="%d/%m/%Y %H")
        end_dt = pd.to_datetime(end_s, format="%d/%m/%Y %H")
        mask = (df["DATETIME"] >= start_dt) & (df["DATETIME"] <= end_dt)
        df.loc[mask, "y_true"] = 1
        df.loc[mask, "attack_id"] = atk_id

    return df
