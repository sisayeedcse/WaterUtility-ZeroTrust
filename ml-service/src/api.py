"""
Live ML Water-Process Anomaly Risk Service (FastAPI, Port 8001).

Serves the EXACT frozen Unsupervised PCA Hydraulic-Residual (SPE) + Isolation Forest
Hybrid trained on BATADAL_dataset03 and calibrated on BATADAL_dataset04.
"""

from __future__ import annotations

import json
import os
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, text

from batadal_ground_truth import FEATURE_COLS
from preprocess import WINDOW_SIZE, build_causal_features

ARTIFACTS_DIR = Path(os.getenv("ARTIFACTS_DIR", "/app/artifacts"))
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://appuser:WaterZeroTrustDB_Lab2026!@db:5432/water_utility_db",
)

engine = create_engine(DATABASE_URL, pool_pre_ping=True, pool_size=3, max_overflow=5)


class RuntimeMLState:
    def __init__(self) -> None:
        self.scaler = None
        self.pca = None
        self.iforest = None
        self.config: dict[str, Any] = {}
        self.window_size: int = WINDOW_SIZE
        self.smooth_window: int = 3
        self.telemetry_buffer: deque[dict[str, float]] = deque(maxlen=WINDOW_SIZE)
        self.spe_buffer: deque[float] = deque(maxlen=3)
        self.if_buffer: deque[float] = deque(maxlen=3)
        self.latest_result: dict[str, Any] | None = None
        self.latest_telemetry: dict[str, float] | None = None

    def load_artifacts(self) -> None:
        cfg_path = ARTIFACTS_DIR / "model_config.json"
        scaler_path = ARTIFACTS_DIR / "scaler.joblib"
        pca_path = ARTIFACTS_DIR / "pca.joblib"
        model_path = ARTIFACTS_DIR / "iforest.joblib"
        if not (cfg_path.exists() and scaler_path.exists() and pca_path.exists() and model_path.exists()):
            print(f"[ml-service] Artifacts missing in {ARTIFACTS_DIR}; waiting for training.")
            return
        self.config = json.loads(cfg_path.read_text(encoding="utf-8"))
        self.scaler = joblib.load(scaler_path)
        self.pca = joblib.load(pca_path)
        self.iforest = joblib.load(model_path)
        self.window_size = int(self.config.get("window_size", WINDOW_SIZE))
        self.smooth_window = int(self.config.get("smooth_window", 3))
        self.telemetry_buffer = deque(maxlen=self.window_size)
        self.spe_buffer = deque(maxlen=self.smooth_window)
        self.if_buffer = deque(maxlen=self.smooth_window)
        print(
            f"[ml-service] Loaded {self.config.get('model_version')} | "
            f"thresholds={self.config.get('risk_thresholds')}"
        )

    def reset_buffers(self) -> None:
        self.telemetry_buffer.clear()
        self.spe_buffer.clear()
        self.if_buffer.clear()
        self.latest_result = None
        self.latest_telemetry = None


state = RuntimeMLState()


@asynccontextmanager
async def lifespan(app: FastAPI):
    state.load_artifacts()
    yield


app = FastAPI(title="Water Utility ML Process-Risk Service", version="2.0.0", lifespan=lifespan)


class TelemetrySnapshot(BaseModel):
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    scenario_tag: str = "live"
    features: dict[str, float]


class TelemetryBatch(BaseModel):
    reset_buffer: bool = True
    snapshots: list[TelemetrySnapshot]


def _classify_risk(norm_score: float) -> str:
    th = state.config["risk_thresholds"]
    if norm_score >= float(th["high"]):
        return "HIGH"
    if norm_score >= float(th["medium"]):
        return "MEDIUM"
    return "LOW"


def _norm(val: float, p_low: float, p_high: float) -> float:
    denom = max(p_high - p_low, 1e-6)
    return float(np.clip((val - p_low) / denom, 0.0, 1.0))


def _persist_anomaly_log(result: dict[str, Any]) -> None:
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    """
                    INSERT INTO anomaly_logs
                      (telemetry_ts, anomaly_score, risk_level, model_version, scenario_tag, inference_ms)
                    VALUES
                      (:telemetry_ts, :anomaly_score, :risk_level, :model_version, :scenario_tag, :inference_ms)
                    """
                ),
                {
                    "telemetry_ts": result["telemetry_ts"],
                    "anomaly_score": result["anomaly_score"],
                    "risk_level": result["risk_level"],
                    "model_version": result["model_version"],
                    "scenario_tag": result["scenario_tag"],
                    "inference_ms": result["inference_ms"],
                },
            )
    except Exception as exc:
        print(f"[ml-service] Warning: failed to persist anomaly_log: {exc}")


def _score_snapshot(snap: TelemetrySnapshot, persist: bool = True) -> dict[str, Any]:
    if state.scaler is None or state.pca is None or state.iforest is None:
        state.load_artifacts()
        if state.scaler is None or state.pca is None or state.iforest is None:
            raise HTTPException(status_code=503, detail="ML artifacts not loaded.")

    missing = [c for c in FEATURE_COLS if c not in snap.features]
    if missing:
        raise HTTPException(status_code=422, detail=f"Missing required BATADAL features: {missing[:10]}")

    t0 = time.perf_counter()
    row = {c: float(snap.features[c]) for c in FEATURE_COLS}
    state.telemetry_buffer.append(row)
    state.latest_telemetry = row

    rows = list(state.telemetry_buffer)
    while len(rows) < state.window_size:
        rows.insert(0, rows[0])

    df_win = pd.DataFrame(rows, columns=FEATURE_COLS)
    feat_df = build_causal_features(df_win, window=state.window_size).iloc[[-1]]
    Z = state.scaler.transform(feat_df)

    pca_idx = state.config["pca_idx"]
    compact_idx = state.config["compact_idx"]

    Z_pca = Z[:, pca_idx]
    Z_pca_hat = state.pca.inverse_transform(state.pca.transform(Z_pca))
    residual_vec = np.abs(Z_pca[0] - Z_pca_hat[0])
    spe_raw = float(np.sqrt(np.mean((Z_pca - Z_pca_hat) ** 2)))
    if_raw = float(-state.iforest.decision_function(Z[:, compact_idx])[0])

    state.spe_buffer.append(spe_raw)
    state.if_buffer.append(if_raw)

    spe_smooth = float(np.mean(list(state.spe_buffer)))
    if_smooth = float(np.mean(list(state.if_buffer)))

    norm_cfg = state.config["normalization"]
    w_cfg = state.config["ensemble_weights"]
    spe_norm = _norm(spe_smooth, float(norm_cfg["pca_spe"]["p_low"]), float(norm_cfg["pca_spe"]["p_high"]))
    if_norm = _norm(if_smooth, float(norm_cfg["iforest"]["p_low"]), float(norm_cfg["iforest"]["p_high"]))
    hybrid_score = float(w_cfg["pca_spe"] * spe_norm + w_cfg["iforest"] * if_norm)
    risk_level = _classify_risk(hybrid_score)

    # Top-5 raw SCADA sensors by PCA reconstruction residual (true physics violation explainability!)
    raw_res = residual_vec[: len(FEATURE_COLS)]
    top_idx = np.argsort(raw_res)[-5:][::-1]
    top_sensors = [
        {"sensor": FEATURE_COLS[i], "value": round(row[FEATURE_COLS[i]], 3), "residual": round(float(raw_res[i]), 2)}
        for i in top_idx
    ]

    inference_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    now_iso = datetime.now(timezone.utc).isoformat()

    result = {
        "anomaly_score": round(hybrid_score, 4),
        "components": {"pca_spe_norm": round(spe_norm, 4), "iforest_norm": round(if_norm, 4)},
        "risk_level": risk_level,
        "model_version": state.config.get("model_version", "pca-iforest-batadal-v2"),
        "scenario_tag": snap.scenario_tag,
        "telemetry_ts": snap.timestamp,
        "computed_at": now_iso,
        "timestamp": now_iso,
        "inference_ms": inference_ms,
        "top_deviating_sensors": top_sensors,
        "risk_thresholds": state.config.get("risk_thresholds"),
        "latest_telemetry": {
            "L_T1": round(row["L_T1"], 3),
            "L_T2": round(row["L_T2"], 3),
            "L_T3": round(row["L_T3"], 3),
            "L_T4": round(row["L_T4"], 3),
            "L_T5": round(row["L_T5"], 3),
            "L_T6": round(row["L_T6"], 3),
            "L_T7": round(row["L_T7"], 3),
            "F_PU1": round(row["F_PU1"], 2),
            "F_PU2": round(row["F_PU2"], 2),
            "F_PU3": round(row["F_PU3"], 2),
            "F_PU7": round(row["F_PU7"], 2),
            "F_PU10": round(row["F_PU10"], 2),
            "S_PU1": int(round(row["S_PU1"])),
            "S_PU2": int(round(row["S_PU2"])),
            "S_PU3": int(round(row["S_PU3"])),
            "S_PU7": int(round(row["S_PU7"])),
            "S_PU10": int(round(row["S_PU10"])),
            "F_V2": round(row["F_V2"], 2),
            "S_V2": int(round(row["S_V2"])),
            "P_J269": round(row["P_J269"], 2),
            "P_J300": round(row["P_J300"], 2),
            "P_J14": round(row["P_J14"], 2),
            "P_J422": round(row["P_J422"], 2),
        },
    }
    state.latest_result = result
    if persist:
        _persist_anomaly_log(result)
    return result


@app.get("/health")
def health():
    return {
        "status": "healthy" if state.iforest is not None else "uninitialized",
        "model_loaded": state.iforest is not None and state.pca is not None,
        "model_version": state.config.get("model_version"),
        "buffer_len": len(state.telemetry_buffer),
        "window_size": state.window_size,
        "latest_risk": state.latest_result["risk_level"] if state.latest_result else "UNKNOWN",
    }


@app.post("/ingest")
def ingest_snapshot(snap: TelemetrySnapshot):
    return _score_snapshot(snap, persist=True)


@app.post("/ingest/batch")
def ingest_batch(batch: TelemetryBatch):
    if not batch.snapshots:
        raise HTTPException(status_code=400, detail="Batch snapshots cannot be empty.")
    if batch.reset_buffer:
        state.reset_buffers()
    last = None
    for idx, snap in enumerate(batch.snapshots):
        is_last = idx == len(batch.snapshots) - 1
        last = _score_snapshot(snap, persist=is_last)
    return last


@app.get("/risk/latest")
def get_latest_risk():
    if state.latest_result is None:
        raise HTTPException(status_code=503, detail="No telemetry ingested yet; process risk is UNKNOWN.")
    return state.latest_result


@app.post("/reset")
def reset():
    state.reset_buffers()
    return {"reset": True}


RAW_DATA_DIR = Path(os.getenv("RAW_DATA_DIR", "/app/data/raw"))


@app.post("/scenario/{scenario_name}")
def trigger_batadal_scenario(scenario_name: str):
    """One-click real 43-feature BATADAL scenario replay directly from the mounted official CSVs."""
    from batadal_ground_truth import load_batadal_csv

    window_len = 12
    if scenario_name == "normal":
        df = load_batadal_csv(RAW_DATA_DIR / "BATADAL_dataset03.csv", "dataset03")
        seg = df.iloc[2000 : 2000 + window_len]
        tag = "normal_c_town"
    elif scenario_name == "benign_shift":
        df = load_batadal_csv(RAW_DATA_DIR / "BATADAL_test_dataset.csv", "test")
        normal_df = df[df["y_true"] == 0].reset_index(drop=True)
        seg = normal_df.iloc[120 : 120 + window_len]
        tag = "benign_demand_shift"
    elif scenario_name.startswith("attack_"):
        try:
            atk_id = int(scenario_name.split("_")[1])
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid attack scenario id.")
        df = load_batadal_csv(RAW_DATA_DIR / "BATADAL_test_dataset.csv", "test")
        atk_idxs = df.index[df["attack_id"] == atk_id].tolist()
        if not atk_idxs:
            raise HTTPException(status_code=404, detail=f"Attack {atk_id} not found (valid: attack_8..attack_14).")
        start_i = max(0, atk_idxs[0] - 4)
        end_i = min(len(df), atk_idxs[0] + 16)
        seg = df.iloc[start_i:end_i]
        tag = f"batadal_attack_{atk_id}"
    elif scenario_name == "manual_fault":
        df = load_batadal_csv(RAW_DATA_DIR / "BATADAL_dataset03.csv", "dataset03")
        seg = df.iloc[2000 : 2000 + window_len].copy()
        seg.iloc[-4:, seg.columns.get_loc("S_PU3")] = 1.0
        seg.iloc[-4:, seg.columns.get_loc("F_PU3")] = 95.0
        seg.iloc[-4:, seg.columns.get_loc("P_J269")] = 11.5
        seg.iloc[-4:, seg.columns.get_loc("L_T2")] = 7.8
        seg.iloc[-4:, seg.columns.get_loc("P_J14")] = 55.0
        tag = "manual_fault_injection"
    else:
        raise HTTPException(status_code=400, detail=f"Unknown scenario '{scenario_name}'.")

    state.reset_buffers()
    last = None
    rows_list = list(seg.iterrows())
    now_iso = datetime.now(timezone.utc).isoformat()
    for idx, (_, r) in enumerate(rows_list):
        snap = TelemetrySnapshot(
            timestamp=now_iso,
            scenario_tag=tag,
            features={c: float(r[c]) for c in FEATURE_COLS},
        )
        last = _score_snapshot(snap, persist=(idx == len(rows_list) - 1))
    return last
