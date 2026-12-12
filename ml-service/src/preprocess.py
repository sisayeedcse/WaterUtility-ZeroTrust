"""
Causal, Zero-Leakage Feature Engineering for BATADAL 43-Feature SCADA Streams.

Shared identically by:
  1. Offline training / calibration / evaluation (train_and_eval.py)
  2. Live ML Risk Service (api.py sliding-window buffer)

All rolling and lag features are strictly causal (past-only, never centered)
so live single-step inference produces the exact same feature vector as offline evaluation.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from batadal_ground_truth import CONTINUOUS_COLS, FEATURE_COLS, PUMP_FLOW_COLS, PUMP_STATUS_COLS, TANK_COLS

WINDOW_SIZE = 6  # 6-hour causal window


def build_causal_features(df_raw: pd.DataFrame, window: int = WINDOW_SIZE) -> pd.DataFrame:
    """
    Transforms a chronological DataFrame containing the 43 canonical FEATURE_COLS
    into engineered causal features. Initial (window - 1) warm-up rows contain NaN
    and must be dropped independently per split to prevent cross-split leakage.
    """
    base = df_raw[FEATURE_COLS].astype(np.float64).copy()
    parts: list[pd.DataFrame] = [base]

    # 1. Causal 1-hour differences on all continuous sensors (31 features)
    diffs = base[CONTINUOUS_COLS].diff(1)
    diffs.columns = [f"{c}_diff1" for c in CONTINUOUS_COLS]
    parts.append(diffs)

    # 2. Causal rolling mean & std over past `window` hours on tanks & key pressures (14 + 24 = 38 features)
    roll_targets = TANK_COLS + ["F_PU1", "F_PU2", "F_PU7", "F_PU10", "F_V2", "P_J269", "P_J300", "P_J302", "P_J14", "P_J422"]
    rmean = base[roll_targets].rolling(window=window, min_periods=window).mean()
    rmean.columns = [f"{c}_rmean{window}" for c in roll_targets]
    rstd = base[roll_targets].rolling(window=window, min_periods=window).std().fillna(0.0)
    rstd.columns = [f"{c}_rstd{window}" for c in roll_targets]
    # Keep NaN on warm-up rows so caller drops warm-up consistently
    rstd.iloc[: window - 1] = np.nan
    parts.extend([rmean, rstd])

    # 3. Domain-informed unsupervised hydraulic consistency features (7 features)
    hyd = pd.DataFrame(index=base.index)
    hyd["total_pumps_on"] = base[PUMP_STATUS_COLS].sum(axis=1)
    hyd["total_pump_flow"] = base[PUMP_FLOW_COLS].sum(axis=1)
    hyd["valve_v2_dp"] = base["P_J14"] - base["P_J422"]
    hyd["valve_v2_mismatch"] = np.abs(base["S_V2"] - (base["F_V2"] > 1.0).astype(np.float64))
    hyd["pump_status_flow_mismatch"] = sum(
        np.abs(base[f"S_PU{i}"] - (base[f"F_PU{i}"] > 1.0).astype(np.float64))
        for i in range(1, 12)
    )
    hyd["mean_tank_level"] = base[TANK_COLS].mean(axis=1)
    hyd["min_tank_level"] = base[TANK_COLS].min(axis=1)
    parts.append(hyd)

    feat_df = pd.concat(parts, axis=1)
    return feat_df


class SafeStandardScaler:
    """
    StandardScaler safe for zero-variance normal sensors (e.g., backup pumps PU3/PU5/PU9/PU11
    that stay 0 throughout normal dataset03). Uses a floor std of 0.1 so any abnormal
    activation produces a strong, bounded standardized signal instead of exploding or vanishing.
    """

    def __init__(self, std_floor: float = 0.1, clip_z: float = 15.0):
        self.std_floor = std_floor
        self.clip_z = clip_z
        self.mean_: np.ndarray | None = None
        self.scale_: np.ndarray | None = None
        self.feature_names_: list[str] = []

    def fit(self, X: pd.DataFrame) -> "SafeStandardScaler":
        self.feature_names_ = list(X.columns)
        arr = X.to_numpy(dtype=np.float64)
        self.mean_ = np.mean(arr, axis=0)
        raw_std = np.std(arr, axis=0)
        self.scale_ = np.where(raw_std < self.std_floor, self.std_floor, raw_std)
        return self

    def transform(self, X: pd.DataFrame) -> np.ndarray:
        assert self.mean_ is not None and self.scale_ is not None
        arr = X[self.feature_names_].to_numpy(dtype=np.float64)
        z = (arr - self.mean_) / self.scale_
        return np.clip(z, -self.clip_z, self.clip_z)
