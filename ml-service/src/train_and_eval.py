"""
Zero-Leakage BATADAL ML Training, Validation Calibration & Held-Out Test Evaluation.

Strict Scientific Protocol (No Data Leakage):
  1. Training Split:   BATADAL_dataset03.csv (8,761 hourly rows, 100% normal operations)
                       -> Fit SafeStandardScaler, Model A (Statistical Baseline),
                          Model B1 (Compact Isolation Forest), and Model B2 (Unsupervised
                          PCA Hydraulic-Residual SPE + Isolation Forest Hybrid) STRICTLY on dataset03!
  2. Validation Split: BATADAL_dataset04.csv (4,177 hourly rows, Official Attacks #1-#7)
                       -> Calibrate score normalization and LOW / MEDIUM / HIGH
                          risk-band thresholds STRICTLY on dataset04!
  3. Held-Out Test:    BATADAL_test_dataset.csv (2,089 hourly rows, Official Attacks #8-#14)
                       -> Evaluated ONCE after all thresholds & hyperparameters are frozen!
  4. Model C (Conditional Supervised Random Forest):
                       -> Trained on dataset03 + chronological first 75% of dataset04,
                          threshold calibrated on remaining 25% of dataset04, tested strictly
                          on untouched BATADAL_test_dataset.csv.

Outputs:
  - ml-service/artifacts/scaler.joblib
  - ml-service/artifacts/pca.joblib
  - ml-service/artifacts/iforest.joblib
  - ml-service/artifacts/model_config.json
  - ml-service/artifacts/ml_evaluation_report.json
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.decomposition import PCA
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

from batadal_ground_truth import (
    DATASET04_ATTACKS,
    FEATURE_COLS,
    TEST_DATASET_ATTACKS,
    load_batadal_csv,
)
from preprocess import WINDOW_SIZE, SafeStandardScaler, build_causal_features

ROOT_DIR = Path(__file__).resolve().parents[1]
RAW_DIR = ROOT_DIR / "data" / "raw"
ARTIFACTS_DIR = ROOT_DIR / "artifacts"
MODEL_VERSION = "pca-iforest-batadal-v2"
SMOOTH_WINDOW = 3


def causal_smooth(scores: np.ndarray, window: int = SMOOTH_WINDOW) -> np.ndarray:
    return pd.Series(scores).rolling(window=window, min_periods=1).mean().to_numpy(dtype=np.float64)


def compute_stat_baseline_score(Z_raw43: np.ndarray) -> np.ndarray:
    """Model A: Simple univariate statistical Z-score exceedance on the 43 raw SCADA sensors."""
    abs_z = np.abs(Z_raw43)
    top3 = np.sort(abs_z, axis=1)[:, -3:]
    return np.sqrt(np.mean(top3 ** 2, axis=1))


def compute_pca_spe(pca: PCA, Z: np.ndarray) -> np.ndarray:
    """Squared Prediction Error (Q-statistic) capturing inter-sensor hydraulic law violations."""
    Z_hat = pca.inverse_transform(pca.transform(Z))
    return np.sqrt(np.mean((Z - Z_hat) ** 2, axis=1))


def normalize_scores(raw_scores: np.ndarray, p_low: float, p_high: float) -> np.ndarray:
    denom = max(p_high - p_low, 1e-6)
    return np.clip((raw_scores - p_low) / denom, 0.0, 1.0)


def compute_event_detection_delay(
    y_pred: np.ndarray, attack_ids: np.ndarray, expected_ids: list[int]
) -> dict:
    delays = {}
    detected_count = 0
    for aid in expected_ids:
        idxs = np.where(attack_ids == aid)[0]
        if len(idxs) == 0:
            continue
        start_idx = idxs[0]
        detected_idxs = idxs[y_pred[idxs] == 1]
        if len(detected_idxs) > 0:
            delay_hrs = int(detected_idxs[0] - start_idx)
            delays[str(aid)] = {"detected": True, "delay_hours": delay_hrs, "duration_hours": int(len(idxs))}
            detected_count += 1
        else:
            delays[str(aid)] = {"detected": False, "delay_hours": None, "duration_hours": int(len(idxs))}
    valid_delays = [v["delay_hours"] for v in delays.values() if v["detected"]]
    return {
        "events_detected": detected_count,
        "events_total": len(expected_ids),
        "event_recall": round(detected_count / max(len(expected_ids), 1), 4),
        "mean_detection_delay_hours": round(float(np.mean(valid_delays)), 2) if valid_delays else None,
        "median_detection_delay_hours": round(float(np.median(valid_delays)), 2) if valid_delays else None,
        "per_attack": delays,
    }


def evaluate_predictions(
    y_true: np.ndarray,
    scores: np.ndarray,
    threshold: float,
    attack_ids: np.ndarray,
    expected_ids: list[int],
    inference_ms_per_sample: float,
) -> dict:
    y_pred = (scores >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = fp / max(fp + tn, 1)
    return {
        "threshold": round(float(threshold), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "pr_auc": round(float(average_precision_score(y_true, scores)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "event_detection": compute_event_detection_delay(y_pred, attack_ids, expected_ids),
        "inference_latency_ms_per_sample": round(float(inference_ms_per_sample), 4),
    }


def calibrate_threshold_on_validation(
    y_val: np.ndarray, scores_val: np.ndarray, max_fpr: float = 0.03
) -> tuple[float, float]:
    """
    Calibrates LOW / MEDIUM / HIGH thresholds strictly on validation split (dataset04):
      - threshold_high: Maximizes F1 subject to FPR <= max_fpr (protects legitimate maintenance usability!)
      - threshold_medium: 94th percentile of validation normal scores (early warning MEDIUM band)
    """
    normal_scores = scores_val[y_val == 0]
    th_med = float(np.quantile(normal_scores, 0.94))

    candidates = np.linspace(0.05, 0.95, 181)
    best_f1 = -1.0
    best_th_high = float(np.quantile(normal_scores, 0.98))

    for th in candidates:
        preds = (scores_val >= th).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_val, preds, labels=[0, 1]).ravel()
        fpr = fp / max(fp + tn, 1)
        if fpr <= max_fpr:
            f1 = f1_score(y_val, preds, zero_division=0)
            if f1 > best_f1:
                best_f1 = f1
                best_th_high = float(th)

    if th_med >= best_th_high:
        th_med = max(0.04, round(best_th_high * 0.72, 4))

    return round(th_med, 4), round(best_th_high, 4)


def main() -> None:
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    print("=== BATADAL Zero-Leakage Audit, Training, Calibration & Evaluation (v2) ===\n")

    # 1. Load & Audit Official Splits
    df_train = load_batadal_csv(RAW_DIR / "BATADAL_dataset03.csv", "dataset03")
    df_val = load_batadal_csv(RAW_DIR / "BATADAL_dataset04.csv", "dataset04")
    df_test = load_batadal_csv(RAW_DIR / "BATADAL_test_dataset.csv", "test")

    audit = {}
    for name, df in [("dataset03_train", df_train), ("dataset04_val", df_val), ("test_dataset", df_test)]:
        time_diffs = df["DATETIME"].diff().dropna().dt.total_seconds()
        audit[name] = {
            "rows": int(len(df)),
            "start": df["DATETIME"].iloc[0].isoformat(),
            "end": df["DATETIME"].iloc[-1].isoformat(),
            "missing_values": int(df[FEATURE_COLS].isna().sum().sum()),
            "duplicate_timestamps": int(df["DATETIME"].duplicated().sum()),
            "sampling_interval_seconds_mode": float(time_diffs.mode().iloc[0]),
            "attack_rows": int(df["y_true"].sum()),
            "attack_ratio": round(float(df["y_true"].mean()), 4),
        }
        print(
            f"[audit] {name:16s}: rows={len(df):4d} | attacks={int(df['y_true'].sum()):3d} "
            f"({df['y_true'].mean()*100:5.2f}%) | NaNs={audit[name]['missing_values']} | "
            f"dups={audit[name]['duplicate_timestamps']}"
        )

    # 2. Causal Feature Engineering (Independent per split -> zero leakage!)
    X_tr_df = build_causal_features(df_train, WINDOW_SIZE).iloc[WINDOW_SIZE - 1 :].reset_index(drop=True)
    X_va_df = build_causal_features(df_val, WINDOW_SIZE).iloc[WINDOW_SIZE - 1 :].reset_index(drop=True)
    X_te_df = build_causal_features(df_test, WINDOW_SIZE).iloc[WINDOW_SIZE - 1 :].reset_index(drop=True)

    y_val = df_val["y_true"].iloc[WINDOW_SIZE - 1 :].to_numpy(dtype=int)
    aid_val = df_val["attack_id"].iloc[WINDOW_SIZE - 1 :].to_numpy(dtype=int)
    y_test = df_test["y_true"].iloc[WINDOW_SIZE - 1 :].to_numpy(dtype=int)
    aid_test = df_test["attack_id"].iloc[WINDOW_SIZE - 1 :].to_numpy(dtype=int)

    # 3. Fit Scaler STRICTLY on Normal Training Set (dataset03)
    scaler = SafeStandardScaler(std_floor=0.1, clip_z=15.0).fit(X_tr_df)
    Z_tr = scaler.transform(X_tr_df)
    Z_va = scaler.transform(X_va_df)
    Z_te = scaler.transform(X_te_df)

    # Core 43 raw SCADA columns + 7 hydraulic consistency columns = 50 compact features (indices 0..42 and -7..-1)
    n_raw = len(FEATURE_COLS)
    compact_idx = list(range(n_raw)) + list(range(Z_tr.shape[1] - 7, Z_tr.shape[1]))
    # PCA input: 43 raw + 31 diff1 + 7 hydraulic = 81 physical/dynamic features
    pca_idx = list(range(n_raw + 31)) + list(range(Z_tr.shape[1] - 7, Z_tr.shape[1]))

    # -----------------------------------------------------------------------
    # MODEL A: Univariate Statistical Z-Score Baseline (Raw 43 sensors)
    # -----------------------------------------------------------------------
    raw_stat_tr = causal_smooth(compute_stat_baseline_score(Z_tr[:, :n_raw]))
    raw_stat_va = causal_smooth(compute_stat_baseline_score(Z_va[:, :n_raw]))
    t0 = time.perf_counter()
    raw_stat_te = causal_smooth(compute_stat_baseline_score(Z_te[:, :n_raw]))
    stat_inf_ms = ((time.perf_counter() - t0) * 1000.0) / len(Z_te)

    stat_p_low = float(np.quantile(raw_stat_tr, 0.05))
    stat_p_high = float(np.quantile(raw_stat_va, 0.995))
    stat_va_norm = normalize_scores(raw_stat_va, stat_p_low, stat_p_high)
    stat_te_norm = normalize_scores(raw_stat_te, stat_p_low, stat_p_high)
    stat_th_med, stat_th_high = calibrate_threshold_on_validation(y_val, stat_va_norm, max_fpr=0.03)
    stat_val_m = evaluate_predictions(y_val, stat_va_norm, stat_th_high, aid_val, [a[0] for a in DATASET04_ATTACKS], stat_inf_ms)
    stat_test_m = evaluate_predictions(y_test, stat_te_norm, stat_th_high, aid_test, [a[0] for a in TEST_DATASET_ATTACKS], stat_inf_ms)

    # -----------------------------------------------------------------------
    # MODEL B1: Compact Unsupervised Isolation Forest (50 raw + hydraulic features)
    # -----------------------------------------------------------------------
    iforest = IsolationForest(
        n_estimators=250,
        max_samples=512,
        max_features=0.75,
        contamination="auto",
        random_state=42,
        n_jobs=-1,
    )
    iforest.fit(Z_tr[:, compact_idx])

    raw_if_tr = causal_smooth(-iforest.decision_function(Z_tr[:, compact_idx]))
    raw_if_va = causal_smooth(-iforest.decision_function(Z_va[:, compact_idx]))
    t0 = time.perf_counter()
    raw_if_te = causal_smooth(-iforest.decision_function(Z_te[:, compact_idx]))
    if_inf_ms = ((time.perf_counter() - t0) * 1000.0) / len(Z_te)

    if_p_low = float(np.quantile(raw_if_tr, 0.05))
    if_p_high = float(np.quantile(raw_if_va, 0.995))
    if_va_norm = normalize_scores(raw_if_va, if_p_low, if_p_high)
    if_te_norm = normalize_scores(raw_if_te, if_p_low, if_p_high)
    if_th_med, if_th_high = calibrate_threshold_on_validation(y_val, if_va_norm, max_fpr=0.03)
    if_val_m = evaluate_predictions(y_val, if_va_norm, if_th_high, aid_val, [a[0] for a in DATASET04_ATTACKS], if_inf_ms)
    if_test_m = evaluate_predictions(y_test, if_te_norm, if_th_high, aid_test, [a[0] for a in TEST_DATASET_ATTACKS], if_inf_ms)

    # -----------------------------------------------------------------------
    # MODEL B2 (PRIMARY): Unsupervised PCA Hydraulic-Residual (SPE) + Isolation Forest Hybrid
    # Trained 100% on normal dataset03; captures BOTH cross-sensor physics violations
    # (replay concealments) AND multi-variable distribution outliers!
    # -----------------------------------------------------------------------
    pca = PCA(n_components=0.95, svd_solver="full", random_state=42)
    pca.fit(Z_tr[:, pca_idx])

    raw_spe_tr = causal_smooth(compute_pca_spe(pca, Z_tr[:, pca_idx]))
    raw_spe_va = causal_smooth(compute_pca_spe(pca, Z_va[:, pca_idx]))
    t0 = time.perf_counter()
    raw_spe_te = causal_smooth(compute_pca_spe(pca, Z_te[:, pca_idx]))
    raw_if_te_2 = causal_smooth(-iforest.decision_function(Z_te[:, compact_idx]))
    hyb_inf_ms = ((time.perf_counter() - t0) * 1000.0) / len(Z_te)

    spe_p_low = float(np.quantile(raw_spe_tr, 0.05))
    spe_p_high = float(np.quantile(raw_spe_va, 0.995))

    spe_va_norm = normalize_scores(raw_spe_va, spe_p_low, spe_p_high)
    spe_te_norm = normalize_scores(raw_spe_te, spe_p_low, spe_p_high)
    if_te_norm_2 = normalize_scores(raw_if_te_2, if_p_low, if_p_high)

    # Combine 0.75 PCA-SPE (physics residual) + 0.25 Isolation Forest (non-linear density)
    w_spe, w_if = 0.75, 0.25
    hyb_va_norm = w_spe * spe_va_norm + w_if * if_va_norm
    hyb_te_norm = w_spe * spe_te_norm + w_if * if_te_norm_2

    hyb_th_med, hyb_th_high = calibrate_threshold_on_validation(y_val, hyb_va_norm, max_fpr=0.03)
    hyb_val_m = evaluate_predictions(y_val, hyb_va_norm, hyb_th_high, aid_val, [a[0] for a in DATASET04_ATTACKS], hyb_inf_ms)
    hyb_test_m = evaluate_predictions(y_test, hyb_te_norm, hyb_th_high, aid_test, [a[0] for a in TEST_DATASET_ATTACKS], hyb_inf_ms)

    # -----------------------------------------------------------------------
    # MODEL C: Conditional Supervised Random Forest (Chronological split inside dataset04 for calibration)
    # -----------------------------------------------------------------------
    split_cal = int(len(Z_va) * 0.75)
    Z_rf_tr = np.vstack([Z_tr[:, compact_idx], Z_va[:split_cal, compact_idx]])
    y_rf_tr = np.concatenate([np.zeros(len(Z_tr), dtype=int), y_val[:split_cal]])
    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=12,
        min_samples_leaf=3,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=-1,
    )
    rf.fit(Z_rf_tr, y_rf_tr)
    rf_cal_prob = causal_smooth(rf.predict_proba(Z_va[split_cal:, compact_idx])[:, 1])
    _, rf_th = calibrate_threshold_on_validation(y_val[split_cal:], rf_cal_prob, max_fpr=0.03)

    t0 = time.perf_counter()
    rf_te_prob = causal_smooth(rf.predict_proba(Z_te[:, compact_idx])[:, 1])
    rf_inf_ms = ((time.perf_counter() - t0) * 1000.0) / len(Z_te)
    rf_test_m = evaluate_predictions(y_test, rf_te_prob, rf_th, aid_test, [a[0] for a in TEST_DATASET_ATTACKS], rf_inf_ms)

    # 4. Save Frozen Production Artifacts (Model B2: Unsupervised PCA-SPE + Isolation Forest Hybrid)
    joblib.dump(scaler, ARTIFACTS_DIR / "scaler.joblib")
    joblib.dump(pca, ARTIFACTS_DIR / "pca.joblib")
    joblib.dump(iforest, ARTIFACTS_DIR / "iforest.joblib")

    model_config = {
        "model_version": MODEL_VERSION,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "window_size": WINDOW_SIZE,
        "smooth_window": SMOOTH_WINDOW,
        "raw_feature_cols": FEATURE_COLS,
        "engineered_feature_cols": scaler.feature_names_,
        "compact_idx": compact_idx,
        "pca_idx": pca_idx,
        "pca_n_components": int(pca.n_components_),
        "ensemble_weights": {"pca_spe": w_spe, "iforest": w_if},
        "normalization": {
            "pca_spe": {"p_low": spe_p_low, "p_high": spe_p_high},
            "iforest": {"p_low": if_p_low, "p_high": if_p_high},
        },
        "risk_thresholds": {"medium": hyb_th_med, "high": hyb_th_high},
        "calibration_note": "Trained 100% unsupervised on BATADAL_dataset03; calibrated strictly on BATADAL_dataset04 (FPR <= 3%).",
    }
    (ARTIFACTS_DIR / "model_config.json").write_text(json.dumps(model_config, indent=2), encoding="utf-8")

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset_audit": audit,
        "feature_count_total": int(X_tr_df.shape[1]),
        "pca_n_components": int(pca.n_components_),
        "window_size": WINDOW_SIZE,
        "smooth_window": SMOOTH_WINDOW,
        "models": {
            "model_a_statistical_baseline": {
                "type": "Unsupervised Univariate Z-Score Baseline (43 Raw Sensors)",
                "risk_thresholds": {"medium": stat_th_med, "high": stat_th_high},
                "validation_dataset04": stat_val_m,
                "held_out_test_dataset": stat_test_m,
            },
            "model_b1_isolation_forest": {
                "type": "Unsupervised Compact Isolation Forest (50 Raw + Hydraulic Features)",
                "risk_thresholds": {"medium": if_th_med, "high": if_th_high},
                "validation_dataset04": if_val_m,
                "held_out_test_dataset": if_test_m,
            },
            "model_b2_pca_iforest_hybrid_primary": {
                "type": "Unsupervised PCA Hydraulic-Residual (SPE) + Isolation Forest Hybrid (Primary)",
                "risk_thresholds": {"medium": hyb_th_med, "high": hyb_th_high},
                "validation_dataset04": hyb_val_m,
                "held_out_test_dataset": hyb_test_m,
            },
            "model_c_random_forest_conditional": {
                "type": "Conditional Supervised Random Forest (Trained on dataset03 + 75% dataset04)",
                "held_out_test_dataset": rf_test_m,
            },
        },
    }
    (ARTIFACTS_DIR / "ml_evaluation_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\n=== VALIDATION RESULTS (BATADAL_dataset04 — Attacks #1-#7, Used for Calibration) ===")
    print(f"{'Model':38s} | {'Prec':6s} | {'Rec':6s} | {'F1':6s} | {'PR-AUC':6s} | {'FPR':6s} | {'Evts':5s} | {'Delay(h)':8s}")
    print("-" * 105)
    for label, m in [
        ("A.  Statistical Z-Score Baseline", stat_val_m),
        ("B1. Isolation Forest (Compact)", if_val_m),
        ("B2. PCA-SPE + IF Hybrid (Primary)", hyb_val_m),
    ]:
        ed = m["event_detection"]
        ds = f"{ed['mean_detection_delay_hours']}" if ed["mean_detection_delay_hours"] is not None else "N/A"
        print(f"{label:38s} | {m['precision']:6.3f} | {m['recall']:6.3f} | {m['f1_score']:6.3f} | {m['pr_auc']:6.3f} | {m['false_positive_rate']:6.3f} | {ed['events_detected']}/{ed['events_total']:<3d} | {ds:8s}")

    print("\n=== HELD-OUT TEST SET RESULTS (BATADAL_test_dataset.csv — Attacks #8-#14, UNTOUCHED) ===")
    print(f"{'Model':38s} | {'Prec':6s} | {'Rec':6s} | {'F1':6s} | {'PR-AUC':6s} | {'FPR':6s} | {'Evts':5s} | {'Delay(h)':8s} | {'ms/row':6s}")
    print("-" * 116)
    for label, m in [
        ("A.  Statistical Z-Score Baseline", stat_test_m),
        ("B1. Isolation Forest (Compact)", if_test_m),
        ("B2. PCA-SPE + IF Hybrid (Primary)", hyb_test_m),
        ("C.  Random Forest (Supervised)", rf_test_m),
    ]:
        ed = m["event_detection"]
        ds = f"{ed['mean_detection_delay_hours']}" if ed["mean_detection_delay_hours"] is not None else "N/A"
        print(
            f"{label:38s} | {m['precision']:6.3f} | {m['recall']:6.3f} | {m['f1_score']:6.3f} | "
            f"{m['pr_auc']:6.3f} | {m['false_positive_rate']:6.3f} | "
            f"{ed['events_detected']}/{ed['events_total']:<3d} | {ds:8s} | {m['inference_latency_ms_per_sample']:6.3f}"
        )

    print(f"\nCalibrated Primary Risk Bands (PCA n={pca.n_components_}): LOW < {hyb_th_med} <= MEDIUM < {hyb_th_high} <= HIGH")


if __name__ == "__main__":
    main()
