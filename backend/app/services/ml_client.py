"""
ML Process-Risk Client with strict fail-safe fallback.
If ML service is unreachable, times out, or returns stale risk (> TTL),
returns risk="UNKNOWN" (NEVER defaults to LOW).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import httpx

from app.config import settings


@dataclass
class ProcessRiskContext:
    risk: str = "UNKNOWN"
    score: float | None = None
    model_version: str | None = None
    stale: bool = True
    error: str | None = None
    raw_payload: dict[str, Any] | None = None


def fetch_latest_process_risk() -> ProcessRiskContext:
    timeout = httpx.Timeout(
        connect=0.5,
        read=settings.ML_RISK_TIMEOUT_SECONDS,
        write=0.5,
        pool=0.5,
    )
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(f"{settings.ML_SERVICE_URL}/risk/latest")
            resp.raise_for_status()
            data = resp.json()
    except Exception as exc:
        return ProcessRiskContext(risk="UNKNOWN", score=None, stale=True, error=str(exc))

    raw_risk = str(data.get("risk_level", "UNKNOWN")).upper()
    if raw_risk not in {"LOW", "MEDIUM", "HIGH"}:
        return ProcessRiskContext(risk="UNKNOWN", score=None, stale=True, error="INVALID_RISK_BAND")

    computed_at_str = data.get("computed_at") or data.get("timestamp")
    if computed_at_str:
        try:
            computed_at = datetime.fromisoformat(computed_at_str.replace("Z", "+00:00"))
            age_s = (datetime.now(timezone.utc) - computed_at).total_seconds()
            if age_s > settings.ML_RISK_MAX_STALE_SECONDS:
                return ProcessRiskContext(
                    risk="UNKNOWN",
                    score=data.get("anomaly_score"),
                    model_version=data.get("model_version"),
                    stale=True,
                    error=f"RISK_STALE_{int(age_s)}S",
                )
        except Exception:
            return ProcessRiskContext(risk="UNKNOWN", score=None, stale=True, error="INVALID_TIMESTAMP")

    return ProcessRiskContext(
        risk=raw_risk,
        score=data.get("anomaly_score"),
        model_version=data.get("model_version"),
        stale=False,
        error=None,
        raw_payload=data,
    )
