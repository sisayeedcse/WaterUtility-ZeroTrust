"""
Open Policy Agent (OPA) PDP Client supporting all 5 experimental modes:
  B0 | B1 | B2_COARSE | B2 | B3
"""

from __future__ import annotations

from typing import Any

import httpx

from app.config import settings

MODE_TO_OPA_PATH = {
    "B0": "/v1/data/water/baselines/b0_result",
    "B1": "/v1/data/water/baselines/b1_result",
    "B2_COARSE": "/v1/data/water/baselines/b2_coarse_result",
    "B2": "/v1/data/water/baselines/b2_result",
    "B3": "/v1/data/water/access/result",
}


def query_opa(policy_input: dict[str, Any], eval_mode: str) -> dict[str, Any]:
    path = MODE_TO_OPA_PATH.get(eval_mode.upper(), MODE_TO_OPA_PATH["B3"])
    url = f"{settings.OPA_URL}{path}"
    try:
        with httpx.Client(timeout=2.0) as client:
            resp = client.post(url, json={"input": policy_input})
            resp.raise_for_status()
            body = resp.json()
            result = body.get("result")
            if isinstance(result, dict) and "decision" in result:
                return result
    except Exception as exc:
        return {
            "decision": "DENY",
            "allow": False,
            "reason_code": "OPA_UNAVAILABLE_FAIL_CLOSED",
            "reason": f"Policy Decision Point error (fail-closed): {exc}",
            "obligations": [],
            "policy_version": "error",
        }

    return {
        "decision": "DENY",
        "allow": False,
        "reason_code": "OPA_EMPTY_RESULT_FAIL_CLOSED",
        "reason": "OPA returned no valid decision object.",
        "obligations": [],
        "policy_version": "error",
    }
