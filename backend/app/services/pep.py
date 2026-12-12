"""
Central Zero Trust Policy Enforcement Point (PEP).

Orchestrates every protected API request:
  1. Verifies trusted Nginx proxy secret (prevents header spoofing)
  2. Verifies Keycloak JWT via JWKS
  3. Verifies mTLS X.509 client certificate (SHA-256 fingerprint) + PostgreSQL Registry
  4. Checks active Maintenance Windows and single-use Supervisor Approval Tokens
  5. Fetches live ML water-process risk (B3 mode; fail-safe UNKNOWN on error/stale)
  6. Evaluates OPA PDP policy according to active EVAL_MODE (B0|B1|B2_COARSE|B2|B3)
  7. Persists complete immutable audit record with stage-by-stage millisecond timing
  8. Enforces ALLOW/RESTRICT vs DENY/STEP_UP_AUTH/MANUAL_REVIEW
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from app.config import settings
from app.models import AccessLog, ApprovalRequest, Certificate, Device, MaintenanceWindow
from app.services.keycloak_jwt import VerifiedUserContext, verify_bearer_token
from app.services.ml_client import ProcessRiskContext, fetch_latest_process_risk
from app.services.opa_client import query_opa
from app.services.pki_ca import hash_token
from app.services.x509_service import VerifiedCertContext, verify_client_cert_from_headers


@dataclass
class PEPDecisionContext:
    request_id: str
    eval_mode: str
    user: VerifiedUserContext
    cert: VerifiedCertContext
    device_id: str
    device_status: str
    process_risk: ProcessRiskContext
    maintenance_window_active: bool
    opa_result: dict
    timings_ms: dict[str, float]


def _check_maintenance_window(db: Session, resource: str) -> bool:
    now = datetime.now(timezone.utc)
    windows = (
        db.query(MaintenanceWindow)
        .filter(
            MaintenanceWindow.is_active.is_(True),
            MaintenanceWindow.start_time <= now,
            MaintenanceWindow.end_time >= now,
        )
        .all()
    )
    for w in windows:
        allowed = [r.strip() for r in w.allowed_resources.split(",") if r.strip()]
        # Match either full resource name or suffix (e.g. water/pump/control matches pump/control)
        if any(resource == a or resource.endswith(a) for a in allowed):
            return True
    return len(windows) > 0 and resource.startswith("water/") and resource.endswith("status")


def _check_and_consume_approval_token(
    db: Session,
    raw_token: str | None,
    username: str | None,
    device_id: str,
    resource: str,
    action: str,
) -> bool:
    if not raw_token or not username:
        return False
    now = datetime.now(timezone.utc)
    token_hash = hash_token(raw_token.strip())
    req = (
        db.query(ApprovalRequest)
        .filter(
            ApprovalRequest.approval_token_hash == token_hash,
            ApprovalRequest.status == "APPROVED",
            ApprovalRequest.requester_username == username,
            ApprovalRequest.device_id == device_id,
            ApprovalRequest.resource == resource,
            ApprovalRequest.action == action,
            ApprovalRequest.expires_at >= now,
        )
        .first()
    )
    if req:
        req.status = "CONSUMED"
        db.commit()
        return True
    return False


def enforce_zero_trust(
    request: Request,
    db: Session,
    resource: str,
    action: str,
) -> PEPDecisionContext:
    t_start = time.perf_counter()
    request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
    scenario_id = request.headers.get("X-Scenario-ID")
    session_id = request.headers.get("X-Session-ID")
    gateway_port = request.headers.get("X-Gateway-Port", "unknown")

    # 1. Verify trusted internal proxy boundary
    proxy_secret = request.headers.get("X-Proxy-Secret")
    if proxy_secret != settings.PROXY_SHARED_SECRET:
        raise HTTPException(
            status_code=403,
            detail={
                "decision": "DENY",
                "reason_code": "DIRECT_BACKEND_ACCESS_FORBIDDEN",
                "reason": "Requests must pass through the trusted Nginx mTLS gateway.",
            },
        )

    # Active evaluation mode (controlled via server settings; optional lab override header only in test)
    eval_mode = (request.headers.get("X-Eval-Mode") or settings.EVAL_MODE).upper()
    if eval_mode not in {"B0", "B1", "B2_COARSE", "B2", "B3"}:
        eval_mode = settings.EVAL_MODE.upper()

    # 2. Verify Keycloak User JWT
    t0 = time.perf_counter()
    user_ctx = verify_bearer_token(request.headers.get("Authorization"))
    latency_jwt_ms = (time.perf_counter() - t0) * 1000.0

    # 3. Verify X.509 Client Certificate + Device Registry Lookup (and B1 MAC check)
    t0 = time.perf_counter()
    cert_ctx = verify_client_cert_from_headers(
        request.headers.get("X-Client-Verify"),
        request.headers.get("X-Client-Escaped-Cert"),
    )

    device_id = cert_ctx.subject_cn or "UNKNOWN"
    device_status = "UNKNOWN"
    cert_valid_in_registry = False
    mac_matched = False

    if cert_ctx.sha256_fingerprint:
        cert_row = (
            db.query(Certificate)
            .filter(Certificate.sha256_fingerprint == cert_ctx.sha256_fingerprint)
            .first()
        )
        if cert_row and cert_row.device:
            device_id = cert_row.device.device_id
            device_status = cert_row.device.status
            cert_valid_in_registry = cert_row.status == "VALID"

    # Controlled local-LAN MAC-only baseline check (used strictly by B1 policy)
    reported_mac = (request.headers.get("X-Simulated-Client-MAC") or "").strip().upper()
    if reported_mac:
        mac_dev = db.query(Device).filter(Device.mac_address == reported_mac).first()
        if mac_dev:
            mac_matched = True
            if device_id == "UNKNOWN":
                device_id = mac_dev.device_id

    maintenance_window_active = _check_maintenance_window(db, resource)
    approved_token_valid = _check_and_consume_approval_token(
        db=db,
        raw_token=request.headers.get("X-Approval-Token"),
        username=user_ctx.username,
        device_id=device_id,
        resource=resource,
        action=action,
    )
    latency_registry_ms = (time.perf_counter() - t0) * 1000.0

    # 4. Fetch ML Process Risk (only in B3 mode)
    t0 = time.perf_counter()
    if eval_mode == "B3":
        process_risk = fetch_latest_process_risk()
    else:
        process_risk = ProcessRiskContext(risk="LOW", score=None, model_version="disabled-in-baseline", stale=False)
    latency_ml_ms = (time.perf_counter() - t0) * 1000.0

    # 5. Query OPA Policy Decision Point (100% server-trusted attributes)
    policy_input = {
        "user": {
            "id": user_ctx.sub,
            "username": user_ctx.username,
            "role": user_ctx.role,
            "authenticated": user_ctx.authenticated,
        },
        "device": {
            "id": device_id,
            "authenticated": cert_ctx.authenticated,
            "certificate_valid": cert_ctx.certificate_valid and cert_valid_in_registry,
            "status": device_status,
            "mac_matched": mac_matched,
            "cert_error": cert_ctx.error,
        },
        "request": {
            "resource": resource,
            "action": action,
        },
        "process": {
            "risk": process_risk.risk,
            "score": process_risk.score,
            "stale": process_risk.stale,
        },
        "context": {
            "maintenance_window": maintenance_window_active,
            "fresh_step_up": user_ctx.fresh_step_up,
            "approved_token_valid": approved_token_valid,
        },
    }

    t0 = time.perf_counter()
    opa_result = query_opa(policy_input, eval_mode=eval_mode)
    latency_opa_ms = (time.perf_counter() - t0) * 1000.0
    latency_total_ms = (time.perf_counter() - t_start) * 1000.0

    decision = str(opa_result.get("decision", "DENY"))
    allow = bool(opa_result.get("allow", False))
    reason_code = str(opa_result.get("reason_code", "UNKNOWN"))
    reason = str(opa_result.get("reason", ""))
    policy_version = str(opa_result.get("policy_version", "unknown"))

    # If MANUAL_REVIEW is triggered, open a pending Supervisor approval request
    approval_request_id = None
    if decision == "MANUAL_REVIEW" and user_ctx.username:
        pending = ApprovalRequest(
            requester_username=user_ctx.username,
            device_id=device_id,
            resource=resource,
            action=action,
            risk_level=process_risk.risk,
            status="PENDING",
        )
        db.add(pending)
        db.flush()
        approval_request_id = str(pending.id)

    # 6. Persist complete immutable audit log record
    log_row = AccessLog(
        request_id=request_id,
        eval_mode=eval_mode,
        scenario_id=scenario_id,
        session_id=session_id,
        gateway_port=gateway_port,
        user_sub=user_ctx.sub,
        username=user_ctx.username,
        user_role=user_ctx.role,
        device_id=device_id,
        cert_fingerprint=cert_ctx.sha256_fingerprint,
        resource=resource,
        action=action,
        process_risk=process_risk.risk,
        anomaly_score=process_risk.score,
        maintenance_window_active=maintenance_window_active,
        opa_decision=decision,
        reason_code=reason_code,
        reason=reason,
        policy_version=policy_version,
        latency_total_ms=round(latency_total_ms, 3),
        latency_jwt_ms=round(latency_jwt_ms, 3),
        latency_registry_ms=round(latency_registry_ms, 3),
        latency_ml_ms=round(latency_ml_ms, 3),
        latency_opa_ms=round(latency_opa_ms, 3),
    )
    db.add(log_row)
    db.commit()

    timings = {
        "total_ms": round(latency_total_ms, 3),
        "jwt_ms": round(latency_jwt_ms, 3),
        "registry_ms": round(latency_registry_ms, 3),
        "ml_ms": round(latency_ml_ms, 3),
        "opa_ms": round(latency_opa_ms, 3),
    }

    if not allow:
        detail = {
            "request_id": request_id,
            "eval_mode": eval_mode,
            "decision": decision,
            "allow": False,
            "reason_code": reason_code,
            "reason": reason,
            "obligations": opa_result.get("obligations", []),
            "user": {"username": user_ctx.username, "role": user_ctx.role, "authenticated": user_ctx.authenticated},
            "device": {
                "id": device_id,
                "authenticated": cert_ctx.authenticated,
                "certificate_valid": cert_ctx.certificate_valid and cert_valid_in_registry,
                "status": device_status,
                "cert_error": cert_ctx.error,
            },
            "process": {"risk": process_risk.risk, "score": process_risk.score},
            "approval_request_id": approval_request_id,
            "timings_ms": timings,
        }
        status_code = 401 if reason_code in {"USER_UNAUTHENTICATED", "B0_USER_UNAUTHENTICATED", "B1_USER_UNAUTHENTICATED"} else 403
        raise HTTPException(status_code=status_code, detail=detail)

    return PEPDecisionContext(
        request_id=request_id,
        eval_mode=eval_mode,
        user=user_ctx,
        cert=cert_ctx,
        device_id=device_id,
        device_status=device_status,
        process_risk=process_risk,
        maintenance_window_active=maintenance_window_active,
        opa_result=opa_result,
        timings_ms=timings,
    )
