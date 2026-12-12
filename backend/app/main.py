"""
Water Utility Zero Trust Security System — FastAPI PEP & API Coordinator.
"""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import settings
from app.database import SessionLocal, get_db
from app.models import AccessLog, AnomalyLog, ApprovalRequest, Certificate, Device, MaintenanceWindow, User
from app.services.keycloak_jwt import verify_bearer_token
from app.services.ml_client import fetch_latest_process_risk
from app.services.pep import PEPDecisionContext, enforce_zero_trust
from app.services.pki_ca import generate_one_time_token, hash_token, regenerate_crl, sign_device_csr
from app.services.x509_service import verify_client_cert_from_headers


def seed_devices_from_manifest() -> None:
    """Idempotently seeds DEV-001, DEV-002, and DEV-EXP from pki/manifest.json into PostgreSQL."""
    manifest_path = Path(settings.PKI_MANIFEST_PATH)
    if not manifest_path.exists():
        print(f"[startup] Manifest not found at {manifest_path}; skipping PKI seed.")
        return

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    db = SessionLocal()
    try:
        for item in manifest.get("devices", []):
            if not item.get("seed_in_registry"):
                continue

            dev_id = item["device_id"]
            owner_user = None
            if item.get("owner_username"):
                owner_user = db.query(User).filter(User.username == item["owner_username"]).first()

            device = db.query(Device).filter(Device.device_id == dev_id).first()
            if not device:
                # Note: DEV-EXP stays ACTIVE in devices table so T5 proves X.509 expiry catches it!
                device = Device(
                    device_id=dev_id,
                    mac_address=(item.get("mac_address") or "").upper() or None,
                    owner_user_id=owner_user.id if owner_user else None,
                    status="ACTIVE",
                    enrolled_at=datetime.now(timezone.utc),
                )
                db.add(device)
                db.flush()

            existing_cert = (
                db.query(Certificate)
                .filter(Certificate.sha256_fingerprint == item["sha256_fingerprint"])
                .first()
            )
            if not existing_cert:
                cert = Certificate(
                    device_id=device.id,
                    sha256_fingerprint=item["sha256_fingerprint"],
                    serial_number=item["serial_number"],
                    subject_cn=item["subject_cn"],
                    issuer=item["issuer"],
                    not_before=datetime.fromisoformat(item["not_before"]),
                    not_after=datetime.fromisoformat(item["not_after"]),
                    status="VALID",
                )
                db.add(cert)

        db.commit()
        print("[startup] PKI manifest seeded into PostgreSQL Device Registry.")
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    seed_devices_from_manifest()
    yield


app = FastAPI(
    title="Water Utility Zero Trust PEP API",
    version="1.0.0",
    lifespan=lifespan,
)

# Simulated live Water OT state (replaced by BATADAL 43-feature Replay Simulator in Sprint 2)
SIMULATED_WATER_STATE: dict[str, Any] = {
    "pressure_j269_m": 44.8,
    "flow_pu1_lps": 118.4,
    "tank_t1_level_m": 3.42,
    "pump_pu1_status": 1,
    "valve_v2_status": 1,
    "setpoint_pressure_bar": 4.5,
    "last_updated": datetime.now(timezone.utc).isoformat(),
}


# ---------------------------------------------------------------------------
# Health Check (Unauthenticated)
# ---------------------------------------------------------------------------
@app.get("/health")
def health(db: Session = Depends(get_db)):
    db_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False

    opa_ok = False
    try:
        with httpx.Client(timeout=1.0) as client:
            r = client.get(f"{settings.OPA_URL}/health")
            opa_ok = r.status_code == 200
    except Exception:
        opa_ok = False

    ml_ok = False
    try:
        with httpx.Client(timeout=1.0) as client:
            r = client.get(f"{settings.ML_SERVICE_URL}/health")
            ml_ok = r.status_code == 200 and r.json().get("model_loaded", False)
    except Exception:
        ml_ok = False

    return {
        "status": "healthy" if (db_ok and opa_ok) else "degraded",
        "eval_mode": settings.EVAL_MODE,
        "db_ok": db_ok,
        "opa_ok": opa_ok,
        "ml_ok": ml_ok,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def _format_telemetry_from_ml(body: dict[str, Any] | None) -> dict[str, Any]:
    """Formats real 43-feature BATADAL replay telemetry from the already-fetched ML payload."""
    if isinstance(body, dict) and isinstance(body.get("latest_telemetry"), dict):
        tele = body["latest_telemetry"]
        return {
            "source": "batadal_replay_live",
            "scenario_tag": body.get("scenario_tag"),
            "telemetry_ts": body.get("telemetry_ts"),
            "pressure_j269_m": tele.get("P_J269"),
            "pressure_j300_m": tele.get("P_J300"),
            "pressure_j14_m": tele.get("P_J14"),
            "pressure_j422_m": tele.get("P_J422"),
            "flow_pu1_lps": tele.get("F_PU1"),
            "flow_pu2_lps": tele.get("F_PU2"),
            "flow_pu3_lps": tele.get("F_PU3"),
            "flow_v2_lps": tele.get("F_V2"),
            "tank_levels_m": {f"T{i}": tele.get(f"L_T{i}") for i in range(1, 8)},
            "pump_pu1_status": tele.get("S_PU1"),
            "pump_pu2_status": tele.get("S_PU2"),
            "pump_pu3_status": tele.get("S_PU3"),
            "pump_pu7_status": tele.get("S_PU7"),
            "pump_pu10_status": tele.get("S_PU10"),
            "valve_v2_status": tele.get("S_V2"),
            "top_deviating_sensors": body.get("top_deviating_sensors", []),
            "setpoint_pressure_bar": SIMULATED_WATER_STATE["setpoint_pressure_bar"],
        }
    return {"source": "local_fallback_state", **SIMULATED_WATER_STATE}


def _fetch_live_telemetry_snapshot(ctx: PEPDecisionContext) -> dict[str, Any]:
    """Reuses PEP's already-fetched ML payload (zero duplicate HTTP calls; instant fallback if ML down)."""
    if ctx.process_risk.raw_payload is not None:
        return _format_telemetry_from_ml(ctx.process_risk.raw_payload)
    if ctx.eval_mode == "B3" and ctx.process_risk.stale:
        return {"source": "local_fallback_state", **SIMULATED_WATER_STATE}
    try:
        with httpx.Client(timeout=httpx.Timeout(connect=0.3, read=0.5, write=0.3, pool=0.3)) as client:
            r = client.get(f"{settings.ML_SERVICE_URL}/risk/latest")
            if r.status_code == 200:
                return _format_telemetry_from_ml(r.json())
    except Exception:
        pass
    return {"source": "local_fallback_state", **SIMULATED_WATER_STATE}


def _decision_envelope(ctx: PEPDecisionContext, payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "request_id": ctx.request_id,
        "eval_mode": ctx.eval_mode,
        "decision": ctx.opa_result.get("decision"),
        "reason_code": ctx.opa_result.get("reason_code"),
        "reason": ctx.opa_result.get("reason"),
        "obligations": ctx.opa_result.get("obligations", []),
        "user": {"username": ctx.user.username, "role": ctx.user.role},
        "device": {"id": ctx.device_id, "status": ctx.device_status},
        "process": {"risk": ctx.process_risk.risk, "score": ctx.process_risk.score},
        "maintenance_window_active": ctx.maintenance_window_active,
        "timings_ms": ctx.timings_ms,
        "data": payload,
    }


# ---------------------------------------------------------------------------
# Protected Water Utility OT Endpoints (Read Monitoring — Live BATADAL Telemetry)
# ---------------------------------------------------------------------------
@app.get("/api/water/telemetry")
def get_water_telemetry(request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="water/telemetry", action="read")
    return _decision_envelope(ctx, _fetch_live_telemetry_snapshot(ctx))


@app.get("/api/water/pump/status")
def get_pump_status(request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="water/pump/status", action="read")
    snap = _fetch_live_telemetry_snapshot(ctx)
    return _decision_envelope(ctx, snap)


@app.get("/api/water/pressure")
def get_water_pressure(request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="water/pressure", action="read")
    snap = _fetch_live_telemetry_snapshot(ctx)
    return _decision_envelope(
        ctx,
        {
            "source": snap.get("source"),
            "pressure_j269_m": snap.get("pressure_j269_m"),
            "pressure_j300_m": snap.get("pressure_j300_m"),
            "pressure_j14_m": snap.get("pressure_j14_m"),
            "pressure_j422_m": snap.get("pressure_j422_m"),
        },
    )


@app.get("/api/water/flow")
def get_water_flow(request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="water/flow", action="read")
    snap = _fetch_live_telemetry_snapshot(ctx)
    return _decision_envelope(
        ctx,
        {
            "source": snap.get("source"),
            "flow_pu1_lps": snap.get("flow_pu1_lps"),
            "flow_pu2_lps": snap.get("flow_pu2_lps"),
            "flow_pu3_lps": snap.get("flow_pu3_lps"),
            "flow_v2_lps": snap.get("flow_v2_lps"),
        },
    )


@app.get("/api/water/tanks")
def get_water_tanks(request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="water/tanks", action="read")
    snap = _fetch_live_telemetry_snapshot(ctx)
    return _decision_envelope(
        ctx,
        {
            "source": snap.get("source"),
            "tank_levels_m": snap.get("tank_levels_m", {"T1": snap.get("tank_t1_level_m")}),
        },
    )


@app.get("/api/ml/anomalies")
def get_recent_anomalies(
    request: Request,
    limit: int = Query(default=30, ge=1, le=200),
    db: Session = Depends(get_db),
):
    ctx = enforce_zero_trust(request, db, resource="water/telemetry", action="read")
    rows = db.query(AnomalyLog).order_by(AnomalyLog.created_at.desc()).limit(limit).all()
    return _decision_envelope(
        ctx,
        {
            "count": len(rows),
            "anomalies": [
                {
                    "telemetry_ts": r.telemetry_ts.isoformat(),
                    "anomaly_score": r.anomaly_score,
                    "risk_level": r.risk_level,
                    "model_version": r.model_version,
                    "scenario_tag": r.scenario_tag,
                    "inference_ms": r.inference_ms,
                    "created_at": r.created_at.isoformat(),
                }
                for r in rows
            ],
        },
    )


# ---------------------------------------------------------------------------
# Protected Water Utility OT Endpoints (Operational & Critical Writes)
# ---------------------------------------------------------------------------
class PumpControlPayload(BaseModel):
    pump_pu1_status: int  # 0 or 1


@app.post("/api/water/pump/control")
def control_pump(payload: PumpControlPayload, request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="water/pump/control", action="write")
    SIMULATED_WATER_STATE["pump_pu1_status"] = 1 if payload.pump_pu1_status else 0
    SIMULATED_WATER_STATE["last_updated"] = datetime.now(timezone.utc).isoformat()
    return _decision_envelope(
        ctx,
        {"updated": True, "pump_pu1_status": SIMULATED_WATER_STATE["pump_pu1_status"]},
    )


class PumpConfigPayload(BaseModel):
    setpoint_pressure_bar: float


@app.put("/api/water/pump/configuration")
def update_pump_configuration(payload: PumpConfigPayload, request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="water/pump/configuration", action="write")
    SIMULATED_WATER_STATE["setpoint_pressure_bar"] = payload.setpoint_pressure_bar
    SIMULATED_WATER_STATE["last_updated"] = datetime.now(timezone.utc).isoformat()
    return _decision_envelope(
        ctx,
        {"updated": True, "setpoint_pressure_bar": SIMULATED_WATER_STATE["setpoint_pressure_bar"]},
    )


# ---------------------------------------------------------------------------
# Admin Device Registry, Secure One-Time Token Enrollment & Instant Revocation
# ---------------------------------------------------------------------------
@app.get("/api/devices")
def list_devices(request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="devices/manage", action="read")
    devices = db.query(Device).order_by(Device.device_id).all()
    items = []
    for d in devices:
        certs = [
            {
                "sha256_fingerprint": c.sha256_fingerprint,
                "serial_number": c.serial_number,
                "status": c.status,
                "not_before": c.not_before.isoformat(),
                "not_after": c.not_after.isoformat(),
                "revoked_at": c.revoked_at.isoformat() if c.revoked_at else None,
            }
            for c in d.certificates
        ]
        items.append(
            {
                "device_id": d.device_id,
                "mac_address": d.mac_address,
                "owner": d.owner.username if d.owner else None,
                "status": d.status,
                "enrolled_at": d.enrolled_at.isoformat() if d.enrolled_at else None,
                "revoked_at": d.revoked_at.isoformat() if d.revoked_at else None,
                "certificates": certs,
            }
        )
    return _decision_envelope(ctx, {"devices": items})


class CreateEnrollmentTokenPayload(BaseModel):
    device_id: str
    mac_address: str | None = None
    owner_username: str | None = None
    ttl_minutes: int = 15


@app.post("/api/devices/enrollment-token")
def create_enrollment_token(
    payload: CreateEnrollmentTokenPayload,
    request: Request,
    db: Session = Depends(get_db),
):
    ctx = enforce_zero_trust(request, db, resource="devices/manage", action="write")
    raw_token, token_hash = generate_one_time_token()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=payload.ttl_minutes)

    owner = None
    if payload.owner_username:
        owner = db.query(User).filter(User.username == payload.owner_username).first()

    device = db.query(Device).filter(Device.device_id == payload.device_id).first()
    if device:
        device.mac_address = (payload.mac_address or device.mac_address or "").upper() or None
        if owner:
            device.owner_user_id = owner.id
        device.status = "PENDING"
        device.enrollment_token_hash = token_hash
        device.token_expires_at = expires_at
    else:
        device = Device(
            device_id=payload.device_id,
            mac_address=(payload.mac_address or "").upper() or None,
            owner_user_id=owner.id if owner else None,
            status="PENDING",
            enrollment_token_hash=token_hash,
            token_expires_at=expires_at,
        )
        db.add(device)
    db.commit()

    return _decision_envelope(
        ctx,
        {
            "device_id": device.device_id,
            "enrollment_token": raw_token,
            "expires_at": expires_at.isoformat(),
            "note": "Deliver this single-use token out-of-band to the device agent to submit its CSR.",
        },
    )


class EnrollCSRPayload(BaseModel):
    device_id: str
    enrollment_token: str
    csr_pem: str


@app.post("/api/devices/enroll-csr")
def enroll_device_csr(payload: EnrollCSRPayload, request: Request, db: Session = Depends(get_db)):
    """Bootstrap endpoint for unenrolled devices authenticated via Admin's single-use enrollment token."""
    if request.headers.get("X-Proxy-Secret") != settings.PROXY_SHARED_SECRET:
        raise HTTPException(status_code=403, detail="Requests must pass through Nginx gateway.")

    device = db.query(Device).filter(Device.device_id == payload.device_id).first()
    now = datetime.now(timezone.utc)
    if (
        not device
        or not device.enrollment_token_hash
        or device.enrollment_token_hash != hash_token(payload.enrollment_token)
        or (device.token_expires_at and device.token_expires_at < now)
    ):
        raise HTTPException(status_code=403, detail="Invalid or expired enrollment token.")

    try:
        cert_pem, meta = sign_device_csr(payload.csr_pem, expected_device_id=device.device_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    cert = Certificate(
        device_id=device.id,
        sha256_fingerprint=meta["sha256_fingerprint"],
        serial_number=meta["serial_number"],
        subject_cn=meta["subject_cn"],
        issuer=meta["issuer"],
        not_before=meta["not_before"],
        not_after=meta["not_after"],
        status="VALID",
    )
    db.add(cert)
    device.status = "ACTIVE"
    device.enrolled_at = now
    device.revoked_at = None
    device.enrollment_token_hash = None  # Single-use token consumed!
    device.token_expires_at = None
    db.commit()

    return {
        "device_id": device.device_id,
        "status": "ACTIVE",
        "sha256_fingerprint": meta["sha256_fingerprint"],
        "serial_number": meta["serial_number"],
        "certificate_pem": cert_pem,
    }


@app.post("/api/devices/{device_id}/revoke")
def revoke_device(device_id: str, request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="devices/manage", action="write")
    device = db.query(Device).filter(Device.device_id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail=f"Device '{device_id}' not found.")

    now = datetime.now(timezone.utc)
    device.status = "REVOKED"
    device.revoked_at = now
    for c in device.certificates:
        if c.status == "VALID":
            c.status = "REVOKED"
            c.revoked_at = now
    db.commit()
    regenerate_crl(db)

    return _decision_envelope(
        ctx,
        {"device_id": device.device_id, "status": "REVOKED", "revoked_at": now.isoformat(), "crl_updated": True},
    )


@app.post("/api/devices/{device_id}/suspend")
def suspend_device(device_id: str, request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="devices/manage", action="write")
    device = db.query(Device).filter(Device.device_id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail=f"Device '{device_id}' not found.")

    device.status = "SUSPENDED"
    db.commit()
    return _decision_envelope(ctx, {"device_id": device.device_id, "status": "SUSPENDED"})


@app.post("/api/devices/{device_id}/reactivate")
def reactivate_device(device_id: str, request: Request, db: Session = Depends(get_db)):
    """Lab helper endpoint so test runs can restore DEV-001 after T6 revocation tests."""
    ctx = enforce_zero_trust(request, db, resource="devices/manage", action="write")
    device = db.query(Device).filter(Device.device_id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail=f"Device '{device_id}' not found.")

    device.status = "ACTIVE"
    device.revoked_at = None
    for c in device.certificates:
        c.status = "VALID"
        c.revoked_at = None
    db.commit()
    regenerate_crl(db)
    return _decision_envelope(ctx, {"device_id": device.device_id, "status": "ACTIVE"})


# ---------------------------------------------------------------------------
# Governance: Maintenance Windows & Supervisor Approval Queue
# ---------------------------------------------------------------------------
@app.get("/api/governance/windows")
def list_windows(request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="governance/windows", action="read")
    rows = db.query(MaintenanceWindow).all()
    return _decision_envelope(
        ctx,
        {
            "windows": [
                {
                    "id": str(w.id),
                    "name": w.name,
                    "start_time": w.start_time.isoformat(),
                    "end_time": w.end_time.isoformat(),
                    "is_active": w.is_active,
                    "allowed_resources": w.allowed_resources,
                }
                for w in rows
            ]
        },
    )


class ToggleWindowPayload(BaseModel):
    is_active: bool


@app.post("/api/governance/windows/toggle")
def toggle_windows(payload: ToggleWindowPayload, request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="governance/windows", action="write")
    rows = db.query(MaintenanceWindow).all()
    for w in rows:
        w.is_active = payload.is_active
    db.commit()
    return _decision_envelope(ctx, {"maintenance_windows_active": payload.is_active, "updated_count": len(rows)})


@app.get("/api/governance/approvals")
def list_approvals(request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="governance/approvals", action="read")
    rows = db.query(ApprovalRequest).order_by(ApprovalRequest.created_at.desc()).limit(50).all()
    return _decision_envelope(
        ctx,
        {
            "approvals": [
                {
                    "id": str(r.id),
                    "requester_username": r.requester_username,
                    "device_id": r.device_id,
                    "resource": r.resource,
                    "action": r.action,
                    "risk_level": r.risk_level,
                    "status": r.status,
                    "reviewed_by_username": r.reviewed_by_username,
                    "created_at": r.created_at.isoformat(),
                }
                for r in rows
            ]
        },
    )


@app.post("/api/governance/approvals/{approval_id}/approve")
def approve_request(approval_id: str, request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="governance/approvals", action="write")
    req = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
    if not req or req.status != "PENDING":
        raise HTTPException(status_code=404, detail="Pending approval request not found.")

    raw_token, token_hash = generate_one_time_token()
    now = datetime.now(timezone.utc)
    req.status = "APPROVED"
    req.reviewed_by_username = ctx.user.username
    req.reviewed_at = now
    req.approval_token_hash = token_hash
    req.expires_at = now + timedelta(minutes=10)
    db.commit()

    return _decision_envelope(
        ctx,
        {
            "approval_id": str(req.id),
            "status": "APPROVED",
            "approval_token": raw_token,
            "expires_at": req.expires_at.isoformat(),
        },
    )


# ---------------------------------------------------------------------------
# UI Session & Diagnostic Context (Does NOT grant OT data — reports verified identity/mTLS state)
# ---------------------------------------------------------------------------
@app.get("/api/me/context")
def get_my_context(request: Request, db: Session = Depends(get_db)):
    if request.headers.get("X-Proxy-Secret") != settings.PROXY_SHARED_SECRET:
        raise HTTPException(status_code=403, detail="Requests must pass through Nginx gateway.")

    user_ctx = verify_bearer_token(request.headers.get("Authorization"))
    cert_ctx = verify_client_cert_from_headers(
        request.headers.get("X-Client-Verify"),
        request.headers.get("X-Client-Escaped-Cert"),
    )

    device_id = cert_ctx.subject_cn or "UNKNOWN"
    device_status = "UNKNOWN"
    cert_registry_status = "UNREGISTERED"
    mac_address = None
    if cert_ctx.sha256_fingerprint:
        cert_row = (
            db.query(Certificate)
            .filter(Certificate.sha256_fingerprint == cert_ctx.sha256_fingerprint)
            .first()
        )
        if cert_row and cert_row.device:
            device_id = cert_row.device.device_id
            device_status = cert_row.device.status
            cert_registry_status = cert_row.status
            mac_address = cert_row.device.mac_address

    risk_ctx = fetch_latest_process_risk()
    now = datetime.now(timezone.utc)
    active_win = (
        db.query(MaintenanceWindow)
        .filter(
            MaintenanceWindow.is_active.is_(True),
            MaintenanceWindow.start_time <= now,
            MaintenanceWindow.end_time >= now,
        )
        .first()
    )

    return {
        "eval_mode": settings.EVAL_MODE,
        "gateway_port": request.headers.get("X-Gateway-Port", "443"),
        "user": {
            "authenticated": user_ctx.authenticated,
            "username": user_ctx.username,
            "role": user_ctx.role,
            "fresh_step_up": user_ctx.fresh_step_up,
            "error": user_ctx.error,
        },
        "device": {
            "presented": cert_ctx.presented,
            "authenticated": cert_ctx.authenticated,
            "certificate_valid": cert_ctx.certificate_valid and cert_registry_status == "VALID",
            "device_id": device_id,
            "status": device_status,
            "cert_registry_status": cert_registry_status,
            "sha256_fingerprint": cert_ctx.sha256_fingerprint,
            "serial_number": cert_ctx.serial_number,
            "not_after": cert_ctx.not_after.isoformat() if cert_ctx.not_after else None,
            "mac_address": mac_address,
            "cert_error": cert_ctx.error,
        },
        "process": {
            "risk": risk_ctx.risk,
            "score": risk_ctx.score,
            "model_version": risk_ctx.model_version,
            "stale": risk_ctx.stale,
            "scenario_tag": (risk_ctx.raw_payload or {}).get("scenario_tag"),
            "risk_thresholds": (risk_ctx.raw_payload or {}).get("risk_thresholds"),
        },
        "maintenance_window_active": active_win is not None,
    }


@app.get("/api/dashboard/summary")
def get_dashboard_summary(request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="water/telemetry", action="read")
    total_devices = db.query(Device).count()
    active_devices = db.query(Device).filter(Device.status == "ACTIVE").count()
    revoked_devices = db.query(Device).filter(Device.status == "REVOKED").count()
    suspended_devices = db.query(Device).filter(Device.status == "SUSPENDED").count()
    pending_approvals = db.query(ApprovalRequest).filter(ApprovalRequest.status == "PENDING").count()
    total_requests = db.query(AccessLog).count()
    allowed_requests = db.query(AccessLog).filter(AccessLog.opa_decision.in_(["ALLOW", "RESTRICT"])).count()
    denied_requests = db.query(AccessLog).filter(AccessLog.opa_decision.in_(["DENY", "MANUAL_REVIEW", "STEP_UP_AUTH"])).count()

    return _decision_envelope(
        ctx,
        {
            "devices": {
                "total": total_devices,
                "active": active_devices,
                "revoked": revoked_devices,
                "suspended": suspended_devices,
            },
            "approvals": {"pending": pending_approvals},
            "requests": {
                "total": total_requests,
                "allowed": allowed_requests,
                "denied_or_gated": denied_requests,
            },
            "telemetry": _fetch_live_telemetry_snapshot(ctx),
        },
    )


class TriggerScenarioPayload(BaseModel):
    scenario: str


@app.post("/api/simulator/scenario")
def trigger_simulator_scenario(
    payload: TriggerScenarioPayload,
    request: Request,
    db: Session = Depends(get_db),
):
    """Protected Admin/Supervisor endpoint to switch live BATADAL C-Town replay scenario."""
    ctx = enforce_zero_trust(request, db, resource="governance/approvals", action="write")
    try:
        with httpx.Client(timeout=10.0) as client:
            r = client.post(f"{settings.ML_SERVICE_URL}/scenario/{payload.scenario}")
            if r.status_code != 200:
                raise HTTPException(status_code=r.status_code, detail=r.text)
            ml_res = r.json()
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"ML service unreachable: {exc}")
    return _decision_envelope(ctx, {"scenario": payload.scenario, "ml_result": ml_res})


@app.post("/api/governance/approvals/{approval_id}/reject")
def reject_request(approval_id: str, request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="governance/approvals", action="write")
    req = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
    if not req or req.status != "PENDING":
        raise HTTPException(status_code=404, detail="Pending approval request not found.")
    req.status = "REJECTED"
    req.reviewed_by_username = ctx.user.username
    req.reviewed_at = datetime.now(timezone.utc)
    db.commit()
    return _decision_envelope(ctx, {"approval_id": str(req.id), "status": "REJECTED"})


@app.get("/api/audit/my-logs")
def get_my_audit_logs(
    request: Request,
    limit: int = Query(default=30, ge=1, le=200),
    db: Session = Depends(get_db),
):
    ctx = enforce_zero_trust(request, db, resource="water/telemetry", action="read")
    rows = (
        db.query(AccessLog)
        .filter(AccessLog.username == ctx.user.username)
        .order_by(AccessLog.created_at.desc())
        .limit(limit)
        .all()
    )
    return _decision_envelope(
        ctx,
        {
            "count": len(rows),
            "logs": [
                {
                    "request_id": r.request_id,
                    "eval_mode": r.eval_mode,
                    "device_id": r.device_id,
                    "resource": r.resource,
                    "action": r.action,
                    "process_risk": r.process_risk,
                    "anomaly_score": r.anomaly_score,
                    "opa_decision": r.opa_decision,
                    "reason_code": r.reason_code,
                    "latency_total_ms": r.latency_total_ms,
                    "created_at": r.created_at.isoformat(),
                }
                for r in rows
            ],
        },
    )


# ---------------------------------------------------------------------------
# Audit Logs (Admin Read)
# ---------------------------------------------------------------------------
@app.get("/api/audit/logs")
def get_audit_logs(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    db: Session = Depends(get_db),
):
    ctx = enforce_zero_trust(request, db, resource="audit/logs", action="read")
    rows = db.query(AccessLog).order_by(AccessLog.created_at.desc()).limit(limit).all()
    return _decision_envelope(
        ctx,
        {
            "count": len(rows),
            "logs": [
                {
                    "request_id": r.request_id,
                    "eval_mode": r.eval_mode,
                    "scenario_id": r.scenario_id,
                    "gateway_port": r.gateway_port,
                    "username": r.username,
                    "user_role": r.user_role,
                    "device_id": r.device_id,
                    "resource": r.resource,
                    "action": r.action,
                    "process_risk": r.process_risk,
                    "opa_decision": r.opa_decision,
                    "reason_code": r.reason_code,
                    "latency_total_ms": r.latency_total_ms,
                    "created_at": r.created_at.isoformat(),
                }
                for r in rows
            ],
        },
    )
