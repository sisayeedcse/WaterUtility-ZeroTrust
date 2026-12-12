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
from app.models import AccessLog, ApprovalRequest, Certificate, Device, MaintenanceWindow, User
from app.services.pep import PEPDecisionContext, enforce_zero_trust
from app.services.pki_ca import generate_one_time_token, hash_token, regenerate_crl, sign_device_csr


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

    return {
        "status": "healthy" if (db_ok and opa_ok) else "degraded",
        "eval_mode": settings.EVAL_MODE,
        "db_ok": db_ok,
        "opa_ok": opa_ok,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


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
# Protected Water Utility OT Endpoints (Read Monitoring)
# ---------------------------------------------------------------------------
@app.get("/api/water/pump/status")
def get_pump_status(request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="water/pump/status", action="read")
    return _decision_envelope(
        ctx,
        {
            "pump_pu1_status": SIMULATED_WATER_STATE["pump_pu1_status"],
            "flow_pu1_lps": SIMULATED_WATER_STATE["flow_pu1_lps"],
            "pressure_j269_m": SIMULATED_WATER_STATE["pressure_j269_m"],
            "tank_t1_level_m": SIMULATED_WATER_STATE["tank_t1_level_m"],
        },
    )


@app.get("/api/water/pressure")
def get_water_pressure(request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="water/pressure", action="read")
    return _decision_envelope(ctx, {"pressure_j269_m": SIMULATED_WATER_STATE["pressure_j269_m"]})


@app.get("/api/water/flow")
def get_water_flow(request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="water/flow", action="read")
    return _decision_envelope(ctx, {"flow_pu1_lps": SIMULATED_WATER_STATE["flow_pu1_lps"]})


@app.get("/api/water/tanks")
def get_water_tanks(request: Request, db: Session = Depends(get_db)):
    ctx = enforce_zero_trust(request, db, resource="water/tanks", action="read")
    return _decision_envelope(ctx, {"tank_t1_level_m": SIMULATED_WATER_STATE["tank_t1_level_m"]})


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
