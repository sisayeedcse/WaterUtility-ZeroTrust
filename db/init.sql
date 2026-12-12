-- Create separate database for Keycloak persistence on the shared Postgres container
CREATE DATABASE keycloak_db;

-- Ensure we are inside water_utility_db
\connect water_utility_db;

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. Users (synced / mapped with Keycloak)
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    keycloak_sub VARCHAR(128) UNIQUE,
    username VARCHAR(100) UNIQUE NOT NULL,
    role VARCHAR(30) NOT NULL CHECK (role IN ('ADMIN', 'TECHNICIAN', 'SUPERVISOR')),
    status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Device Registry
CREATE TABLE IF NOT EXISTS devices (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    device_id VARCHAR(100) UNIQUE NOT NULL,
    mac_address VARCHAR(32),
    owner_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'PENDING'
        CHECK (status IN ('PENDING', 'ACTIVE', 'SUSPENDED', 'REVOKED', 'EXPIRED')),
    enrollment_token_hash VARCHAR(128),
    token_expires_at TIMESTAMPTZ,
    enrolled_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);
CREATE INDEX IF NOT EXISTS idx_devices_mac ON devices(mac_address);

-- 3. Certificates (Normalized; stores SHA-256 fingerprint computed from X.509 PEM)
CREATE TABLE IF NOT EXISTS certificates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    sha256_fingerprint VARCHAR(64) UNIQUE NOT NULL,
    serial_number VARCHAR(128) UNIQUE NOT NULL,
    subject_cn VARCHAR(150) NOT NULL,
    issuer VARCHAR(255) NOT NULL,
    not_before TIMESTAMPTZ NOT NULL,
    not_after TIMESTAMPTZ NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'VALID'
        CHECK (status IN ('VALID', 'REVOKED', 'EXPIRED')),
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_certificates_fp ON certificates(sha256_fingerprint);
CREATE INDEX IF NOT EXISTS idx_certificates_device ON certificates(device_id);

-- 4. Maintenance Windows (supports T9 & context-aware OPA policies)
CREATE TABLE IF NOT EXISTS maintenance_windows (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(150) NOT NULL,
    start_time TIMESTAMPTZ NOT NULL,
    end_time TIMESTAMPTZ NOT NULL,
    allowed_resources TEXT NOT NULL DEFAULT 'pump/control,pump/configuration,valve/override',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. Supervisor Approval Requests (supports MANUAL_REVIEW graduated OPA decision)
CREATE TABLE IF NOT EXISTS approval_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    requester_username VARCHAR(100) NOT NULL,
    device_id VARCHAR(100) NOT NULL,
    resource VARCHAR(150) NOT NULL,
    action VARCHAR(50) NOT NULL,
    risk_level VARCHAR(20) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'PENDING'
        CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'CONSUMED')),
    reviewed_by_username VARCHAR(100),
    approval_token_hash VARCHAR(128),
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reviewed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_approvals_status ON approval_requests(status);

-- 6. ML Anomaly Telemetry Logs (populated by Sprint 2 ML Risk Service)
CREATE TABLE IF NOT EXISTS anomaly_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    telemetry_ts TIMESTAMPTZ NOT NULL,
    anomaly_score DOUBLE PRECISION NOT NULL,
    risk_level VARCHAR(20) NOT NULL CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'UNKNOWN')),
    model_version VARCHAR(64) NOT NULL,
    scenario_tag VARCHAR(64),
    inference_ms DOUBLE PRECISION,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_anomaly_logs_created ON anomaly_logs(created_at DESC);

-- 7. Immutable Access Audit Logs (captures all Chapter 5 thesis evaluation metrics)
CREATE TABLE IF NOT EXISTS access_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    request_id VARCHAR(64) NOT NULL,
    eval_mode VARCHAR(20) NOT NULL,
    scenario_id VARCHAR(32),
    session_id VARCHAR(64),
    gateway_port VARCHAR(10),
    user_sub VARCHAR(128),
    username VARCHAR(100),
    user_role VARCHAR(30),
    device_id VARCHAR(100),
    cert_fingerprint VARCHAR(64),
    resource VARCHAR(150) NOT NULL,
    action VARCHAR(50) NOT NULL,
    process_risk VARCHAR(20) NOT NULL,
    anomaly_score DOUBLE PRECISION,
    maintenance_window_active BOOLEAN NOT NULL DEFAULT FALSE,
    opa_decision VARCHAR(30) NOT NULL,
    reason_code VARCHAR(80) NOT NULL,
    reason TEXT,
    policy_version VARCHAR(32),
    latency_total_ms DOUBLE PRECISION,
    latency_jwt_ms DOUBLE PRECISION,
    latency_registry_ms DOUBLE PRECISION,
    latency_ml_ms DOUBLE PRECISION,
    latency_opa_ms DOUBLE PRECISION,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_access_logs_created ON access_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_access_logs_eval ON access_logs(eval_mode, scenario_id);

-- Initial Seed Users (matching keycloak/realm-export.json)
INSERT INTO users (username, role, status) VALUES
    ('admin1', 'ADMIN', 'ACTIVE'),
    ('technician1', 'TECHNICIAN', 'ACTIVE'),
    ('supervisor1', 'SUPERVISOR', 'ACTIVE')
ON CONFLICT (username) DO NOTHING;

-- Initial Active Maintenance Window (24h window around startup; toggleable via Admin API for T9)
INSERT INTO maintenance_windows (name, start_time, end_time, allowed_resources, is_active)
VALUES (
    'Scheduled Routine Water Utility Maintenance',
    NOW() - INTERVAL '1 hour',
    NOW() + INTERVAL '365 days',
    'pump/control,pump/configuration,valve/override',
    TRUE
);
