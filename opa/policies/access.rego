package water.access

import rego.v1

policy_version := "v1.0.0"

# ---------------------------------------------------------------------------
# Resource sensitivity taxonomy
# ---------------------------------------------------------------------------
resource_category := "READ_MONITORING" if {
    input.request.resource in {
        "water/pressure",
        "water/flow",
        "water/tanks",
        "water/pump/status",
        "water/telemetry",
    }
} else := "OPERATIONAL_WRITE" if {
    input.request.resource == "water/pump/control"
} else := "CRITICAL_CONFIG_WRITE" if {
    input.request.resource in {
        "water/pump/configuration",
        "water/valve/override",
    }
} else := "ADMIN_MGMT" if {
    input.request.resource in {
        "devices/manage",
        "governance/windows",
        "audit/logs",
    }
} else := "SUPERVISOR_MGMT" if {
    input.request.resource == "governance/approvals"
} else := "UNKNOWN"

# ---------------------------------------------------------------------------
# Fine-grained RBAC + action validation
# ---------------------------------------------------------------------------
role_permitted if {
    input.user.role == "ADMIN"
    resource_category in {"ADMIN_MGMT", "READ_MONITORING", "SUPERVISOR_MGMT"}
}

role_permitted if {
    input.user.role == "SUPERVISOR"
    resource_category == "READ_MONITORING"
    input.request.action == "read"
}

role_permitted if {
    input.user.role == "SUPERVISOR"
    resource_category == "SUPERVISOR_MGMT"
}

role_permitted if {
    input.user.role == "TECHNICIAN"
    resource_category == "READ_MONITORING"
    input.request.action == "read"
}

role_permitted if {
    input.user.role == "TECHNICIAN"
    resource_category in {"OPERATIONAL_WRITE", "CRITICAL_CONFIG_WRITE"}
    input.request.action == "write"
}

# Normalize risk (fail-safe to UNKNOWN if missing/invalid)
normalized_risk := r if {
    r := input.process.risk
    r in {"LOW", "MEDIUM", "HIGH", "UNKNOWN"}
} else := "UNKNOWN"

# ---------------------------------------------------------------------------
# Complete B3 Graduated Risk-Aware Zero Trust Decision
# Hard Security Invariants ALWAYS run first; LOW risk can NEVER override them.
# ---------------------------------------------------------------------------
result := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "USER_UNAUTHENTICATED",
    "reason": "User is not authenticated with a valid Keycloak token.",
    "obligations": [],
    "policy_version": policy_version,
} if {
    not input.user.authenticated
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "DEVICE_MTLS_FAILED",
    "reason": "Device failed cryptographic mTLS private-key verification or presented no client certificate.",
    "obligations": ["ENROLL_DEVICE"],
    "policy_version": policy_version,
} if {
    not input.device.authenticated
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "DEVICE_NOT_ACTIVE",
    "reason": sprintf("Device status in registry is '%v' (must be ACTIVE).", [object.get(input.device, "status", "UNKNOWN")]),
    "obligations": ["CONTACT_ADMIN"],
    "policy_version": policy_version,
} if {
    input.device.status != "ACTIVE"
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "CERT_INVALID",
    "reason": "Device X.509 certificate is expired, untrusted, or lacks clientAuth EKU.",
    "obligations": ["RENEW_CERTIFICATE"],
    "policy_version": policy_version,
} if {
    not input.device.certificate_valid
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "ROLE_OR_ACTION_FORBIDDEN",
    "reason": sprintf("Role '%v' is not permitted to perform '%v' on '%v'.", [
        object.get(input.user, "role", "NONE"),
        object.get(input.request, "action", "NONE"),
        object.get(input.request, "resource", "NONE"),
    ]),
    "obligations": [],
    "policy_version": policy_version,
} if {
    not role_permitted
} else := {
    "decision": "ALLOW",
    "allow": true,
    "reason_code": "SUPERVISOR_APPROVED_OVERRIDE",
    "reason": "Sensitive write permitted via valid single-use Supervisor approval token.",
    "obligations": ["CONSUME_APPROVAL_TOKEN", "ENHANCED_AUDIT"],
    "policy_version": policy_version,
} if {
    resource_category in {"OPERATIONAL_WRITE", "CRITICAL_CONFIG_WRITE"}
    object.get(input.context, "approved_token_valid", false) == true
    normalized_risk != "UNKNOWN"
} else := {
    "decision": "STEP_UP_AUTH",
    "allow": false,
    "reason_code": "HIGH_RISK_ADMIN_STEP_UP",
    "reason": "High water-process risk requires fresh step-up authentication for administrative actions.",
    "obligations": ["REQUIRE_FRESH_MFA"],
    "policy_version": policy_version,
} if {
    resource_category in {"ADMIN_MGMT", "SUPERVISOR_MGMT"}
    normalized_risk == "HIGH"
    not object.get(input.context, "fresh_step_up", false)
} else := {
    "decision": "ALLOW",
    "allow": true,
    "reason_code": "ADMIN_OR_SUPERVISOR_ALLOW",
    "reason": "Authorized administrative/supervisory operation permitted (preserved during ML fallback for incident response).",
    "obligations": [],
    "policy_version": policy_version,
} if {
    resource_category in {"ADMIN_MGMT", "SUPERVISOR_MGMT"}
} else := {
    "decision": "RESTRICT",
    "allow": true,
    "reason_code": "HIGH_RISK_READ_ONLY_MONITORING",
    "reason": "Read-only monitoring preserved during HIGH water-process anomaly; sensitive writes restricted.",
    "obligations": ["READ_ONLY_MODE", "WRITES_LOCKED"],
    "policy_version": policy_version,
} if {
    resource_category == "READ_MONITORING"
    normalized_risk == "HIGH"
} else := {
    "decision": "ALLOW",
    "allow": true,
    "reason_code": "ML_UNAVAILABLE_READ_FALLBACK",
    "reason": "ML risk service unavailable/stale; safe read-only monitoring allowed under logged fallback.",
    "obligations": ["LOG_ML_FALLBACK"],
    "policy_version": policy_version,
} if {
    resource_category == "READ_MONITORING"
    normalized_risk == "UNKNOWN"
} else := {
    "decision": "ALLOW",
    "allow": true,
    "reason_code": "MEDIUM_RISK_READ_FLAGGED",
    "reason": "Read-only monitoring allowed under MEDIUM risk with audit flag.",
    "obligations": ["AUDIT_FLAGGED"],
    "policy_version": policy_version,
} if {
    resource_category == "READ_MONITORING"
    normalized_risk == "MEDIUM"
} else := {
    "decision": "ALLOW",
    "allow": true,
    "reason_code": "LOW_RISK_READ_ALLOW",
    "reason": "Verified user and active device granted read-only telemetry access under LOW risk.",
    "obligations": [],
    "policy_version": policy_version,
} if {
    resource_category == "READ_MONITORING"
    normalized_risk == "LOW"
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "ML_UNAVAILABLE_FAIL_SAFE_DENY",
    "reason": "ML process risk is UNKNOWN (unavailable or stale); fail-safe blocks write operations.",
    "obligations": ["CHECK_ML_SERVICE"],
    "policy_version": policy_version,
} if {
    resource_category in {"OPERATIONAL_WRITE", "CRITICAL_CONFIG_WRITE"}
    normalized_risk == "UNKNOWN"
} else := {
    "decision": "MANUAL_REVIEW",
    "allow": false,
    "reason_code": "HIGH_RISK_OPERATIONAL_WRITE_REVIEW",
    "reason": "HIGH water-process anomaly detected; operational write requires Supervisor approval.",
    "obligations": ["CREATE_APPROVAL_REQUEST"],
    "policy_version": policy_version,
} if {
    resource_category == "OPERATIONAL_WRITE"
    normalized_risk == "HIGH"
} else := {
    "decision": "ALLOW",
    "allow": true,
    "reason_code": "MEDIUM_RISK_STEP_UP_VERIFIED",
    "reason": "Operational write allowed under MEDIUM risk after fresh step-up authentication.",
    "obligations": ["ENHANCED_AUDIT"],
    "policy_version": policy_version,
} if {
    resource_category == "OPERATIONAL_WRITE"
    normalized_risk == "MEDIUM"
    object.get(input.context, "fresh_step_up", false) == true
} else := {
    "decision": "STEP_UP_AUTH",
    "allow": false,
    "reason_code": "MEDIUM_RISK_STEP_UP_REQUIRED",
    "reason": "MEDIUM process risk requires fresh step-up authentication for operational write.",
    "obligations": ["REQUIRE_FRESH_MFA"],
    "policy_version": policy_version,
} if {
    resource_category == "OPERATIONAL_WRITE"
    normalized_risk == "MEDIUM"
} else := {
    "decision": "ALLOW",
    "allow": true,
    "reason_code": "LOW_RISK_OPERATIONAL_WRITE_ALLOW",
    "reason": "Operational write permitted inside active maintenance window under LOW process risk.",
    "obligations": [],
    "policy_version": policy_version,
} if {
    resource_category == "OPERATIONAL_WRITE"
    normalized_risk == "LOW"
    object.get(input.context, "maintenance_window", false) == true
} else := {
    "decision": "MANUAL_REVIEW",
    "allow": false,
    "reason_code": "OUTSIDE_MAINTENANCE_WINDOW_REVIEW",
    "reason": "Operational write outside scheduled maintenance window requires Supervisor approval.",
    "obligations": ["CREATE_APPROVAL_REQUEST"],
    "policy_version": policy_version,
} if {
    resource_category == "OPERATIONAL_WRITE"
    normalized_risk == "LOW"
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "HIGH_RISK_CRITICAL_WRITE_BLOCKED",
    "reason": "Critical configuration write blocked during HIGH water-process anomaly.",
    "obligations": ["READ_ONLY_MODE", "ESCALATE_SUPERVISOR"],
    "policy_version": policy_version,
} if {
    resource_category == "CRITICAL_CONFIG_WRITE"
    normalized_risk == "HIGH"
} else := {
    "decision": "MANUAL_REVIEW",
    "allow": false,
    "reason_code": "MEDIUM_RISK_CRITICAL_REVIEW_REQUIRED",
    "reason": "Critical configuration write under MEDIUM risk requires Supervisor approval.",
    "obligations": ["CREATE_APPROVAL_REQUEST"],
    "policy_version": policy_version,
} if {
    resource_category == "CRITICAL_CONFIG_WRITE"
    normalized_risk == "MEDIUM"
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "OUTSIDE_MAINTENANCE_WINDOW_DENY",
    "reason": "Critical configuration write is forbidden outside an approved maintenance window.",
    "obligations": ["SCHEDULE_MAINTENANCE_WINDOW"],
    "policy_version": policy_version,
} if {
    resource_category == "CRITICAL_CONFIG_WRITE"
    normalized_risk == "LOW"
    not object.get(input.context, "maintenance_window", false)
} else := {
    "decision": "ALLOW",
    "allow": true,
    "reason_code": "LOW_RISK_CRITICAL_WRITE_ALLOW",
    "reason": "Critical configuration write permitted inside maintenance window under LOW risk.",
    "obligations": ["ENHANCED_AUDIT"],
    "policy_version": policy_version,
} if {
    resource_category == "CRITICAL_CONFIG_WRITE"
    normalized_risk == "LOW"
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "DEFAULT_DENY",
    "reason": "Request did not satisfy any Zero Trust policy rule.",
    "obligations": [],
    "policy_version": policy_version,
}
