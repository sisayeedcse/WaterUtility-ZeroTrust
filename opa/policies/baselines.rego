package water.baselines

import rego.v1
import data.water.access

policy_version := "v1.0.0-baselines"

coarse_role_permitted if {
    access.resource_category == "ADMIN_MGMT"
    input.user.role == "ADMIN"
}

coarse_role_permitted if {
    access.resource_category == "SUPERVISOR_MGMT"
    input.user.role in {"ADMIN", "SUPERVISOR"}
}

# Coarse access: any authenticated user (ADMIN/TECHNICIAN/SUPERVISOR) can access water OT resources
coarse_role_permitted if {
    access.resource_category in {"READ_MONITORING", "OPERATIONAL_WRITE", "CRITICAL_CONFIG_WRITE"}
    input.user.role in {"ADMIN", "TECHNICIAN", "SUPERVISOR"}
}

# ---------------------------------------------------------------------------
# B0 — User Authentication + Basic Coarse Role Check (No Device Check, No ML)
# ---------------------------------------------------------------------------
b0_result := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "B0_USER_UNAUTHENTICATED",
    "reason": "User not authenticated.",
    "obligations": [],
    "policy_version": policy_version,
} if {
    not input.user.authenticated
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "B0_COARSE_ROLE_DENIED",
    "reason": "User role does not have coarse access to this resource.",
    "obligations": [],
    "policy_version": policy_version,
} if {
    not coarse_role_permitted
} else := {
    "decision": "ALLOW",
    "allow": true,
    "reason_code": "B0_USER_ONLY_ALLOW",
    "reason": "Allowed under B0 user-only baseline.",
    "obligations": [],
    "policy_version": policy_version,
}

# ---------------------------------------------------------------------------
# B1 — User Authentication + Controlled Local-LAN MAC-Only Check (No mTLS)
# ---------------------------------------------------------------------------
b1_result := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "B1_USER_UNAUTHENTICATED",
    "reason": "User not authenticated.",
    "obligations": [],
    "policy_version": policy_version,
} if {
    not input.user.authenticated
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "B1_MAC_NOT_REGISTERED",
    "reason": "Reported local-LAN MAC address is not registered.",
    "obligations": [],
    "policy_version": policy_version,
} if {
    not object.get(input.device, "mac_matched", false)
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "B1_COARSE_ROLE_DENIED",
    "reason": "User role does not have coarse access to this resource.",
    "obligations": [],
    "policy_version": policy_version,
} if {
    not coarse_role_permitted
} else := {
    "decision": "ALLOW",
    "allow": true,
    "reason_code": "B1_MAC_ONLY_ALLOW",
    "reason": "Allowed under B1 local-LAN MAC-only baseline.",
    "obligations": [],
    "policy_version": policy_version,
}

# ---------------------------------------------------------------------------
# B2-COARSE — Ablation: User + mTLS Cert + Registry (Coarse Access, No Resource OPA)
# ---------------------------------------------------------------------------
b2_coarse_result := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "USER_UNAUTHENTICATED",
    "reason": "User not authenticated.",
    "obligations": [],
    "policy_version": policy_version,
} if {
    not input.user.authenticated
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "DEVICE_MTLS_FAILED",
    "reason": "Cryptographic mTLS device authentication failed.",
    "obligations": [],
    "policy_version": policy_version,
} if {
    not input.device.authenticated
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "DEVICE_NOT_ACTIVE",
    "reason": "Device is not ACTIVE in registry.",
    "obligations": [],
    "policy_version": policy_version,
} if {
    input.device.status != "ACTIVE"
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "CERT_INVALID",
    "reason": "Device certificate is invalid or expired.",
    "obligations": [],
    "policy_version": policy_version,
} if {
    not input.device.certificate_valid
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "B2_COARSE_ROLE_DENIED",
    "reason": "User role does not have coarse access.",
    "obligations": [],
    "policy_version": policy_version,
} if {
    not coarse_role_permitted
} else := {
    "decision": "ALLOW",
    "allow": true,
    "reason_code": "B2_COARSE_DEVICE_ALLOW",
    "reason": "Allowed under B2-coarse device-authenticated baseline.",
    "obligations": [],
    "policy_version": policy_version,
}

# ---------------------------------------------------------------------------
# B2 — Static Device-Aware Zero Trust (mTLS + Registry + Resource/Window OPA, NO ML)
# ---------------------------------------------------------------------------
b2_result := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "USER_UNAUTHENTICATED",
    "reason": "User not authenticated.",
    "obligations": [],
    "policy_version": policy_version,
} if {
    not input.user.authenticated
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "DEVICE_MTLS_FAILED",
    "reason": "Cryptographic mTLS device authentication failed.",
    "obligations": ["ENROLL_DEVICE"],
    "policy_version": policy_version,
} if {
    not input.device.authenticated
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "DEVICE_NOT_ACTIVE",
    "reason": "Device is not ACTIVE in registry.",
    "obligations": ["CONTACT_ADMIN"],
    "policy_version": policy_version,
} if {
    input.device.status != "ACTIVE"
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "CERT_INVALID",
    "reason": "Device X.509 certificate is invalid, untrusted, or expired.",
    "obligations": ["RENEW_CERTIFICATE"],
    "policy_version": policy_version,
} if {
    not input.device.certificate_valid
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "ROLE_OR_ACTION_FORBIDDEN",
    "reason": "Role is not permitted for requested resource/action.",
    "obligations": [],
    "policy_version": policy_version,
} if {
    not access.role_permitted
} else := {
    "decision": "MANUAL_REVIEW",
    "allow": false,
    "reason_code": "OUTSIDE_MAINTENANCE_WINDOW_REVIEW",
    "reason": "Operational write outside maintenance window requires Supervisor approval.",
    "obligations": ["CREATE_APPROVAL_REQUEST"],
    "policy_version": policy_version,
} if {
    access.resource_category == "OPERATIONAL_WRITE"
    not object.get(input.context, "maintenance_window", false)
    not object.get(input.context, "approved_token_valid", false)
} else := {
    "decision": "DENY",
    "allow": false,
    "reason_code": "OUTSIDE_MAINTENANCE_WINDOW_DENY",
    "reason": "Critical configuration write denied outside maintenance window.",
    "obligations": ["SCHEDULE_MAINTENANCE_WINDOW"],
    "policy_version": policy_version,
} if {
    access.resource_category == "CRITICAL_CONFIG_WRITE"
    not object.get(input.context, "maintenance_window", false)
    not object.get(input.context, "approved_token_valid", false)
} else := {
    "decision": "ALLOW",
    "allow": true,
    "reason_code": "B2_STATIC_ZT_ALLOW",
    "reason": "Allowed under B2 static device-aware Zero Trust policy (ML risk disabled).",
    "obligations": [],
    "policy_version": policy_version,
}
