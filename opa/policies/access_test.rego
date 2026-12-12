package water.access_test

import rego.v1
import data.water.access
import data.water.baselines

# Helper base valid input
valid_tech_read := {
    "user": {"id": "u1", "role": "TECHNICIAN", "authenticated": true},
    "device": {"id": "DEV-001", "authenticated": true, "certificate_valid": true, "status": "ACTIVE", "mac_matched": true},
    "request": {"resource": "water/pump/status", "action": "read"},
    "process": {"risk": "LOW", "score": 0.12},
    "context": {"maintenance_window": true, "fresh_step_up": false, "approved_token_valid": false},
}

valid_tech_config_write := {
    "user": {"id": "u1", "role": "TECHNICIAN", "authenticated": true},
    "device": {"id": "DEV-001", "authenticated": true, "certificate_valid": true, "status": "ACTIVE", "mac_matched": true},
    "request": {"resource": "water/pump/configuration", "action": "write"},
    "process": {"risk": "LOW", "score": 0.10},
    "context": {"maintenance_window": true, "fresh_step_up": false, "approved_token_valid": false},
}

# 1. Valid read under LOW risk -> ALLOW
test_valid_tech_read_low_risk if {
    res := access.result with input as valid_tech_read
    res.decision == "ALLOW"
    res.allow == true
}

# 2. Hard Invariant: LOW risk NEVER overrides revoked device (T6)
test_hard_invariant_revoked_device_even_low_risk if {
    inp := object.union(valid_tech_read, {"device": {"id": "DEV-001", "authenticated": true, "certificate_valid": true, "status": "REVOKED"}})
    res := access.result with input as inp
    res.decision == "DENY"
    res.reason_code == "DEVICE_NOT_ACTIVE"
}

# 3. Hard Invariant: LOW risk NEVER overrides expired/invalid cert (T5)
test_hard_invariant_expired_cert_even_low_risk if {
    inp := object.union(valid_tech_read, {"device": {"id": "DEV-EXP", "authenticated": true, "certificate_valid": false, "status": "ACTIVE"}})
    res := access.result with input as inp
    res.decision == "DENY"
    res.reason_code == "CERT_INVALID"
}

# 4. Hard Invariant: LOW risk NEVER overrides failed mTLS (T1/T2/T3)
test_hard_invariant_mtls_failed_even_low_risk if {
    inp := object.union(valid_tech_read, {"device": {"id": "UNKNOWN", "authenticated": false, "certificate_valid": false, "status": "UNKNOWN"}})
    res := access.result with input as inp
    res.decision == "DENY"
    res.reason_code == "DEVICE_MTLS_FAILED"
}

# 5. Hard Invariant: TECHNICIAN cannot access Admin API (T7)
test_unauthorized_role_admin_resource if {
    inp := object.union(valid_tech_read, {"request": {"resource": "devices/manage", "action": "write"}})
    res := access.result with input as inp
    res.decision == "DENY"
    res.reason_code == "ROLE_OR_ACTION_FORBIDDEN"
}

# 6. Hard Invariant: SUPERVISOR cannot execute critical config write (T8)
test_supervisor_forbidden_critical_write if {
    inp := object.union(valid_tech_config_write, {"user": {"id": "u2", "role": "SUPERVISOR", "authenticated": true}})
    res := access.result with input as inp
    res.decision == "DENY"
    res.reason_code == "ROLE_OR_ACTION_FORBIDDEN"
}

# 7. Outside Maintenance Window blocks critical write (T9)
test_outside_maintenance_window_denies_critical_write if {
    inp := object.union(valid_tech_config_write, {"context": {"maintenance_window": false}})
    res := access.result with input as inp
    res.decision == "DENY"
    res.reason_code == "OUTSIDE_MAINTENANCE_WINDOW_DENY"
}

# 8. HIGH Process Risk preserves Read Monitoring (RESTRICT/allow=true) but blocks Critical Write (T10)
test_high_risk_graduated_response_read_allowed_write_blocked if {
    read_inp := object.union(valid_tech_read, {"process": {"risk": "HIGH", "score": 0.91}})
    read_res := access.result with input as read_inp
    read_res.decision == "RESTRICT"
    read_res.allow == true

    write_inp := object.union(valid_tech_config_write, {"process": {"risk": "HIGH", "score": 0.91}})
    write_res := access.result with input as write_inp
    write_res.decision == "DENY"
    write_res.allow == false
}

# 9. ML Service Unavailable (UNKNOWN) fail-safe denies writes, allows read fallback & admin revocation (T12)
test_ml_unavailable_fail_safe if {
    write_inp := object.union(valid_tech_config_write, {"process": {"risk": "UNKNOWN", "score": null}})
    write_res := access.result with input as write_inp
    write_res.decision == "DENY"
    write_res.reason_code == "ML_UNAVAILABLE_FAIL_SAFE_DENY"

    read_inp := object.union(valid_tech_read, {"process": {"risk": "UNKNOWN", "score": null}})
    read_res := access.result with input as read_inp
    read_res.decision == "ALLOW"
    read_res.reason_code == "ML_UNAVAILABLE_READ_FALLBACK"

    admin_inp := {
        "user": {"id": "a1", "role": "ADMIN", "authenticated": true},
        "device": {"id": "DEV-001", "authenticated": true, "certificate_valid": true, "status": "ACTIVE"},
        "request": {"resource": "devices/manage", "action": "write"},
        "process": {"risk": "UNKNOWN", "score": null},
        "context": {"maintenance_window": false},
    }
    admin_res := access.result with input as admin_inp
    admin_res.decision == "ALLOW"
}

# 10. Baseline comparison proof: Spoofed MAC (T3) passes B1 but fails B2 and B3
test_t3_copied_mac_passes_b1_fails_b2_and_b3 if {
    spoof_inp := {
        "user": {"id": "u1", "role": "TECHNICIAN", "authenticated": true},
        "device": {"id": "UNKNOWN", "authenticated": false, "certificate_valid": false, "status": "UNKNOWN", "mac_matched": true},
        "request": {"resource": "water/pump/status", "action": "read"},
        "process": {"risk": "LOW", "score": 0.1},
        "context": {"maintenance_window": true},
    }
    b1 := baselines.b1_result with input as spoof_inp
    b1.allow == true

    b2 := baselines.b2_result with input as spoof_inp
    b2.allow == false

    b3 := access.result with input as spoof_inp
    b3.allow == false
}
