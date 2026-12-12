import { getFreshToken } from './keycloak';

/**
 * Unified API helper calling relative /api/* paths over HTTPS (port 443).
 * Returns { ok, status, data } WITHOUT throwing on 403/401 so the UI can
 * render the full structured OPA Zero Trust Decision Breakdown card!
 */
export async function apiRequest(path, { method = 'GET', body = null, extraHeaders = {} } = {}) {
  const token = await getFreshToken();
  const headers = {
    Accept: 'application/json',
    ...extraHeaders,
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  if (body !== null) {
    headers['Content-Type'] = 'application/json';
  }

  try {
    const resp = await fetch(path, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });
    const text = await resp.text();
    let parsed = null;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }
    return {
      ok: resp.ok,
      status: resp.status,
      data: parsed,
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      data: {
        detail: {
          decision: 'DENY',
          reason_code: 'NETWORK_OR_TLS_ERROR',
          reason: err?.message || 'Network or TLS handshake failure.',
        },
      },
    };
  }
}

export const api = {
  getContext: () => apiRequest('/api/me/context'),
  getSummary: () => apiRequest('/api/dashboard/summary'),
  getTelemetry: () => apiRequest('/api/water/telemetry'),
  getAnomalies: (limit = 20) => apiRequest(`/api/ml/anomalies?limit=${limit}`),
  controlPump: (pumpStatus, approvalToken = '') =>
    apiRequest('/api/water/pump/control', {
      method: 'POST',
      body: { pump_pu1_status: pumpStatus },
      extraHeaders: approvalToken ? { 'X-Approval-Token': approvalToken } : {},
    }),
  updatePumpConfig: (setpointBar, approvalToken = '') =>
    apiRequest('/api/water/pump/configuration', {
      method: 'PUT',
      body: { setpoint_pressure_bar: setpointBar },
      extraHeaders: approvalToken ? { 'X-Approval-Token': approvalToken } : {},
    }),
  getMyLogs: (limit = 30) => apiRequest(`/api/audit/my-logs?limit=${limit}`),
  getAllLogs: (limit = 100) => apiRequest(`/api/audit/logs?limit=${limit}`),
  listDevices: () => apiRequest('/api/devices'),
  createEnrollmentToken: (payload) =>
    apiRequest('/api/devices/enrollment-token', { method: 'POST', body: payload }),
  revokeDevice: (deviceId) => apiRequest(`/api/devices/${deviceId}/revoke`, { method: 'POST' }),
  suspendDevice: (deviceId) => apiRequest(`/api/devices/${deviceId}/suspend`, { method: 'POST' }),
  reactivateDevice: (deviceId) => apiRequest(`/api/devices/${deviceId}/reactivate`, { method: 'POST' }),
  toggleWindows: (isActive) =>
    apiRequest('/api/governance/windows/toggle', { method: 'POST', body: { is_active: isActive } }),
  listApprovals: () => apiRequest('/api/governance/approvals'),
  approveTicket: (id) => apiRequest(`/api/governance/approvals/${id}/approve`, { method: 'POST' }),
  rejectTicket: (id) => apiRequest(`/api/governance/approvals/${id}/reject`, { method: 'POST' }),
  triggerScenario: (scenario) =>
    apiRequest('/api/simulator/scenario', { method: 'POST', body: { scenario } }),
};
