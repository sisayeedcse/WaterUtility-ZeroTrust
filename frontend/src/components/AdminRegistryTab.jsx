import React, { useState } from 'react';
import { Server, PlusCircle, Zap, CalendarClock, ShieldOff, RefreshCw } from 'lucide-react';
import { api } from '../services/api';

const SCENARIOS = [
  { id: 'normal', label: 'Normal C-Town (LOW)', style: 'success' },
  { id: 'benign_shift', label: 'T11: Benign Demand Shift', style: 'primary' },
  { id: 'attack_10', label: 'T10: Attack #10 (Malicious PU3)', style: 'danger' },
  { id: 'attack_9', label: 'T10: Attack #9 (T2 Overflow)', style: 'danger' },
  { id: 'attack_13', label: 'T10: Attack #13 (PLC5 Replay)', style: 'danger' },
  { id: 'manual_fault', label: 'Manual Multi-Sensor Fault', style: 'warn' },
];

export default function AdminRegistryTab({ context, devices, onRefresh }) {
  const [devId, setDevId] = useState('DEV-004');
  const [mac, setMac] = useState('E5:F6:A1:33:44:55');
  const [owner, setOwner] = useState('technician1');
  const [issuedToken, setIssuedToken] = useState(null);
  const [feedback, setFeedback] = useState(null);
  const [busy, setBusy] = useState(false);

  const handleAction = async (msg, fn) => {
    setBusy(true);
    setFeedback(null);
    const res = await fn();
    if (res.ok) {
      setFeedback({ type: 'success', text: `${msg} — succeeded (HTTP ${res.status}).` });
    } else {
      const reason = res.data?.detail?.reason_code || res.data?.detail || `HTTP ${res.status}`;
      setFeedback({ type: 'danger', text: `${msg} failed: ${reason}` });
    }
    setBusy(false);
    onRefresh();
    return res;
  };

  const handleEnrollToken = async (e) => {
    e.preventDefault();
    const res = await handleAction(`Issued enrollment token for ${devId}`, () =>
      api.createEnrollmentToken({ device_id: devId, mac_address: mac, owner_username: owner })
    );
    if (res.ok) {
      setIssuedToken(res.data?.data);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      {feedback && <div className={`alert ${feedback.type}`}>{feedback.text}</div>}

      {/* Live Demo Controls: BATADAL Scenario Switcher + Maintenance Window Toggle */}
      <div className="grid-2">
        <div className="card">
          <h2><Zap size={18} /> Live BATADAL Water Process Replay Switcher</h2>
          <p style={{ fontSize: '0.8rem', color: 'var(--muted)', marginTop: 0 }}>
            Streams real 43-feature C-Town SCADA windows into <code>ml-service</code> to test adaptive <code>B3</code> policies live during defense demonstrations.
          </p>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.45rem' }}>
            {SCENARIOS.map((s) => (
              <button
                key={s.id}
                className={`btn sm ${s.style}`}
                disabled={busy}
                onClick={() => handleAction(`Replayed ${s.label}`, () => api.triggerScenario(s.id))}
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>

        <div className="card">
          <h2><CalendarClock size={18} /> Maintenance Window Governance (T9)</h2>
          <p style={{ fontSize: '0.8rem', color: 'var(--muted)', marginTop: 0 }}>
            Current status:{' '}
            <span className={`pill ${context?.maintenance_window_active ? 'green' : 'red'}`}>
              {context?.maintenance_window_active ? 'WINDOW OPEN' : 'WINDOW CLOSED'}
            </span>
          </p>
          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <button
              className="btn success"
              disabled={busy}
              onClick={() => handleAction('Opened Maintenance Window', () => api.toggleWindows(true))}
            >
              Open Maintenance Window
            </button>
            <button
              className="btn danger"
              disabled={busy}
              onClick={() => handleAction('Closed Maintenance Window', () => api.toggleWindows(false))}
            >
              Close Window (Test T9)
            </button>
          </div>
        </div>
      </div>

      {/* Device Registry Table */}
      <div className="card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.7rem' }}>
          <h2 style={{ margin: 0 }}><Server size={18} /> Cryptographic Device Registry</h2>
          <button className="btn sm" onClick={onRefresh} disabled={busy}>
            <RefreshCw size={14} /> Refresh
          </button>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Device ID</th>
                <th>Owner</th>
                <th>MAC Metadata</th>
                <th>Status</th>
                <th>SHA-256 Cert Fingerprint</th>
                <th>Expires</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {(devices || []).map((d) => {
                const cert = d.certificates?.[0];
                return (
                  <tr key={d.device_id}>
                    <td><strong><code>{d.device_id}</code></strong></td>
                    <td>{d.owner || '—'}</td>
                    <td className="mono">{d.mac_address || '—'}</td>
                    <td>
                      <span className={`pill ${d.status === 'ACTIVE' ? 'green' : d.status === 'PENDING' ? 'amber' : 'red'}`}>
                        {d.status}
                      </span>
                    </td>
                    <td className="mono" title={cert?.sha256_fingerprint}>
                      {cert?.sha256_fingerprint ? `${cert.sha256_fingerprint.slice(0, 18)}…` : 'None'}
                    </td>
                    <td className="mono">{cert?.not_after ? cert.not_after.slice(0, 10) : '—'}</td>
                    <td style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                      {d.status !== 'REVOKED' && (
                        <button
                          className="btn sm danger"
                          disabled={busy}
                          onClick={() => handleAction(`Revoked ${d.device_id}`, () => api.revokeDevice(d.device_id))}
                        >
                          <ShieldOff size={12} /> Revoke
                        </button>
                      )}
                      {d.status === 'ACTIVE' && (
                        <button
                          className="btn sm warn"
                          disabled={busy}
                          onClick={() => handleAction(`Suspended ${d.device_id}`, () => api.suspendDevice(d.device_id))}
                        >
                          Suspend
                        </button>
                      )}
                      {d.status !== 'ACTIVE' && (
                        <button
                          className="btn sm success"
                          disabled={busy}
                          onClick={() => handleAction(`Reactivated ${d.device_id}`, () => api.reactivateDevice(d.device_id))}
                        >
                          Reactivate
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Secure One-Time Enrollment Token Form */}
      <div className="card">
        <h2><PlusCircle size={18} /> Enroll New Device (Generate One-Time Bootstrap Token)</h2>
        <p style={{ fontSize: '0.8rem', color: 'var(--muted)', marginTop: 0 }}>
          Private keys are NEVER generated on the server. Admin issues a single-use 15-minute token; the endpoint generates its own RSA key pair locally and submits only its CSR to <code>POST /api/devices/enroll-csr</code>.
        </p>
        <form onSubmit={handleEnrollToken} className="grid-4" style={{ alignItems: 'end' }}>
          <div>
            <label className="kpi-label">Device ID</label>
            <input className="input" value={devId} onChange={(e) => setDevId(e.target.value)} required />
          </div>
          <div>
            <label className="kpi-label">MAC Metadata (Optional)</label>
            <input className="input" value={mac} onChange={(e) => setMac(e.target.value)} />
          </div>
          <div>
            <label className="kpi-label">Assigned Owner</label>
            <select className="select" value={owner} onChange={(e) => setOwner(e.target.value)}>
              <option value="technician1">technician1</option>
              <option value="supervisor1">supervisor1</option>
              <option value="admin1">admin1</option>
            </select>
          </div>
          <button type="submit" className="btn primary" disabled={busy}>
            Generate Enrollment Token
          </button>
        </form>

        {issuedToken && (
          <div className="alert info" style={{ marginTop: '0.85rem', marginBottom: 0 }}>
            <strong>One-Time Token Issued for {issuedToken.device_id}</strong> (expires {issuedToken.expires_at?.slice(11, 19)} UTC):
            <div className="mono" style={{ marginTop: '0.3rem', wordBreak: 'break-all', color: '#fff' }}>
              {issuedToken.enrollment_token}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
