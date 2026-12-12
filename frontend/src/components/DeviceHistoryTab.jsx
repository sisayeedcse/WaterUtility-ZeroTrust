import React from 'react';
import { Laptop, KeyRound, History } from 'lucide-react';
import { decisionPillClass, riskPillClass } from './DecisionCard';

export default function DeviceHistoryTab({ context, myLogs }) {
  const dev = context?.device || {};

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <div className="card">
        <h2><Laptop size={18} /> My Endpoint mTLS Certificate &amp; Registry Status</h2>
        {!dev.presented ? (
          <div className="alert warn">
            <strong>No Client Certificate Presented by Browser (mTLS Unverified).</strong>
            <div style={{ marginTop: '0.4rem', fontSize: '0.82rem' }}>
              Protected Water OT APIs will return <code>403 DENY (DEVICE_MTLS_FAILED)</code> until you import an enrolled device certificate into Windows/Browser Certificate Store:
              <ol style={{ margin: '0.4rem 0 0 1.2rem' }}>
                <li>Double-click <code>pki\devices\DEV-001\DEV-001.p12</code> (Technician) or <code>DEV-002.p12</code> (Admin/Supervisor).</li>
                <li>Import into <strong>Current User -&gt; Personal</strong> using lab password <code>WaterLab2026!</code>.</li>
                <li>Also import <code>pki\ca\ca_cert.pem</code> into <strong>Trusted Root Certification Authorities</strong> (optional, removes browser self-signed warning).</li>
                <li>Restart your browser, open <code>https://localhost</code>, and pick <code>DEV-001</code> or <code>DEV-002</code> when prompted!</li>
              </ol>
            </div>
          </div>
        ) : (
          <div className="grid-3">
            <div>
              <div className="kpi-label">Logical Device ID</div>
              <div className="kpi-val">{dev.device_id}</div>
              <span className={`pill ${dev.status === 'ACTIVE' ? 'green' : 'red'}`} style={{ marginTop: '0.35rem' }}>
                Registry: {dev.status}
              </span>
            </div>
            <div>
              <div className="kpi-label"><KeyRound size={12} /> Cryptographic Proof</div>
              <div style={{ marginTop: '0.35rem', display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
                <span className={`pill ${dev.authenticated ? 'green' : 'red'}`}>
                  mTLS Key Proof: {dev.authenticated ? 'VERIFIED' : 'FAILED'}
                </span>
                <span className={`pill ${dev.certificate_valid ? 'green' : 'red'}`}>
                  X.509 Cert: {dev.certificate_valid ? 'VALID' : dev.cert_error || 'INVALID'}
                </span>
              </div>
              <div style={{ fontSize: '0.76rem', color: 'var(--muted)', marginTop: '0.4rem' }}>
                MAC Metadata: <code>{dev.mac_address || 'N/A'}</code> | Expires: <code>{dev.not_after?.slice(0, 10) || '—'}</code>
              </div>
            </div>
            <div>
              <div className="kpi-label">SHA-256 Certificate Fingerprint</div>
              <code style={{ wordBreak: 'break-all', fontSize: '0.74rem', color: '#7dd3fc', display: 'block', marginTop: '0.35rem' }}>
                {dev.sha256_fingerprint || '—'}
              </code>
            </div>
          </div>
        )}
      </div>

      <div className="card">
        <h3><History size={16} /> My Recent Access Decisions</h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Device</th>
                <th>Resource</th>
                <th>Action</th>
                <th>ML Risk</th>
                <th>Decision</th>
                <th>Reason Code</th>
                <th>Latency</th>
              </tr>
            </thead>
            <tbody>
              {(myLogs || []).length === 0 ? (
                <tr>
                  <td colSpan={8} style={{ textAlign: 'center', color: 'var(--muted)', padding: '1.25rem' }}>
                    No personal audit records available yet (requires active mTLS device).
                  </td>
                </tr>
              ) : (
                myLogs.map((r) => (
                  <tr key={r.request_id + r.created_at}>
                    <td className="mono">{r.created_at?.slice(11, 19)}</td>
                    <td><code>{r.device_id}</code></td>
                    <td><code>{r.resource}</code></td>
                    <td>{r.action}</td>
                    <td><span className={`pill ${riskPillClass(r.process_risk)}`}>{r.process_risk}</span></td>
                    <td><span className={`pill ${decisionPillClass(r.opa_decision)}`}>{r.opa_decision}</span></td>
                    <td><code>{r.reason_code}</code></td>
                    <td className="mono">{r.latency_total_ms} ms</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
