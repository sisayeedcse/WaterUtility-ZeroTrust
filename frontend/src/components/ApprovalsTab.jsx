import React, { useState } from 'react';
import { CheckCircle2, XCircle, ClipboardCheck, Copy } from 'lucide-react';
import { api } from '../services/api';
import { riskPillClass } from './DecisionCard';

export default function ApprovalsTab({ approvals, onRefresh }) {
  const [issuedOverride, setIssuedOverride] = useState(null);
  const [busy, setBusy] = useState(false);

  const handleApprove = async (id) => {
    setBusy(true);
    const res = await api.approveTicket(id);
    if (res.ok) {
      setIssuedOverride(res.data?.data);
    }
    setBusy(false);
    onRefresh();
  };

  const handleReject = async (id) => {
    setBusy(true);
    await api.rejectTicket(id);
    setBusy(false);
    onRefresh();
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      {issuedOverride && (
        <div className="alert success">
          <strong>Single-Use Supervisor Approval Token Issued</strong> (valid 10 min, consumed on first use):
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginTop: '0.4rem', flexWrap: 'wrap' }}>
            <code style={{ wordBreak: 'break-all', color: '#fff' }}>{issuedOverride.approval_token}</code>
            <button
              className="btn sm"
              onClick={() => navigator.clipboard?.writeText(issuedOverride.approval_token)}
            >
              <Copy size={12} /> Copy Token
            </button>
          </div>
        </div>
      )}

      <div className="card">
        <h2><ClipboardCheck size={18} /> Supervisor Dual-Control Approval Queue (MANUAL_REVIEW)</h2>
        <p style={{ fontSize: '0.8rem', color: 'var(--muted)', marginTop: 0 }}>
          When OPA returns <code>MANUAL_REVIEW</code> (e.g., Operational Write during HIGH water-process anomaly or outside a maintenance window), tickets land here for dual-control sign-off.
        </p>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Requester</th>
                <th>Device</th>
                <th>Resource</th>
                <th>Risk</th>
                <th>Status</th>
                <th>Reviewed By</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {(approvals || []).length === 0 ? (
                <tr>
                  <td colSpan={8} style={{ textAlign: 'center', color: 'var(--muted)', padding: '1.25rem' }}>
                    No approval tickets recorded yet.
                  </td>
                </tr>
              ) : (
                approvals.map((a) => (
                  <tr key={a.id}>
                    <td className="mono">{a.created_at?.slice(11, 19)}</td>
                    <td>{a.requester_username}</td>
                    <td><code>{a.device_id}</code></td>
                    <td><code>{a.resource}</code> ({a.action})</td>
                    <td><span className={`pill ${riskPillClass(a.risk_level)}`}>{a.risk_level}</span></td>
                    <td>
                      <span className={`pill ${a.status === 'PENDING' ? 'orange' : a.status === 'APPROVED' || a.status === 'CONSUMED' ? 'green' : 'red'}`}>
                        {a.status}
                      </span>
                    </td>
                    <td>{a.reviewed_by_username || '—'}</td>
                    <td style={{ display: 'flex', gap: '0.35rem' }}>
                      {a.status === 'PENDING' ? (
                        <>
                          <button className="btn sm success" disabled={busy} onClick={() => handleApprove(a.id)}>
                            <CheckCircle2 size={12} /> Approve
                          </button>
                          <button className="btn sm danger" disabled={busy} onClick={() => handleReject(a.id)}>
                            <XCircle size={12} /> Reject
                          </button>
                        </>
                      ) : (
                        <span style={{ color: 'var(--muted)', fontSize: '0.78rem' }}>Closed</span>
                      )}
                    </td>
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
