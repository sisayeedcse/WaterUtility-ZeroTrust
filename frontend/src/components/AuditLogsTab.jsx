import React, { useState } from 'react';
import { FileSearch, RefreshCw } from 'lucide-react';
import { decisionPillClass, riskPillClass } from './DecisionCard';

export default function AuditLogsTab({ summary, allLogs, onRefresh }) {
  const [filterDecision, setFilterDecision] = useState('ALL');
  const [search, setSearch] = useState('');

  const filtered = (allLogs || []).filter((l) => {
    if (filterDecision !== 'ALL' && l.opa_decision !== filterDecision) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return (
        (l.username || '').toLowerCase().includes(q) ||
        (l.device_id || '').toLowerCase().includes(q) ||
        (l.resource || '').toLowerCase().includes(q) ||
        (l.reason_code || '').toLowerCase().includes(q)
      );
    }
    return true;
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      {summary && (
        <div className="grid-4">
          <div className="card">
            <div className="kpi-label">Enrolled Devices</div>
            <div className="kpi-val">{summary.devices?.total ?? 0}</div>
            <div style={{ fontSize: '0.76rem', color: 'var(--muted)' }}>
              Active: {summary.devices?.active} | Revoked: {summary.devices?.revoked}
            </div>
          </div>
          <div className="card">
            <div className="kpi-label">Total Audited Requests</div>
            <div className="kpi-val">{summary.requests?.total ?? 0}</div>
          </div>
          <div className="card">
            <div className="kpi-label">Allowed / Restricted</div>
            <div className="kpi-val" style={{ color: '#6ee7b7' }}>{summary.requests?.allowed ?? 0}</div>
          </div>
          <div className="card">
            <div className="kpi-label">Denied / Review / Step-Up</div>
            <div className="kpi-val" style={{ color: '#fca5a5' }}>{summary.requests?.denied_or_gated ?? 0}</div>
          </div>
        </div>
      )}

      <div className="card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem', marginBottom: '0.8rem' }}>
          <h2 style={{ margin: 0 }}><FileSearch size={18} /> Immutable Zero Trust Audit Log ({filtered.length} rows)</h2>
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <input
              className="input"
              style={{ width: 220 }}
              placeholder="Search user, device, reason..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <select
              className="select"
              style={{ width: 155 }}
              value={filterDecision}
              onChange={(e) => setFilterDecision(e.target.value)}
            >
              <option value="ALL">All Decisions</option>
              <option value="ALLOW">ALLOW</option>
              <option value="RESTRICT">RESTRICT</option>
              <option value="MANUAL_REVIEW">MANUAL_REVIEW</option>
              <option value="STEP_UP_AUTH">STEP_UP_AUTH</option>
              <option value="DENY">DENY</option>
            </select>
            <button className="btn sm" onClick={onRefresh}>
              <RefreshCw size={14} /> Refresh
            </button>
          </div>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Mode</th>
                <th>User (Role)</th>
                <th>Device</th>
                <th>Resource</th>
                <th>Risk</th>
                <th>Decision</th>
                <th>Reason Code</th>
                <th>Latency</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((r) => (
                <tr key={r.request_id + r.created_at}>
                  <td className="mono">{r.created_at?.slice(11, 19)}</td>
                  <td><span className="pill blue">{r.eval_mode}</span></td>
                  <td>{r.username || 'anon'} <span style={{ color: 'var(--muted)' }}>({r.user_role || '—'})</span></td>
                  <td><code>{r.device_id}</code></td>
                  <td><code>{r.resource}</code></td>
                  <td><span className={`pill ${riskPillClass(r.process_risk)}`}>{r.process_risk}</span></td>
                  <td><span className={`pill ${decisionPillClass(r.opa_decision)}`}>{r.opa_decision}</span></td>
                  <td><code>{r.reason_code}</code></td>
                  <td className="mono">{r.latency_total_ms} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
