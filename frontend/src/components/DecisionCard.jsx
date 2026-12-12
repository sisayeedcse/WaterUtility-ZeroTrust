import React from 'react';
import { ShieldCheck, ShieldAlert, ShieldOff, Clock } from 'lucide-react';

export function riskPillClass(risk) {
  switch (risk) {
    case 'LOW': return 'green';
    case 'MEDIUM': return 'amber';
    case 'HIGH': return 'red';
    default: return 'purple';
  }
}

export function decisionPillClass(decision) {
  switch (decision) {
    case 'ALLOW': return 'green';
    case 'RESTRICT': return 'amber';
    case 'MANUAL_REVIEW':
    case 'STEP_UP_AUTH': return 'orange';
    default: return 'red';
  }
}

export default function DecisionCard({ lastAction }) {
  if (!lastAction) {
    return (
      <div className="decision-box">
        <div style={{ color: 'var(--muted)', fontSize: '0.84rem' }}>
          Trigger any protected Water OT Read or Write action above to inspect the live OPA Policy Decision Point (PDP) evaluation, obligations, and stage-by-stage latency breakdown.
        </div>
      </div>
    );
  }

  const { label, status, payload } = lastAction;
  const body = payload?.detail || payload || {};
  const decision = body.decision || (status >= 200 && status < 300 ? 'ALLOW' : 'DENY');
  const timings = body.timings_ms || {};

  const Icon =
    decision === 'ALLOW'
      ? ShieldCheck
      : decision === 'RESTRICT' || decision === 'MANUAL_REVIEW' || decision === 'STEP_UP_AUTH'
      ? ShieldAlert
      : ShieldOff;

  return (
    <div className={`decision-box ${decision}`}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem', marginBottom: '0.6rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: 700 }}>
          <Icon size={18} />
          <span>{label}</span>
          <span className="mono" style={{ color: 'var(--muted)' }}>HTTP {status}</span>
        </div>
        <span className={`pill ${decisionPillClass(decision)}`}>{decision}</span>
      </div>

      <div style={{ fontSize: '0.84rem', marginBottom: '0.5rem' }}>
        <strong>Reason Code:</strong> <code style={{ color: '#7dd3fc' }}>{body.reason_code || 'N/A'}</code>
        {body.reason && <div style={{ color: 'var(--muted)', marginTop: '0.2rem' }}>{body.reason}</div>}
      </div>

      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.45rem', marginBottom: '0.6rem' }}>
        {body.eval_mode && <span className="pill blue">Mode: {body.eval_mode}</span>}
        {body.user?.username && <span className="pill">User: {body.user.username} ({body.user.role})</span>}
        {body.device?.id && <span className="pill">Device: {body.device.id} ({body.device.status})</span>}
        {body.process?.risk && (
          <span className={`pill ${riskPillClass(body.process.risk)}`}>
            ML Risk: {body.process.risk} {body.process.score != null ? `(${body.process.score})` : ''}
          </span>
        )}
      </div>

      {Array.isArray(body.obligations) && body.obligations.length > 0 && (
        <div style={{ fontSize: '0.8rem', marginBottom: '0.5rem' }}>
          <strong>OPA Obligations:</strong>{' '}
          {body.obligations.map((o) => (
            <code key={o} style={{ marginRight: '0.4rem', color: '#fcd34d' }}>{o}</code>
          ))}
        </div>
      )}

      {body.approval_request_id && (
        <div className="alert warn" style={{ margin: '0.5rem 0', padding: '0.55rem 0.75rem' }}>
          <strong>Supervisor Approval Ticket Created:</strong> <code>{body.approval_request_id}</code>
          <div style={{ fontSize: '0.78rem', marginTop: '0.2rem' }}>
            Switch to <code>supervisor1</code> (or Approval Queue tab) to approve this request and issue a single-use override token.
          </div>
        </div>
      )}

      {timings.total_ms != null && (
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap', fontSize: '0.76rem', color: 'var(--muted)', borderTop: '1px solid var(--border)', paddingTop: '0.5rem', marginTop: '0.5rem' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.25rem' }}>
            <Clock size={13} /> Total: <strong>{timings.total_ms} ms</strong>
          </span>
          <span>JWT: {timings.jwt_ms} ms</span>
          <span>Registry: {timings.registry_ms} ms</span>
          <span>ML: {timings.ml_ms} ms</span>
          <span>OPA: {timings.opa_ms} ms</span>
        </div>
      )}
    </div>
  );
}
