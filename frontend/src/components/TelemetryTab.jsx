import React, { useState } from 'react';
import {
  Activity, Droplets, Gauge, Sliders, Play, RefreshCw, AlertTriangle, Shield
} from 'lucide-react';
import {
  ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, CartesianGrid,
  LineChart, Line, ReferenceLine
} from 'recharts';
import { api } from '../services/api';
import DecisionCard, { riskPillClass } from './DecisionCard';

export default function TelemetryTab({ context, telemetry, anomalies, onRefresh }) {
  const [lastAction, setLastAction] = useState(null);
  const [approvalToken, setApprovalToken] = useState('');
  const [setpoint, setSetpoint] = useState('4.8');
  const [busy, setBusy] = useState(false);

  const runAction = async (label, fn) => {
    setBusy(true);
    const res = await fn();
    setLastAction({ label, status: res.status, payload: res.data });
    setBusy(false);
    onRefresh();
  };

  const tankData = telemetry?.tank_levels_m
    ? Object.entries(telemetry.tank_levels_m).map(([name, level]) => ({ name, level: Number(level || 0) }))
    : [];

  const anomalySeries = [...(anomalies || [])]
    .reverse()
    .map((a, idx) => ({
      idx: idx + 1,
      score: Number(a.anomaly_score || 0),
      risk: a.risk_level,
      tag: a.scenario_tag,
    }));

  const thresholds = context?.process?.risk_thresholds || { medium: 0.2022, high: 0.23 };

  const pumps = [
    { name: 'PU1 (Main)', on: telemetry?.pump_pu1_status === 1, flow: telemetry?.flow_pu1_lps },
    { name: 'PU2 (Main)', on: telemetry?.pump_pu2_status === 1, flow: telemetry?.flow_pu2_lps },
    { name: 'PU3 (Backup)', on: telemetry?.pump_pu3_status === 1, flow: telemetry?.flow_pu3_lps, suspicious: telemetry?.pump_pu3_status === 1 },
    { name: 'PU7 (Station)', on: telemetry?.pump_pu7_status === 1, flow: null },
    { name: 'PU10 (Station)', on: telemetry?.pump_pu10_status === 1, flow: null },
    { name: 'Valve V2', on: telemetry?.valve_v2_status === 1, flow: telemetry?.flow_v2_lps },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      {/* Interactive Zero Trust Protected Access Console */}
      <div className="card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem', marginBottom: '0.75rem' }}>
          <h2 style={{ margin: 0 }}><Shield size={18} /> Interactive Zero Trust Protected Resource Console</h2>
          <button className="btn sm" onClick={onRefresh} disabled={busy}>
            <RefreshCw size={14} /> Refresh Live State
          </button>
        </div>

        <div className="grid-3" style={{ marginBottom: '0.85rem' }}>
          <div style={{ background: '#0c1526', border: '1px solid var(--border)', borderRadius: 8, padding: '0.75rem' }}>
            <div className="kpi-label">Read Monitoring (Safe)</div>
            <p style={{ fontSize: '0.78rem', color: 'var(--muted)', margin: '0.35rem 0 0.65rem' }}>
              Preserved under HIGH risk as <code>RESTRICT</code> so operators keep visibility.
            </p>
            <button
              className="btn primary"
              style={{ width: '100%' }}
              disabled={busy}
              onClick={() => runAction('GET /api/water/telemetry', () => api.getTelemetry())}
            >
              <Play size={14} /> Read Live Telemetry
            </button>
          </div>

          <div style={{ background: '#0c1526', border: '1px solid var(--border)', borderRadius: 8, padding: '0.75rem' }}>
            <div className="kpi-label">Operational Write (Pump Control)</div>
            <div style={{ display: 'flex', gap: '0.4rem', margin: '0.45rem 0' }}>
              <input
                className="input"
                placeholder="Optional Supervisor Approval Token"
                value={approvalToken}
                onChange={(e) => setApprovalToken(e.target.value)}
              />
            </div>
            <div style={{ display: 'flex', gap: '0.45rem' }}>
              <button
                className="btn warn"
                style={{ flex: 1 }}
                disabled={busy}
                onClick={() => runAction('POST /api/water/pump/control (ON)', () => api.controlPump(1, approvalToken))}
              >
                Pump ON
              </button>
              <button
                className="btn warn"
                style={{ flex: 1 }}
                disabled={busy}
                onClick={() => runAction('POST /api/water/pump/control (OFF)', () => api.controlPump(0, approvalToken))}
              >
                Pump OFF
              </button>
            </div>
          </div>

          <div style={{ background: '#0c1526', border: '1px solid var(--border)', borderRadius: 8, padding: '0.75rem' }}>
            <div className="kpi-label">Critical Configuration Write</div>
            <div style={{ display: 'flex', gap: '0.4rem', margin: '0.45rem 0' }}>
              <input
                className="input"
                type="number"
                step="0.1"
                value={setpoint}
                onChange={(e) => setSetpoint(e.target.value)}
                placeholder="Pressure Setpoint (bar)"
              />
            </div>
            <button
              className="btn danger"
              style={{ width: '100%' }}
              disabled={busy}
              onClick={() =>
                runAction(
                  `PUT /api/water/pump/configuration (${setpoint} bar)`,
                  () => api.updatePumpConfig(parseFloat(setpoint) || 4.5, approvalToken)
                )
              }
            >
              <Sliders size={14} /> Update Critical Setpoint
            </button>
          </div>
        </div>

        <DecisionCard lastAction={lastAction} />
      </div>

      {/* Live C-Town Telemetry KPIs */}
      <div className="grid-4">
        <div className="card">
          <div className="kpi-label">ML Process Risk</div>
          <div style={{ marginTop: '0.35rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <span className={`pill ${riskPillClass(context?.process?.risk)}`} style={{ fontSize: '0.9rem' }}>
              {context?.process?.risk || 'UNKNOWN'}
            </span>
            <span className="mono" style={{ fontSize: '1.1rem', fontWeight: 700 }}>
              {context?.process?.score != null ? context.process.score.toFixed(4) : '—'}
            </span>
          </div>
          <div style={{ fontSize: '0.74rem', color: 'var(--muted)', marginTop: '0.3rem' }}>
            Scenario: <code>{context?.process?.scenario_tag || 'none'}</code>
          </div>
        </div>

        <div className="card">
          <div className="kpi-label"><Gauge size={13} /> Junction J269 Pressure</div>
          <div className="kpi-val">{telemetry?.pressure_j269_m != null ? `${telemetry.pressure_j269_m} m` : 'Locked'}</div>
          <div style={{ fontSize: '0.74rem', color: 'var(--muted)' }}>
            J300: {telemetry?.pressure_j300_m ?? '—'} m | J14: {telemetry?.pressure_j14_m ?? '—'} m
          </div>
        </div>

        <div className="card">
          <div className="kpi-label"><Droplets size={13} /> Main Pump Flow (PU1)</div>
          <div className="kpi-val">{telemetry?.flow_pu1_lps != null ? `${telemetry.flow_pu1_lps} LPS` : 'Locked'}</div>
          <div style={{ fontSize: '0.74rem', color: 'var(--muted)' }}>
            PU2: {telemetry?.flow_pu2_lps ?? '—'} LPS | V2: {telemetry?.flow_v2_lps ?? '—'} LPS
          </div>
        </div>

        <div className="card">
          <div className="kpi-label">Telemetry Source</div>
          <div style={{ fontSize: '0.95rem', fontWeight: 700, marginTop: '0.35rem' }}>
            {telemetry?.source === 'batadal_replay_live' ? 'BATADAL 43-Feature Live' : telemetry ? 'Local Fallback' : 'mTLS Required'}
          </div>
          <div style={{ fontSize: '0.74rem', color: 'var(--muted)', marginTop: '0.2rem' }}>
            Model: <code>{context?.process?.model_version || 'N/A'}</code>
          </div>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid-2">
        <div className="card">
          <h3><Droplets size={16} /> C-Town Storage Tank Levels (T1–T7, meters)</h3>
          {tankData.length > 0 ? (
            <div style={{ width: '100%', height: 230 }}>
              <ResponsiveContainer>
                <BarChart data={tankData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#253654" />
                  <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                  <YAxis stroke="#94a3b8" fontSize={12} domain={[0, 7]} />
                  <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #334155' }} />
                  <Bar dataKey="level" fill="#0ea5e9" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div style={{ color: 'var(--muted)', fontSize: '0.84rem', padding: '2rem 0', textAlign: 'center' }}>
              Connect with an enrolled mTLS device certificate (<code>DEV-001.p12</code> or <code>DEV-002.p12</code>) to stream protected C-Town telemetry.
            </div>
          )}
        </div>

        <div className="card">
          <h3><Activity size={16} /> Live ML Anomaly Score History (PCA-SPE + Isolation Forest)</h3>
          {anomalySeries.length > 0 ? (
            <div style={{ width: '100%', height: 230 }}>
              <ResponsiveContainer>
                <LineChart data={anomalySeries}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#253654" />
                  <XAxis dataKey="idx" stroke="#94a3b8" fontSize={12} />
                  <YAxis stroke="#94a3b8" fontSize={12} domain={[0, 1]} />
                  <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #334155' }} />
                  <ReferenceLine y={thresholds.medium} stroke="#f59e0b" strokeDasharray="4 4" label={{ value: 'MED', fill: '#f59e0b', fontSize: 10 }} />
                  <ReferenceLine y={thresholds.high} stroke="#ef4444" strokeDasharray="4 4" label={{ value: 'HIGH', fill: '#ef4444', fontSize: 10 }} />
                  <Line type="monotone" dataKey="score" stroke="#38bdf8" strokeWidth={2.5} dot={{ r: 3 }} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div style={{ color: 'var(--muted)', fontSize: '0.84rem', padding: '2rem 0', textAlign: 'center' }}>
              No protected anomaly stream loaded yet.
            </div>
          )}
        </div>
      </div>

      {/* Pumps + Top Deviating Sensors */}
      {telemetry && (
        <div className="grid-2">
          <div className="card">
            <h3>Actuator &amp; Pump States</h3>
            <div className="pump-grid">
              {pumps.map((p) => (
                <div key={p.name} className={`pump-tile ${p.suspicious ? 'alert-on' : p.on ? 'on' : ''}`}>
                  <div style={{ fontSize: '0.78rem', fontWeight: 700 }}>{p.name}</div>
                  <div style={{ fontSize: '0.9rem', fontWeight: 800, margin: '0.2rem 0', color: p.suspicious ? '#fca5a5' : p.on ? '#6ee7b7' : 'var(--muted)' }}>
                    {p.on ? 'ON' : 'OFF'}
                  </div>
                  {p.flow != null && <div className="mono" style={{ fontSize: '0.72rem', color: 'var(--muted)' }}>{p.flow} LPS</div>}
                </div>
              ))}
            </div>
          </div>

          <div className="card">
            <h3><AlertTriangle size={16} /> Top-5 Deviating SCADA Sensors (PCA Physics Residual)</h3>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>Sensor</th><th>Live Reading</th><th>PCA Residual</th></tr>
                </thead>
                <tbody>
                  {(telemetry.top_deviating_sensors || []).map((s) => (
                    <tr key={s.sensor}>
                      <td><code>{s.sensor}</code></td>
                      <td className="mono">{s.value}</td>
                      <td className="mono" style={{ color: s.residual > 5 ? '#fca5a5' : '#7dd3fc', fontWeight: 700 }}>
                        {s.residual}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
