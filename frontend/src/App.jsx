import React, { useCallback, useEffect, useState } from 'react';
import {
  Shield, Activity, Laptop, Server, ClipboardCheck, FileSearch,
  LogIn, LogOut, KeyRound, Lock
} from 'lucide-react';
import keycloak, { initKeycloak, loginWithKeycloak, logoutFromKeycloak } from './services/keycloak';
import { api } from './services/api';
import { riskPillClass } from './components/DecisionCard';
import TelemetryTab from './components/TelemetryTab';
import DeviceHistoryTab from './components/DeviceHistoryTab';
import AdminRegistryTab from './components/AdminRegistryTab';
import ApprovalsTab from './components/ApprovalsTab';
import AuditLogsTab from './components/AuditLogsTab';

export default function App() {
  const [kcReady, setKcReady] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [kcError, setKcError] = useState(null);

  const [activeTab, setActiveTab] = useState('telemetry');
  const [context, setContext] = useState(null);
  const [summary, setSummary] = useState(null);
  const [telemetry, setTelemetry] = useState(null);
  const [anomalies, setAnomalies] = useState([]);
  const [myLogs, setMyLogs] = useState([]);
  const [devices, setDevices] = useState([]);
  const [approvals, setApprovals] = useState([]);
  const [allLogs, setAllLogs] = useState([]);

  useEffect(() => {
    initKeycloak()
      .then((auth) => {
        setAuthenticated(Boolean(auth));
        setKcReady(true);
      })
      .catch((err) => {
        setKcError(err?.message || 'Unable to connect to Keycloak IAM at http://localhost:8080.');
        setKcReady(true);
      });
  }, []);

  const refreshData = useCallback(async () => {
    if (!authenticated) return;
    const ctxRes = await api.getContext();
    if (!ctxRes.ok) return;
    const ctx = ctxRes.data;
    setContext(ctx);

    const role = ctx?.user?.role;
    const canCallProtected = ctx?.device?.authenticated && ctx?.device?.certificate_valid && ctx?.device?.status === 'ACTIVE';

    if (!canCallProtected) {
      setSummary(null);
      setTelemetry(null);
      setAnomalies([]);
      setMyLogs([]);
      setDevices([]);
      setApprovals([]);
      setAllLogs([]);
      return;
    }

    const [sumRes, anomRes, myLogRes] = await Promise.all([
      api.getSummary(),
      api.getAnomalies(25),
      api.getMyLogs(30),
    ]);
    if (sumRes.ok) {
      setSummary(sumRes.data?.data);
      setTelemetry(sumRes.data?.data?.telemetry);
    }
    if (anomRes.ok) setAnomalies(anomRes.data?.data?.anomalies || []);
    if (myLogRes.ok) setMyLogs(myLogRes.data?.data?.logs || []);

    if (role === 'ADMIN') {
      const [devRes, logRes, appRes] = await Promise.all([
        api.listDevices(),
        api.getAllLogs(100),
        api.listApprovals(),
      ]);
      if (devRes.ok) setDevices(devRes.data?.data?.devices || []);
      if (logRes.ok) setAllLogs(logRes.data?.data?.logs || []);
      if (appRes.ok) setApprovals(appRes.data?.data?.approvals || []);
    } else if (role === 'SUPERVISOR') {
      const appRes = await api.listApprovals();
      if (appRes.ok) setApprovals(appRes.data?.data?.approvals || []);
    }
  }, [authenticated]);

  useEffect(() => {
    if (!authenticated) return;
    refreshData();
    const timer = setInterval(refreshData, 8000);
    return () => clearInterval(timer);
  }, [authenticated, refreshData]);

  if (!kcReady) {
    return (
      <div className="login-hero">
        <Shield size={42} color="#38bdf8" />
        <h2>Connecting to Keycloak Zero Trust IAM…</h2>
      </div>
    );
  }

  if (!authenticated) {
    return (
      <div className="login-hero">
        <Shield size={48} color="#38bdf8" />
        <h1 style={{ margin: '0.75rem 0 0.35rem' }}>Water Utility Zero Trust OT Portal</h1>
        <p style={{ color: 'var(--muted)', fontSize: '0.9rem', marginBottom: '1.5rem' }}>
          Device-Aware &amp; Process-Risk-Aware Remote Maintenance Access Control<br />
          (Keycloak OIDC PKCE • X.509 mTLS • BATADAL PCA-SPE + Isolation Forest • OPA PDP)
        </p>
        {kcError && <div className="alert danger">{kcError}</div>}
        <button className="btn primary" style={{ width: '100%', padding: '0.75rem' }} onClick={() => loginWithKeycloak(false)}>
          <LogIn size={18} /> Sign In with Keycloak (OIDC + PKCE)
        </button>
        <div style={{ marginTop: '1.35rem', textAlign: 'left', fontSize: '0.78rem', color: 'var(--muted)', background: '#0c1526', padding: '0.85rem', borderRadius: 8, border: '1px solid var(--border)' }}>
          <strong>Lab Test Accounts (Realm: <code>water-utility</code>):</strong>
          <ul style={{ margin: '0.4rem 0 0 1.2rem', padding: 0 }}>
            <li><code>technician1</code> / <code>Tech@1234</code> — Role: <strong>TECHNICIAN</strong> (Use <code>DEV-001.p12</code>)</li>
            <li><code>supervisor1</code> / <code>Super@1234</code> — Role: <strong>SUPERVISOR</strong> (Use <code>DEV-002.p12</code>)</li>
            <li><code>admin1</code> / <code>Admin@1234</code> — Role: <strong>ADMIN</strong> (Use <code>DEV-002.p12</code>)</li>
          </ul>
        </div>
      </div>
    );
  }

  const role = context?.user?.role || (keycloak.tokenParsed?.realm_access?.roles || []).find((r) => ['ADMIN', 'SUPERVISOR', 'TECHNICIAN'].includes(r));
  const dev = context?.device || {};
  const deviceHealthy = dev.authenticated && dev.certificate_valid && dev.status === 'ACTIVE';
  const pendingCount = (approvals || []).filter((a) => a.status === 'PENDING').length;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <Shield size={26} color="#38bdf8" />
          <div>
            <h1>Water Utility Zero Trust OT Portal</h1>
            <div className="brand-sub">Simulated C-Town SCADA • Mode: <strong>{context?.eval_mode || 'B3'}</strong></div>
          </div>
        </div>

        <div className="status-ribbon">
          <span className="pill blue">
            User: {context?.user?.username || keycloak.tokenParsed?.preferred_username} ({role || '—'})
          </span>
          <span className={`pill ${deviceHealthy ? 'green' : 'red'}`}>
            Device: {dev.device_id || 'NO CERT'} ({dev.status || 'UNKNOWN'})
          </span>
          <span className={`pill ${riskPillClass(context?.process?.risk)}`}>
            ML Risk: {context?.process?.risk || 'UNKNOWN'}
            {context?.process?.score != null ? ` (${context.process.score.toFixed(3)})` : ''}
          </span>
          <span className={`pill ${context?.maintenance_window_active ? 'green' : 'amber'}`}>
            Window: {context?.maintenance_window_active ? 'OPEN' : 'CLOSED'}
          </span>
          <button className="btn sm" title="Re-authenticate for fresh Step-Up Auth" onClick={() => loginWithKeycloak(true)}>
            <KeyRound size={13} /> Step-Up
          </button>
          <button className="btn sm danger" onClick={() => logoutFromKeycloak()}>
            <LogOut size={13} /> Logout
          </button>
        </div>
      </header>

      <nav className="nav-tabs">
        <button className={`nav-tab ${activeTab === 'telemetry' ? 'active' : ''}`} onClick={() => setActiveTab('telemetry')}>
          <Activity size={15} /> Water Telemetry &amp; Access Console
        </button>
        <button className={`nav-tab ${activeTab === 'device' ? 'active' : ''}`} onClick={() => setActiveTab('device')}>
          <Laptop size={15} /> My Device &amp; History
        </button>
        {role === 'ADMIN' && (
          <button className={`nav-tab ${activeTab === 'admin' ? 'active' : ''}`} onClick={() => setActiveTab('admin')}>
            <Server size={15} /> Admin Registry &amp; Replay Controls
          </button>
        )}
        {(role === 'SUPERVISOR' || role === 'ADMIN') && (
          <button className={`nav-tab ${activeTab === 'approvals' ? 'active' : ''}`} onClick={() => setActiveTab('approvals')}>
            <ClipboardCheck size={15} /> Approval Queue {pendingCount > 0 ? `(${pendingCount})` : ''}
          </button>
        )}
        {role === 'ADMIN' && (
          <button className={`nav-tab ${activeTab === 'audit' ? 'active' : ''}`} onClick={() => setActiveTab('audit')}>
            <FileSearch size={15} /> Security Audit Logs
          </button>
        )}
      </nav>

      <main className="main-content">
        {context && !deviceHealthy && (
          <div className="alert danger" style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
            <Lock size={18} />
            <div>
              <strong>Endpoint Not Cryptographically Verified ({dev.cert_error || dev.status || 'NO_CLIENT_CERT'}).</strong>{' '}
              You can test Zero Trust enforcement live using the buttons below (all protected OT requests will be denied &amp; audited by OPA), or open <strong>My Device &amp; History</strong> for 1-minute <code>.p12</code> browser certificate import instructions.
            </div>
          </div>
        )}

        {activeTab === 'telemetry' && (
          <TelemetryTab context={context} telemetry={telemetry} anomalies={anomalies} onRefresh={refreshData} />
        )}
        {activeTab === 'device' && <DeviceHistoryTab context={context} myLogs={myLogs} />}
        {activeTab === 'admin' && role === 'ADMIN' && (
          <AdminRegistryTab context={context} devices={devices} onRefresh={refreshData} />
        )}
        {activeTab === 'approvals' && (role === 'SUPERVISOR' || role === 'ADMIN') && (
          <ApprovalsTab approvals={approvals} onRefresh={refreshData} />
        )}
        {activeTab === 'audit' && role === 'ADMIN' && (
          <AuditLogsTab summary={summary} allLogs={allLogs} onRefresh={refreshData} />
        )}
      </main>
    </div>
  );
}
