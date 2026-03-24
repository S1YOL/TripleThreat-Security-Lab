import { useState, useEffect, useRef, useCallback } from 'react';
import { useAuth } from '../context/AuthContext';
import { useMode } from '../context/ModeContext';
import * as api from '../api/client';
import { toast } from '../components/Toast';

const BLOCKED_TYPES = new Set(['LOGIN_BLOCKED', 'XSS_BLOCKED', 'IDOR_BLOCKED']);

// Each vulnerability knows which modes it's fixed in.
// If the current mode is NOT in fixedIn, the vuln is ACTIVE.
const VULN_CARDS = [
  { name: 'SQL Injection',       desc: 'String concatenation in queries',  key: 'sqli',      fixedIn: ['partial', 'secure'] },
  { name: 'Plain-text Passwords', desc: 'No hashing on stored passwords', key: 'plaintext', fixedIn: ['partial', 'secure'] },
  { name: 'No Rate Limiting',    desc: 'Unlimited login attempts',        key: 'ratelimit', fixedIn: ['partial', 'secure'] },
  { name: 'Stored XSS',          desc: 'Unescaped HTML in comments',      key: 'xss',       fixedIn: ['secure'] },
  { name: 'IDOR',                desc: 'Direct object reference on profiles', key: 'idor',   fixedIn: ['secure'] },
];

function getRiskLevel(score) {
  if (score >= 75) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 25) return 'medium';
  if (score > 0) return 'low';
  return 'none';
}

function getStatus(log) {
  if (log.suspicious) return 'ATTACK';
  if (BLOCKED_TYPES.has(log.event_type)) return 'BLOCKED';
  if (log.event_type === 'LOGIN_SUCCESS') return 'OK';
  return 'normal';
}

export default function DashboardPage() {
  const { user } = useAuth();
  const { mode, modeColor } = useMode();
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(true);
  const lastSeenId = useRef(0);

  const fetchLogs = useCallback(async () => {
    try {
      const data = await api.getLogs();
      const logList = Array.isArray(data) ? data : (data.logs || []);
      setLogs(logList);
    } catch {
      /* polling failure is silent */
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchLogs();
    const id = setInterval(fetchLogs, 5000);
    return () => clearInterval(id);
  }, [fetchLogs]);

  useEffect(() => {
    if (logs.length > 0) {
      lastSeenId.current = Math.max(...logs.map(l => l.id || 0));
    }
  }, [logs]);

  const handleClear = async () => {
    try {
      await api.clearLogs();
      setLogs([]);
      lastSeenId.current = 0;
      toast('Logs cleared', 'success');
    } catch {
      toast('Failed to clear logs', 'danger');
    }
  };

  const stats = {
    total: logs.length,
    suspicious: logs.filter((l) => l.suspicious).length,
    logins: logs.filter((l) => l.event_type === 'LOGIN_SUCCESS').length,
    blocked: logs.filter((l) => BLOCKED_TYPES.has(l.event_type)).length,
  };

  return (
    <div className="dashboard-page">
      <div className="dashboard-header">
        <div>
          <h1 className="page-title">Security Dashboard</h1>
          {user && <p className="page-subtitle">Logged in as <strong>{user.username}</strong></p>}
        </div>
        <div className="dashboard-actions">
          <button className="btn btn-ghost" onClick={fetchLogs}>Refresh</button>
          <button className="btn btn-ghost btn-danger-ghost" onClick={handleClear}>Clear Logs</button>
        </div>
      </div>

      <div className="stats-row">
        <StatCard label="Total Events" value={stats.total} color={modeColor} />
        <StatCard label="Suspicious Events" value={stats.suspicious} color="#f85149" />
        <StatCard label="Successful Logins" value={stats.logins} color="#3fb950" />
        <StatCard label="Attacks Blocked" value={stats.blocked} color="#388bfd" />
      </div>

      <div className="section-card">
        <div className="section-header">
          <h2 className="section-title">Event Log</h2>
          <span className="live-badge">LIVE</span>
        </div>
        {loading ? (
          <div className="loading-text">Loading events...</div>
        ) : logs.length === 0 ? (
          <div className="empty-text">No events recorded yet. Try logging in or running attacks.</div>
        ) : (
          <div className="log-table-wrap">
            <table className="log-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Event</th>
                  <th>Detail</th>
                  <th>IP</th>
                  <th>Mode</th>
                  <th>Risk</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((log, i) => {
                  const rs = parseInt(log.risk_score) || 0;
                  const rl = getRiskLevel(rs);
                  const status = getStatus(log);
                  const evtClass = log.event_type.toLowerCase().replace(/_/g, '-');
                  const rowClass = log.suspicious ? 'log-row-suspicious'
                    : log.event_type === 'LOGIN_SUCCESS' ? 'log-row-success'
                    : log.event_type === 'MODE_CHANGE' ? 'log-row-info' : '';

                  return (
                    <tr key={log.id || i} className={`log-row ${rowClass}`}>
                      <td className="log-time">{log.created_at}</td>
                      <td><span className={`event-badge event-${evtClass}`}>{log.event_type}</span></td>
                      <td className="log-detail">{log.detail || '-'}</td>
                      <td className="log-ip">{log.ip}</td>
                      <td><span className={`mode-tag mode-tag-${log.mode}`}>{log.mode}</span></td>
                      <td>
                        {rs > 0
                          ? <span className={`risk-mini risk-${rl}`}>{rs}</span>
                          : <span className="risk-mini risk-none">&mdash;</span>
                        }
                      </td>
                      <td>
                        <span className={`status-tag status-${status.toLowerCase()}`}>
                          {status === 'ATTACK' && '\u26A0 '}
                          {status === 'BLOCKED' && '\uD83D\uDEE1 '}
                          {status === 'OK' && '\u2713 '}
                          {status}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="section-card">
        <h2 className="section-title">Vulnerability Reference</h2>
        <div className="vuln-grid">
          {VULN_CARDS.map((v) => {
            const isFixed = v.fixedIn.includes(mode);
            return (
              <div key={v.key} className={`vuln-card ${isFixed ? 'vuln-fixed' : 'vuln-active'}`}>
                <h3 className="vuln-name">{v.name}</h3>
                <p className="vuln-desc">{v.desc}</p>
                <span className={`vuln-status ${isFixed ? 'vuln-status-fixed' : 'vuln-status-active'}`}>
                  {isFixed ? '\u2705 FIXED' : '\u26A0\uFE0F ACTIVE'}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

function StatCard({ label, value, color }) {
  const [display, setDisplay] = useState(0);

  useEffect(() => {
    if (value === 0) { setDisplay(0); return; }
    const from = display;
    const diff = value - from;
    if (diff === 0) return;
    const duration = 550;
    const start = performance.now();

    function tick(now) {
      const t = Math.min((now - start) / duration, 1);
      const ease = 1 - Math.pow(1 - t, 3);
      setDisplay(Math.round(from + diff * ease));
      if (t < 1) requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
  }, [value]);

  return (
    <div className="stat-card" style={{ '--stat-color': color }}>
      <div className="stat-number" style={{ color }}>{display}</div>
      <div className="stat-label">{label}</div>
    </div>
  );
}
