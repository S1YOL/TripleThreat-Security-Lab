import { useState } from 'react';
import * as api from '../../api/client';
import RiskBadge from '../../components/RiskBadge';
import { toast } from '../../components/Toast';

const BOOLEAN_EXAMPLES = [
  "admin' AND 1=1 --",
  "admin' AND 1=2 --",
  "' OR EXISTS(SELECT 1 FROM users WHERE username='admin') --",
];

const TIME_EXAMPLES = [
  "admin' AND (SELECT CASE WHEN 1=1 THEN randomblob(100000000) ELSE 1 END) --",
  "' OR (SELECT CASE WHEN (SELECT length(password) FROM users WHERE username='admin')>5 THEN randomblob(100000000) ELSE 1 END) --",
];

export default function BlindSQLiTab() {
  const [username, setUsername] = useState('');
  const [path, setPath] = useState('vulnerable');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);

  const probe = async () => {
    setLoading(true);
    const start = performance.now();
    try {
      const data = await api.runBlindProbe(username, path);
      data._elapsed = Math.round(performance.now() - start);
      setResult(data);
    } catch (err) {
      toast(err.message, 'danger');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="tab-section">
      <h2 className="tab-title">Blind SQL Injection</h2>
      <p className="tab-desc">Test boolean-based and time-based blind injection techniques.</p>

      <div className="blind-section">
        <h3 className="subsection-title">Boolean-Based</h3>
        <div className="chip-row">
          {BOOLEAN_EXAMPLES.map((ex) => (
            <button key={ex} className="chip" onClick={() => setUsername(ex)}>{ex}</button>
          ))}
        </div>
      </div>

      <div className="blind-section">
        <h3 className="subsection-title">Time-Based</h3>
        <div className="chip-row">
          {TIME_EXAMPLES.map((ex) => (
            <button key={ex} className="chip" onClick={() => setUsername(ex)}>{ex}</button>
          ))}
        </div>
      </div>

      <div className="input-row">
        <div className="form-group" style={{ flex: 2 }}>
          <label className="form-label">Username / Payload</label>
          <input className="form-input" value={username} onChange={(e) => setUsername(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && probe()} placeholder="Enter blind SQLi payload" />
        </div>
        <div className="form-group">
          <label className="form-label">Path</label>
          <div className="radio-group">
            <label className="radio-label">
              <input type="radio" name="blind-path" value="vulnerable" checked={path === 'vulnerable'} onChange={() => setPath('vulnerable')} />
              Vulnerable
            </label>
            <label className="radio-label">
              <input type="radio" name="blind-path" value="secure" checked={path === 'secure'} onChange={() => setPath('secure')} />
              Secure
            </label>
          </div>
        </div>
        <button className="btn btn-primary" onClick={probe} disabled={loading}>
          {loading ? 'Probing...' : 'Probe'}
        </button>
      </div>

      {result && (
        <div className={`result-panel ${result.found ? 'result-success' : 'result-failed'}`}>
          <div className="result-status">
            {result.found ? 'USER FOUND' : 'NOT FOUND'}
          </div>
          <div className="result-meta">
            <span className="result-time">{result._elapsed}ms</span>
            {result._elapsed > 1000 && <span className="time-badge">TIME-BASED</span>}
          </div>
          {result.risk?.risk_level && <RiskBadge level={result.risk.risk_level} score={result.risk.score} />}
          {result.query && (
            <div className="blind-query">
              <h4>Query Executed</h4>
              <pre className="query-code">{result.query}</pre>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
