import { useState, useEffect, useRef } from 'react';
import * as api from '../../api/client';
import QueryCompare from '../../components/QueryCompare';
import RiskBadge from '../../components/RiskBadge';
import { toast } from '../../components/Toast';

export default function QueryVisualizerTab() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [detection, setDetection] = useState(null);
  const debounceRef = useRef(null);

  useEffect(() => {
    const input = username || password;
    if (!input) { setDetection(null); return; }
    clearTimeout(debounceRef.current);
    debounceRef.current = setTimeout(async () => {
      try {
        const d = await api.detectPayload(input);
        setDetection(d);
      } catch { /* ignore */ }
    }, 300);
    return () => clearTimeout(debounceRef.current);
  }, [username, password]);

  const handleRun = async () => {
    setLoading(true);
    try {
      const data = await api.runQuery(username, password);
      setResult(data);
    } catch (err) {
      toast(err.message, 'danger');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="tab-section">
      <h2 className="tab-title">Query Visualizer</h2>
      <p className="tab-desc">See how your input gets embedded into SQL queries in real-time.</p>

      <div className="input-row">
        <div className="form-group">
          <label className="form-label">Username</label>
          <input className="form-input" value={username} onChange={(e) => setUsername(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && handleRun()} placeholder="e.g. admin' --" />
        </div>
        <div className="form-group">
          <label className="form-label">Password</label>
          <input className="form-input" value={password} onChange={(e) => setPassword(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && handleRun()} placeholder="e.g. anything" />
        </div>
        <button className="btn btn-primary" onClick={handleRun} disabled={loading}>
          {loading ? 'Running...' : 'Run Query'}
        </button>
      </div>

      {detection && (
        <div className="live-risk">
          <RiskBadge level={detection.risk_level} score={detection.score} />
          {detection.matches?.length > 0 && (
            <span className="sig-count">{detection.matches.length} signature(s) matched</span>
          )}
        </div>
      )}

      <QueryCompare
        vulnerable={result?.vulnerable_query}
        parameterized={result?.safe_query}
        injection={username}
      />

      {result && (
        <div className={`result-panel ${result.result === 'SUCCESS' ? 'result-success' : 'result-failed'}`}>
          <div className="result-status">{result.result}</div>
          {result.user_obtained && <div className="result-detail">User obtained: <strong>{result.user_obtained}</strong></div>}
          {result.message && <div className="result-detail">{result.message}</div>}
        </div>
      )}

      {detection?.matches?.length > 0 && (
        <div className="signatures-list">
          <h4>Matched Signatures</h4>
          <ul>
            {detection.matches.map((s, i) => (
              <li key={i} className="sig-item">
                <span className="sig-cat">{s.category}</span>
                <span className="sig-desc">{s.description}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
