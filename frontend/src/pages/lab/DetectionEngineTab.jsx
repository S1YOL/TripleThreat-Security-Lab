import { useState } from 'react';
import * as api from '../../api/client';
import RiskBadge from '../../components/RiskBadge';
import { toast } from '../../components/Toast';

const QUICK_PAYLOADS = [
  "' OR '1'='1",
  "admin'--",
  "' UNION SELECT * FROM users --",
  "1; DROP TABLE users",
  "' AND 1=CONVERT(int,@@version)--",
  "admin' AND (SELECT COUNT(*) FROM users)>0 --",
  "' OR SLEEP(5)--",
  "1' ORDER BY 1--",
  "' HAVING 1=1--",
  "normaluser123",
];

export default function DetectionEngineTab() {
  const [input, setInput] = useState('');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [showLibrary, setShowLibrary] = useState(false);

  const analyze = async () => {
    if (!input.trim()) return;
    setLoading(true);
    try {
      const data = await api.detectPayload(input);
      setResult(data);
    } catch (err) {
      toast(err.message, 'danger');
    } finally {
      setLoading(false);
    }
  };

  const grouped = result?.all_signatures
    ? result.all_signatures.reduce((acc, s) => {
        (acc[s.category] = acc[s.category] || []).push(s);
        return acc;
      }, {})
    : {};

  return (
    <div className="tab-section">
      <h2 className="tab-title">Detection Engine</h2>
      <p className="tab-desc">Analyze any input against the SQL injection signature library.</p>

      <div className="form-group">
        <label className="form-label">Input to Analyze</label>
        <textarea
          className="form-textarea"
          rows={4}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Enter a potential SQL injection payload..."
        />
      </div>

      <div className="chip-row">
        {QUICK_PAYLOADS.map((p) => (
          <button key={p} className="chip" onClick={() => setInput(p)}>{p}</button>
        ))}
      </div>

      <button className="btn btn-primary" onClick={analyze} disabled={loading} style={{ marginTop: '1rem' }}>
        {loading ? 'Analyzing...' : 'Analyze'}
      </button>

      {result && (
        <>
          <div className="detect-summary">
            <RiskBadge level={result.risk_level} score={result.score} />
            <div className="score-bar-wrap">
              <div className="score-bar" style={{ width: `${Math.min(result.score || 0, 100)}%` }} />
            </div>
            {result.categories?.length > 0 && (
              <div className="matched-cats">
                {result.categories.map((c) => (
                  <span key={c} className="cat-badge">{c}</span>
                ))}
              </div>
            )}
          </div>

          {result.matches?.length > 0 && (
            <div className="section-card">
              <h3 className="section-title">Matched Signatures</h3>
              <table className="sig-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Category</th>
                    <th>Weight</th>
                    <th>Description</th>
                    <th>Pattern</th>
                  </tr>
                </thead>
                <tbody>
                  {result.matches.map((s) => (
                    <tr key={s.id}>
                      <td>{s.id}</td>
                      <td><span className="cat-badge">{s.category}</span></td>
                      <td>
                        <div className="weight-bar-wrap">
                          <div className="weight-bar" style={{ width: `${(s.weight / 10) * 100}%` }} />
                          <span className="weight-num">{s.weight}</span>
                        </div>
                      </td>
                      <td>{s.description}</td>
                      <td><code className="sig-pattern">{s.pattern}</code></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {Object.keys(grouped).length > 0 && (
            <div className="section-card">
              <button className="btn btn-ghost" onClick={() => setShowLibrary(!showLibrary)} style={{ marginBottom: '1rem' }}>
                {showLibrary ? 'Hide' : 'Show'} Full Signature Library ({result.all_signatures?.length || 0})
              </button>
              {showLibrary && Object.entries(grouped).map(([cat, sigs]) => (
                <div key={cat} className="sig-group">
                  <h4 className="sig-group-title">{cat} <span className="sig-group-count">({sigs.length})</span></h4>
                  <div className="sig-group-items">
                    {sigs.map((s) => (
                      <div key={s.id} className="sig-group-item">
                        <span className="sig-id">#{s.id}</span>
                        <span className="sig-desc">{s.description}</span>
                        <code className="sig-pattern">{s.pattern}</code>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}
