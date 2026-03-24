import { useState, useEffect } from 'react';
import * as api from '../../api/client';
import QueryCompare from '../../components/QueryCompare';
import RiskBadge from '../../components/RiskBadge';
import { toast } from '../../components/Toast';

export default function AttackSimulatorTab() {
  const [payloads, setPayloads] = useState([]);
  const [result, setResult] = useState(null);
  const [running, setRunning] = useState(null);

  useEffect(() => {
    api.getPayloads().then((d) => setPayloads(d.payloads || d || [])).catch(() => {});
  }, []);

  const launch = async (payload) => {
    setRunning(payload.id);
    const start = performance.now();
    try {
      const data = await api.runAttack(payload.id);
      data._elapsed = Math.round(performance.now() - start);
      data._name = payload.name;
      setResult(data);
    } catch (err) {
      toast(err.message, 'danger');
    } finally {
      setRunning(null);
    }
  };

  const difficultyColor = (d) => {
    if (d === 'Easy') return '#3fb950';
    if (d === 'Medium') return '#d29922';
    return '#f85149';
  };

  const isSuccess = result?.result === 'SUCCESS';
  const isBlocked = result?.result === 'BLOCKED';

  return (
    <div className="tab-section">
      <h2 className="tab-title">Attack Simulator</h2>
      <p className="tab-desc">Launch pre-built SQL injection payloads and observe the results.</p>

      <div className="attack-table-wrap">
        <table className="attack-table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Category</th>
              <th>Difficulty</th>
              <th>CVSS</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {payloads.map((p) => (
              <tr key={p.id}>
                <td className="payload-name">{p.name}</td>
                <td><span className="cat-badge">{p.category}</span></td>
                <td><span style={{ color: difficultyColor(p.difficulty) }}>{p.difficulty}</span></td>
                <td><span className="cvss-score">{p.cvss}</span></td>
                <td>
                  <button
                    className="btn btn-sm btn-attack"
                    onClick={() => launch(p)}
                    disabled={running === p.id}
                  >
                    {running === p.id ? 'Running...' : 'Launch'}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {result && (
        <>
          <div className={`attack-result ${isSuccess ? 'attack-success' : isBlocked ? 'attack-blocked' : 'attack-failed'}`}>
            <div className="attack-result-header">
              <span className="attack-result-status">
                {isSuccess ? '\uD83D\uDCA5 ' : isBlocked ? '\uD83D\uDEE1\uFE0F ' : '\u2717 '}
                {result.result}
              </span>
              <span className="attack-result-name">{result._name}</span>
              <span className="attack-result-time">{result._elapsed}ms</span>
            </div>
            <div className="attack-result-note">
              {isSuccess
                ? 'Attack bypassed authentication \u2014 the vulnerable query was exploited.'
                : isBlocked
                  ? 'Defense held \u2014 parameterized query neutralized the payload.'
                  : 'Payload did not return a result.'}
            </div>
            {result.user_obtained && (
              <div className="attack-result-note" style={{ color: 'var(--vuln-color)' }}>
                User obtained: <strong>{result.user_obtained}</strong>
              </div>
            )}
            {result.risk?.risk_level && <RiskBadge level={result.risk.risk_level} score={result.risk.score} />}
          </div>

          <QueryCompare
            vulnerable={result.query_executed}
            parameterized={result.query_safe}
            injection={result.payload?.username}
          />

          {result.risk?.matches?.length > 0 && (
            <div className="signatures-list">
              <h4>Matched Signatures</h4>
              <ul>
                {result.risk.matches.map((s, i) => (
                  <li key={i} className="sig-item">
                    <span className="sig-cat">{s.category}</span>
                    <span className="sig-desc">{s.description}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
    </div>
  );
}
