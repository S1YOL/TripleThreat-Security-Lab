import { useState } from 'react';
import * as api from '../../api/client';
import { toast } from '../../components/Toast';

const EXAMPLES = ["admin'--", "' OR '1'='1", "alice", "bob"];

export default function SecondOrderTab() {
  const [name, setName] = useState('');
  const [storeResult, setStoreResult] = useState(null);
  const [queryResult, setQueryResult] = useState(null);
  const [storing, setStoring] = useState(false);
  const [querying, setQuerying] = useState(false);

  const handleStore = async () => {
    setStoring(true);
    try {
      const data = await api.storeDisplayName(name);
      setStoreResult(data);
      toast('Display name stored', 'success');
    } catch (err) {
      toast(err.message, 'danger');
    } finally {
      setStoring(false);
    }
  };

  const handleQuery = async () => {
    setQuerying(true);
    try {
      const data = await api.runSecondOrder();
      setQueryResult(data);
    } catch (err) {
      toast(err.message, 'danger');
    } finally {
      setQuerying(false);
    }
  };

  return (
    <div className="tab-section">
      <h2 className="tab-title">Second-Order SQL Injection</h2>
      <p className="tab-desc">
        Malicious input is stored safely, then used unsafely in a later query.
        Two stages: store the payload, then trigger it.
      </p>

      <div className="second-order-stages">
        <div className="stage-card">
          <h3 className="stage-title">Stage 1: Store Display Name</h3>
          <div className="chip-row">
            {EXAMPLES.map((ex) => (
              <button key={ex} className="chip" onClick={() => setName(ex)}>{ex}</button>
            ))}
          </div>
          <div className="input-row">
            <div className="form-group" style={{ flex: 1 }}>
              <input className="form-input" value={name} onChange={(e) => setName(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && handleStore()} placeholder="Enter display name" />
            </div>
            <button className="btn btn-primary" onClick={handleStore} disabled={storing}>
              {storing ? 'Storing...' : 'Store'}
            </button>
          </div>
          {storeResult && (
            <div className="stage-result">
              <span className="text-muted">Stored as: </span>
              <code>{storeResult.display_name || name}</code>
            </div>
          )}
        </div>

        <div className="stage-arrow">&#x2193;</div>

        <div className="stage-card">
          <h3 className="stage-title">Stage 2: Execute Query</h3>
          <p className="tab-desc">The stored name is now used in a SQL query.</p>
          <button className="btn btn-primary" onClick={handleQuery} disabled={querying}>
            {querying ? 'Querying...' : 'Execute Query'}
          </button>

          {queryResult && (
            <>
              <div className={`result-panel ${queryResult.user ? 'result-success' : 'result-failed'}`}>
                <div className="result-status">
                  {queryResult.user ? 'INJECTION SUCCEEDED' : 'INJECTION FAILED'}
                </div>
                <div className="result-detail">
                  <span className="text-muted">Display name: </span>
                  <code>{queryResult.display_name}</code>
                </div>
                {queryResult.user && (
                  <div className="result-detail">User obtained: <strong>{queryResult.user}</strong></div>
                )}
                <div className="result-detail">
                  <span className="text-muted">Mode: </span>{queryResult.mode}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
