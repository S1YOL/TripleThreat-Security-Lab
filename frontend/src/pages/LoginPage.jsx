import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useMode } from '../context/ModeContext';
import CopyButton from '../components/CopyButton';
import { toast } from '../components/Toast';

const CREDS = [
  { user: 'admin', pass: 'password123' },
  { user: 'alice', pass: 'alice2024' },
  { user: 'bob', pass: 'letmein' },
];

const PAYLOADS_VULN = [
  "' OR '1'='1' --",
  "admin'--",
  "' UNION SELECT * FROM users --",
];

export default function LoginPage() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const { login } = useAuth();
  const { mode } = useMode();
  const navigate = useNavigate();

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await login(username, password);
      toast('Login successful', 'success');
      navigate('/app/dashboard');
    } catch (err) {
      setError(err.message || 'Login failed');
      toast(err.message || 'Login failed', 'danger');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="login-page">
      <div className="login-card">
        <div className="scan-line" />
        <h1 className="login-title">Access Terminal</h1>
        <p className="login-subtitle">Authenticate to proceed</p>

        <form onSubmit={handleSubmit} className="login-form">
          <div className="form-group">
            <label className="form-label">Username</label>
            <input
              className="form-input"
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Enter username"
              autoFocus
            />
          </div>
          <div className="form-group">
            <label className="form-label">Password</label>
            <input
              className="form-input"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter password"
            />
          </div>
          {error && <div className="form-error">{error}</div>}
          <button className="btn btn-primary btn-block" type="submit" disabled={submitting}>
            {submitting ? 'Authenticating...' : 'Login'}
          </button>
        </form>

        <div className="login-creds">
          <h3 className="section-label">Valid Credentials</h3>
          <div className="creds-grid">
            {CREDS.map((c) => (
              <div key={c.user} className="cred-chip">
                <span className="cred-user">{c.user}</span>
                <span className="cred-sep">/</span>
                <span className="cred-pass">{c.pass}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="login-cheatsheet">
        <h2 className="cheatsheet-title">
          {mode === 'secure' ? 'Defense Reference' : 'Attack Cheat Sheet'}
        </h2>
        {mode === 'secure' ? (
          <div className="cheatsheet-content">
            <p className="cheatsheet-desc">
              In <strong>secure mode</strong>, all queries use parameterized statements.
              User input is bound as parameters, never concatenated into SQL strings.
            </p>
            <pre className="cheatsheet-code">
{`cursor.execute(
  "SELECT * FROM users WHERE username = ? AND password = ?",
  (username, password)
)`}
            </pre>
            <p className="cheatsheet-note">SQL injection payloads will be treated as literal text.</p>
          </div>
        ) : (
          <div className="cheatsheet-content">
            <h4>SQL Injection Payloads</h4>
            <div className="payload-list">
              {PAYLOADS_VULN.map((p) => (
                <div key={p} className="payload-item">
                  <code className="payload-code">{p}</code>
                  <CopyButton text={p} />
                </div>
              ))}
            </div>
            {mode === 'vulnerable' && (
              <p className="cheatsheet-hint">
                Try entering a payload as the username to bypass authentication.
              </p>
            )}
            {mode === 'partial' && (
              <p className="cheatsheet-hint">
                Partial mode blocks some payloads. Try edge cases!
              </p>
            )}
          </div>
        )}
      </div>

      <div className="security-notice">
        This is an intentionally vulnerable application for educational use only.
        Never use these techniques on systems without explicit authorization.
      </div>
    </div>
  );
}
