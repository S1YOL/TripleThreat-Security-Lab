import { useState, useEffect } from 'react';
import { useParams, Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useMode } from '../context/ModeContext';
import * as api from '../api/client';
import { toast } from '../components/Toast';

export default function ProfilePage() {
  const { userId } = useParams();
  const { user: currentUser } = useAuth();
  const { mode } = useMode();
  const [profile, setProfile] = useState(null);
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);

  const targetId = userId || currentUser?.id || 1;
  const isOwnProfile = !userId || String(userId) === String(currentUser?.id);

  // IDOR is open in both vulnerable AND partial mode
  const idorOpen = mode !== 'secure';
  // Password is exposed when IDOR is open and password_plain exists
  const showPlainPassword = idorOpen && profile?.password_plain;

  useEffect(() => {
    setLoading(true);
    api.getProfile(targetId)
      .then((d) => setProfile(d.user || d))
      .catch((err) => {
        if (err.status === 403) {
          toast('Access denied — IDOR blocked in secure mode', 'warn');
        } else {
          toast(err.message, 'danger');
        }
      })
      .finally(() => setLoading(false));
  }, [targetId]);

  useEffect(() => {
    api.getUsers()
      .then((d) => setUsers(d.users || d || []))
      .catch(() => {});
  }, []);

  return (
    <div className="profile-page">
      <div className="profile-main">
        <h1 className="page-title">User Profile</h1>

        {!isOwnProfile && idorOpen && (
          <div className="idor-alert">
            <strong>IDOR Vulnerability!</strong> You are viewing another user's profile.
            {mode === 'partial'
              ? ' Partial mode fixes SQLi but IDOR is still open — no access control check.'
              : ' In vulnerable mode, there is no access control check.'}
          </div>
        )}

        {loading ? (
          <div className="loading-text">Loading profile...</div>
        ) : profile ? (
          <div className="profile-card">
            <div className="profile-avatar">
              {(profile.username || 'U').charAt(0).toUpperCase()}
            </div>
            <div className="profile-info">
              <h2 className="profile-username">{profile.username}</h2>
              <div className="profile-detail">
                <span className="profile-label">User ID</span>
                <span className="profile-value">{profile.id}</span>
              </div>
              <div className="profile-detail">
                <span className="profile-label">Joined</span>
                <span className="profile-value">{profile.created_at || 'N/A'}</span>
              </div>

              {showPlainPassword ? (
                <div className="profile-detail profile-danger">
                  <span className="profile-label">Password (plain)</span>
                  <span className="profile-value danger-flicker">{profile.password_plain}</span>
                </div>
              ) : (
                <div className="profile-detail">
                  <span className="profile-label">Password</span>
                  <span className="profile-value">{'*'.repeat(10)} (hashed)</span>
                </div>
              )}
            </div>
          </div>
        ) : (
          <div className="empty-text">Profile not found.</div>
        )}

        <div className="hint-box">
          <h3 className="section-label">IDOR Explanation</h3>
          <p>
            <strong>Insecure Direct Object Reference (IDOR)</strong> occurs when an application
            exposes internal object IDs (like user IDs) without proper authorization checks.
          </p>
          {idorOpen ? (
            <p>
              Try changing the user ID in the URL (e.g., <code>/app/profile/2</code>) to access
              other users' profiles. In <strong>{mode} mode</strong>, no ownership check is enforced.
            </p>
          ) : (
            <p>
              In <strong>secure mode</strong>, the server checks that your session user ID matches
              the requested profile. Accessing <code>/app/profile/2</code> when you are user 1
              returns a 403 and logs the attempt.
            </p>
          )}
        </div>
      </div>

      <div className="profile-sidebar">
        <h3 className="section-title">
          All Users
          {idorOpen && (
            <span style={{ fontSize: '0.7rem', color: 'var(--vuln-color)', fontWeight: 400, marginLeft: '0.5rem' }}>
              (click to exploit IDOR)
            </span>
          )}
        </h3>
        <div className="user-list">
          {users.map((u) => (
            <Link
              key={u.id}
              to={`/app/profile/${u.id}`}
              className={`user-item ${String(u.id) === String(targetId) ? 'user-active' : ''}`}
            >
              <span className="user-avatar-sm">{(u.username || 'U').charAt(0).toUpperCase()}</span>
              <span className="user-name">{u.username}</span>
              <span className="user-id">#{u.id}</span>
            </Link>
          ))}
        </div>
      </div>
    </div>
  );
}
