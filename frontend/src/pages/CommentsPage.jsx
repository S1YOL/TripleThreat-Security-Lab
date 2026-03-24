import { useState, useEffect } from 'react';
import { useMode } from '../context/ModeContext';
import { useAuth } from '../context/AuthContext';
import * as api from '../api/client';
import { toast } from '../components/Toast';

const XSS_HINTS = {
  vulnerable: [
    '<script>alert("XSS")</script>',
    '<img src=x onerror=alert("hacked")>',
    '<marquee>pwned</marquee>',
  ],
  partial: [
    '<script>alert("XSS")</script>',
    '<img src=x onerror=alert("hacked")>',
  ],
  secure: ['All HTML is escaped. XSS is not possible.'],
};

export default function CommentsPage() {
  const [comments, setComments] = useState([]);
  const [content, setContent] = useState('');
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const { mode } = useMode();
  const { user } = useAuth();

  const fetchComments = async () => {
    try {
      const data = await api.getComments();
      setComments(data.comments || data || []);
    } catch { /* ignore */ }
    finally { setLoading(false); }
  };

  useEffect(() => { fetchComments(); }, []);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!content.trim()) return;
    setSubmitting(true);
    try {
      const data = await api.postComment(content);
      setContent('');
      fetchComments();
      if (data.blocked) {
        toast('XSS payload was sanitized', 'warn');
      } else {
        toast('Comment posted', 'success');
      }
    } catch (err) {
      toast(err.message, 'danger');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="comments-page">
      <h1 className="page-title">Comments</h1>
      <p className="page-subtitle">
        {mode === 'secure'
          ? 'Comments are sanitized — XSS payloads are escaped.'
          : mode === 'partial'
            ? 'SQLi is fixed but XSS is still open — comments render raw HTML!'
            : 'Stored XSS is possible — comments render raw HTML!'}
      </p>

      <div className="comments-layout">
        <div className="comment-form-card">
          <h2 className="section-title">Post a Comment</h2>
          <form onSubmit={handleSubmit}>
            <div className="form-group">
              <textarea
                className="form-textarea"
                rows={4}
                value={content}
                onChange={(e) => setContent(e.target.value)}
                placeholder="Write a comment..."
              />
            </div>
            <button className="btn btn-primary btn-block" disabled={submitting}>
              {submitting ? 'Posting...' : 'Post Comment'}
            </button>
          </form>

          <div className="xss-hints">
            <h4 className="section-label">
              {mode === 'vulnerable' ? 'XSS Payloads to Try' : 'XSS Status'}
            </h4>
            {XSS_HINTS[mode].map((h, i) => (
              <div key={i} className="hint-chip" onClick={() => mode !== 'secure' && setContent(h)}>
                <code>{h}</code>
              </div>
            ))}
          </div>
        </div>

        <div className="comment-list-card">
          <h2 className="section-title">Comments ({comments.length})</h2>
          {loading ? (
            <div className="loading-text">Loading comments...</div>
          ) : comments.length === 0 ? (
            <div className="empty-text">No comments yet. Be the first!</div>
          ) : (
            <div className="comment-list">
              {[...comments].reverse().map((c, i) => (
                <div key={c.id || i} className="comment-item">
                  <div className="comment-header">
                    <span className="comment-author">{c.author || 'anonymous'}</span>
                    <span className="comment-time">{c.created_at || ''}</span>
                  </div>
                  <div className="comment-body">
                    {mode !== 'secure' ? (
                      <div dangerouslySetInnerHTML={{ __html: c.content }} />
                    ) : (
                      <p>{c.content}</p>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
