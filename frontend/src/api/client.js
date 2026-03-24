const BASE = '';

let onAuthError = null;
export function setAuthErrorHandler(handler) {
  onAuthError = handler;
}

async function request(url, options = {}) {
  const res = await fetch(`${BASE}${url}`, {
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', ...options.headers },
    ...options,
  });
  if (res.status === 401 && !url.includes('/api/login') && !url.includes('/api/me')) {
    if (onAuthError) onAuthError();
    const err = new Error('Session expired');
    err.status = 401;
    throw err;
  }
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    const err = new Error(body.error || body.message || res.statusText);
    err.status = res.status;
    throw err;
  }
  const text = await res.text();
  return text ? JSON.parse(text) : {};
}

export const getMode = () => request('/api/mode');
export const setMode = (mode) => request('/api/mode', { method: 'POST', body: JSON.stringify({ mode }) });

export const getMe = () => request('/api/me');
export const login = (username, password) =>
  request('/api/login', { method: 'POST', body: JSON.stringify({ username, password }) });
export const logout = () => fetch('/logout', { credentials: 'include' }).then(() => ({}));

export const getLogs = () => request('/api/logs');
export const clearLogs = () => request('/api/logs/clear', { method: 'POST' });

export const getPayloads = () => request('/api/payloads');
export const runAttack = (payloadId) =>
  request('/api/attack', { method: 'POST', body: JSON.stringify({ payload_id: payloadId }) });

export const runQuery = (username, password) =>
  request('/api/query', { method: 'POST', body: JSON.stringify({ username, password }) });

export const runBlindProbe = (username, modeOverride) => {
  const params = new URLSearchParams({ username });
  if (modeOverride) params.set('mode_override', modeOverride);
  return request(`/api/blind?${params}`);
};

export const detectPayload = (text) =>
  request(`/api/detect?${new URLSearchParams({ text })}`);

export const storeDisplayName = (name) =>
  request('/api/second-order/store', { method: 'POST', body: JSON.stringify({ display_name: name }) });

export const runSecondOrder = () => request('/api/second-order/query');

export const getComments = () => request('/api/comments');
export const postComment = (content) =>
  request('/api/comments', { method: 'POST', body: JSON.stringify({ content }) });

export const getProfile = (userId) => request(`/api/profile/${userId}`);
export const getUsers = () => request('/api/users');
