import { useState, useEffect, useCallback } from 'react';

let addToast = () => {};

export function toast(message, type = 'info', duration = 3500) {
  addToast({ id: Date.now() + Math.random(), message, type, duration });
}

export default function ToastContainer() {
  const [toasts, setToasts] = useState([]);

  addToast = useCallback((t) => {
    setToasts((prev) => [...prev, t]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((x) => x.id !== t.id));
    }, t.duration);
  }, []);

  return (
    <div className="toast-container">
      {toasts.map((t) => (
        <div key={t.id} className={`toast toast-${t.type}`}>
          <span>{t.message}</span>
          <button className="toast-close" onClick={() => setToasts((p) => p.filter((x) => x.id !== t.id))}>&times;</button>
        </div>
      ))}
    </div>
  );
}
