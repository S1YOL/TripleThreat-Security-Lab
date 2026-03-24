import { createContext, useContext, useState, useCallback, useEffect } from 'react';
import * as api from '../api/client';

const ModeContext = createContext();

const COLORS = {
  vulnerable: '#f85149',
  partial: '#d29922',
  secure: '#3fb950',
};

export function ModeProvider({ children }) {
  const [mode, setModeState] = useState('vulnerable');
  const [transitioning, setTransitioning] = useState(false);

  useEffect(() => {
    api.getMode().then((d) => setModeState(d.mode || 'vulnerable')).catch(() => {});
  }, []);

  const setMode = useCallback(async (newMode) => {
    if (newMode === mode) return;
    setTransitioning(true);
    try {
      await api.setMode(newMode);
      setModeState(newMode);
    } catch {
      /* ignore */
    }
    setTimeout(() => setTransitioning(false), 1200);
  }, [mode]);

  const modeColor = COLORS[mode] || COLORS.vulnerable;

  return (
    <ModeContext.Provider value={{ mode, setMode, modeColor, transitioning }}>
      {children}
    </ModeContext.Provider>
  );
}

export const useMode = () => useContext(ModeContext);
