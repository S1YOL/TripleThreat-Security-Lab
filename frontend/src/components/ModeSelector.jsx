import { useMode } from '../context/ModeContext';

const MODES = ['vulnerable', 'partial', 'secure'];
const COLORS = {
  vulnerable: '#f85149',
  partial: '#d29922',
  secure: '#3fb950',
};

export default function ModeSelector() {
  const { mode, setMode } = useMode();

  return (
    <div className="mode-selector">
      {MODES.map((m) => (
        <button
          key={m}
          className={`mode-btn ${mode === m ? 'active' : ''}`}
          style={mode === m ? { background: COLORS[m], borderColor: COLORS[m], color: '#0d1117' } : {}}
          onClick={() => setMode(m)}
        >
          {m.charAt(0).toUpperCase() + m.slice(1)}
        </button>
      ))}
    </div>
  );
}
