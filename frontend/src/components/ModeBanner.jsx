import { useMode } from '../context/ModeContext';

const LABELS = {
  vulnerable: 'VULNERABLE',
  partial: 'PARTIAL',
  secure: 'SECURE',
};

export default function ModeBanner() {
  const { mode, modeColor } = useMode();

  return (
    <span
      className={`mode-banner mode-${mode}`}
      style={{
        '--glow': modeColor,
        borderColor: modeColor,
        color: modeColor,
      }}
    >
      <span className="mode-dot" style={{ background: modeColor }} />
      {LABELS[mode]}
    </span>
  );
}
