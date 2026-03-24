import { useState } from 'react';
import { useMode } from '../context/ModeContext';
import QueryVisualizerTab from './lab/QueryVisualizerTab';
import AttackSimulatorTab from './lab/AttackSimulatorTab';
import BlindSQLiTab from './lab/BlindSQLiTab';
import SecondOrderTab from './lab/SecondOrderTab';
import DetectionEngineTab from './lab/DetectionEngineTab';

const TABS = [
  { id: 'query', label: '\uD83D\uDD0D Query Visualizer' },
  { id: 'attack', label: '\u26A1 Attack Simulator' },
  { id: 'blind', label: '\uD83D\uDC41 Blind SQLi' },
  { id: 'second', label: '\uD83D\uDD04 Second Order' },
  { id: 'detect', label: '\uD83D\uDD0E Detection Engine' },
];

const TAB_COMPONENTS = {
  query: QueryVisualizerTab,
  attack: AttackSimulatorTab,
  blind: BlindSQLiTab,
  second: SecondOrderTab,
  detect: DetectionEngineTab,
};

export default function LabPage() {
  const [activeTab, setActiveTab] = useState('query');
  const { mode } = useMode();
  const Component = TAB_COMPONENTS[activeTab];

  return (
    <div className="lab-page">
      <h1 className="page-title">Interactive Security Lab</h1>
      <p className="page-subtitle">
        Hands-on attack &amp; defense demos &mdash; current mode: <strong style={{ color: mode === 'vulnerable' ? '#f85149' : mode === 'partial' ? '#d29922' : '#3fb950' }}>{mode.toUpperCase()}</strong>
      </p>

      <div className="lab-tabs">
        {TABS.map((t) => (
          <button
            key={t.id}
            className={`lab-tab ${activeTab === t.id ? 'active' : ''}`}
            onClick={() => setActiveTab(t.id)}
          >
            {t.label}
          </button>
        ))}
      </div>

      <div className="lab-content">
        <Component key={mode} />
      </div>
    </div>
  );
}
