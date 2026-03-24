import { AnimatePresence, motion } from 'framer-motion';
import { useMode } from '../context/ModeContext';

const LABELS = {
  vulnerable: 'VULNERABLE',
  partial: 'PARTIAL',
  secure: 'SECURE',
};

export default function ModeTransition() {
  const { mode, modeColor, transitioning } = useMode();

  return (
    <AnimatePresence>
      {transitioning && (
        <motion.div
          className="mode-transition-overlay"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.4 }}
        >
          <motion.div
            initial={{ scale: 0.8, opacity: 0 }}
            animate={{ scale: 1, opacity: 1 }}
            exit={{ scale: 1.2, opacity: 0 }}
            transition={{ duration: 0.5 }}
            className="mode-transition-text"
            style={{
              color: modeColor,
              textShadow: `0 0 20px ${modeColor}, 0 0 40px ${modeColor}, 0 0 80px ${modeColor}`,
            }}
          >
            <span className="mode-transition-label">Switching to</span>
            <span className="mode-transition-mode">{LABELS[mode]}</span>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
