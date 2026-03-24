import { Routes, Route, Navigate, useLocation } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import { useAuth } from './context/AuthContext';
import Navbar from './components/Navbar';
import ParticleCanvas from './components/ParticleCanvas';
import ModeTransition from './components/ModeTransition';
import ToastContainer from './components/Toast';
import LoginPage from './pages/LoginPage';
import DashboardPage from './pages/DashboardPage';
import LabPage from './pages/LabPage';
import CommentsPage from './pages/CommentsPage';
import ProfilePage from './pages/ProfilePage';

function ProtectedRoute({ children }) {
  const { user, loading } = useAuth();
  if (loading) return <div className="loading-screen">Loading...</div>;
  if (!user) return <Navigate to="/app/login" replace />;
  return children;
}

const pageVariants = {
  initial: { opacity: 0, y: 12 },
  animate: { opacity: 1, y: 0 },
  exit: { opacity: 0, y: -12 },
};

function AnimatedPage({ children }) {
  return (
    <motion.div
      variants={pageVariants}
      initial="initial"
      animate="animate"
      exit="exit"
      transition={{ duration: 0.25 }}
      className="page-wrapper"
    >
      {children}
    </motion.div>
  );
}

export default function App() {
  const location = useLocation();

  return (
    <>
      <ParticleCanvas />
      <ModeTransition />
      <Navbar />
      <main className="main-content">
        <AnimatePresence mode="wait">
          <Routes location={location} key={location.pathname}>
            <Route path="/app/login" element={<AnimatedPage><LoginPage /></AnimatedPage>} />
            <Route path="/app/dashboard" element={<ProtectedRoute><AnimatedPage><DashboardPage /></AnimatedPage></ProtectedRoute>} />
            <Route path="/app/lab" element={<ProtectedRoute><AnimatedPage><LabPage /></AnimatedPage></ProtectedRoute>} />
            <Route path="/app/comments" element={<ProtectedRoute><AnimatedPage><CommentsPage /></AnimatedPage></ProtectedRoute>} />
            <Route path="/app/profile/:userId?" element={<ProtectedRoute><AnimatedPage><ProfilePage /></AnimatedPage></ProtectedRoute>} />
            <Route path="*" element={<Navigate to="/app/login" replace />} />
          </Routes>
        </AnimatePresence>
      </main>
      <ToastContainer />
    </>
  );
}
