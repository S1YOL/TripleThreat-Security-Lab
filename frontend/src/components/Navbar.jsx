import { NavLink, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import ModeBanner from './ModeBanner';
import ModeSelector from './ModeSelector';

export default function Navbar() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = async () => {
    await logout();
    navigate('/app/login');
  };

  return (
    <nav className="navbar">
      <div className="navbar-inner">
        <div className="navbar-brand">
          <span className="brand-glitch" data-text="TripleThreat Lab">
            <span className="brand-icon">&#9876;&#65039;</span> TripleThreat Lab
          </span>
          <span className="brand-cursor">_</span>
        </div>

        <ModeBanner />
        <ModeSelector />

        {user && (
          <div className="navbar-links">
            <NavLink to="/app/dashboard" className={({ isActive }) => isActive ? 'nav-link active' : 'nav-link'}>Dashboard</NavLink>
            <NavLink to="/app/lab" className={({ isActive }) => isActive ? 'nav-link active' : 'nav-link'}>Lab</NavLink>
            <NavLink to="/app/comments" className={({ isActive }) => isActive ? 'nav-link active' : 'nav-link'}>Comments</NavLink>
            <NavLink to="/app/profile" className={({ isActive }) => isActive ? 'nav-link active' : 'nav-link'}>Profile</NavLink>
            <button className="nav-link nav-logout" onClick={handleLogout}>Logout</button>
          </div>
        )}
      </div>
    </nav>
  );
}
