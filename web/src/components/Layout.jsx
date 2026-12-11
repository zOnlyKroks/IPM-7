import { NavLink, Outlet } from 'react-router-dom'
import { useAuth } from '../auth.jsx'
import { ROLE, label } from '../labels.js'
import ThemeToggle from './ThemeToggle.jsx'
import Logo from './Logo.jsx'

// Navigation in Bereichen. Ein Bereich ohne sichtbaren Eintrag (z. B. Verwaltung fuer Betrachter) entfaellt ganz.
const NAV = [
  {
    title: 'Lagebild',
    items: [
      { to: '/', label: 'Übersicht', end: true },
      { to: '/reports', label: 'Meldungen' },
      { to: '/findings', label: 'Betroffene Systeme' },
      { to: '/management-report', label: 'Lagebericht' },
    ],
  },
  {
    title: 'Daten',
    items: [
      { to: '/assets', label: 'Inventar' },
      { to: '/sources', label: 'Quellen' },
    ],
  },
  {
    title: 'Verwaltung',
    items: [
      { to: '/automation', label: 'Automatik', role: 'admin' },
      { to: '/notifications', label: 'Benachrichtigungen', role: 'admin' },
      { to: '/users', label: 'Benutzer', role: 'admin' },
    ],
  },
]

export default function Layout() {
  const { user, logout, can } = useAuth()
  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <Logo size={30} />
          Argos AI
        </div>
        <nav>
          {NAV.map((section) => {
            const items = section.items.filter((item) => !item.role || can(item.role))
            if (items.length === 0) return null
            return (
              <div key={section.title} className="nav-section">
                <div className="nav-section-title">{section.title}</div>
                {items.map((item) => (
                  <NavLink key={item.to} to={item.to} end={item.end} className="nav-link">
                    {item.label}
                  </NavLink>
                ))}
              </div>
            )
          })}
        </nav>
        <div className="sidebar-footer">
          <NavLink to="/account" className="nav-link">
            <span className="user-name">{user.username}</span>
            <span className="user-role">{label(ROLE, user.role)}</span>
          </NavLink>
          <button className="btn btn-ghost" onClick={logout}>Abmelden</button>
        </div>
      </aside>
      <main className="content">
        <div className="topbar"><ThemeToggle /></div>
        <Outlet />
      </main>
    </div>
  )
}
