import { Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { useAuth } from './auth.jsx'
import Layout from './components/Layout.jsx'
import { Loading } from './components/ui.jsx'
import Account from './pages/Account.jsx'
import Assets from './pages/Assets.jsx'
import Automation from './pages/Automation.jsx'
import Dashboard from './pages/Dashboard.jsx'
import FindingDetail from './pages/FindingDetail.jsx'
import Findings from './pages/Findings.jsx'
import Login from './pages/Login.jsx'
import ManagementReport from './pages/ManagementReport.jsx'
import Notifications from './pages/Notifications.jsx'
import ReportDetail from './pages/ReportDetail.jsx'
import Reports from './pages/Reports.jsx'
import Setup from './pages/Setup.jsx'
import Sources from './pages/Sources.jsx'
import Users from './pages/Users.jsx'

function RequireAuth({ children, role }) {
  const { user, loading, can, needsSetup } = useAuth()
  const location = useLocation()
  if (loading) return <Loading />
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />
  if (needsSetup) return <Navigate to="/setup" replace />
  if (role && !can(role)) return <Navigate to="/" replace />
  return children
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/setup" element={<Setup />} />
      <Route element={<RequireAuth><Layout /></RequireAuth>}>
        <Route index element={<Dashboard />} />
        <Route path="reports" element={<Reports />} />
        <Route path="reports/:id" element={<ReportDetail />} />
        <Route path="findings" element={<Findings />} />
        <Route path="findings/:id" element={<FindingDetail />} />
        <Route path="management-report" element={<ManagementReport />} />
        <Route path="assets" element={<Assets />} />
        <Route path="images" element={<Navigate to="/assets?tab=sbom" replace />} />
        <Route path="sources" element={<Sources />} />
        <Route path="automation" element={<RequireAuth role="admin"><Automation /></RequireAuth>} />
        <Route path="notifications" element={<RequireAuth role="admin"><Notifications /></RequireAuth>} />
        <Route path="users" element={<RequireAuth role="admin"><Users /></RequireAuth>} />
        <Route path="account" element={<Account />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}
