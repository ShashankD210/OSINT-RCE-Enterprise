import { Routes, Route, Navigate } from 'react-router-dom'
import { Layout } from './components/Layout'
import { Dashboard } from './pages/Dashboard'
import { Assets } from './pages/Assets'
import { AssetDetail } from './pages/AssetDetail'
import { Vulnerabilities } from './pages/Vulnerabilities'
import { VulnerabilityDetail } from './pages/VulnerabilityDetail'
import { RiskAssessment } from './pages/RiskAssessment'
import { Scans } from './pages/Scans'
import { ScanDetail } from './pages/ScanDetail'
import { Settings } from './pages/Settings'
import { Users } from './pages/Users'
import { RCEScanner } from './pages/RCEScanner'
import { NotFound } from './pages/NotFound'

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Navigate to="/dashboard" replace />} />
        <Route path="dashboard" element={<Dashboard />} />
        <Route path="assets" element={<Assets />} />
        <Route path="assets/:id" element={<AssetDetail />} />
        <Route path="vulnerabilities" element={<Vulnerabilities />} />
        <Route path="vulnerabilities/:id" element={<VulnerabilityDetail />} />
        <Route path="risk" element={<RiskAssessment />} />
        <Route path="scans" element={<Scans />} />
        <Route path="scans/:id" element={<ScanDetail />} />
        <Route path="rce-scanner" element={<RCEScanner />} />
        <Route path="settings" element={<Settings />} />
        <Route path="users" element={<Users />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  )
}