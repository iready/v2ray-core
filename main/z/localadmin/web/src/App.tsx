import { Navigate, Route, Routes } from 'react-router-dom'
import { AppShell } from '@/components/layout/app-shell'
import MitmPage from '@/features/mitm/mitm-page'
import SettingsPage from '@/features/settings/settings-page'
import StatusPage from '@/features/status/status-page'
import ServersPage from '@/features/servers/servers-page'
import TunPage from '@/features/tun/tun-page'

export default function App() {
  return (
    <Routes>
      <Route element={<AppShell />}>
        <Route index element={<StatusPage />} />
        <Route path="tun" element={<TunPage />} />
        <Route path="mitm" element={<MitmPage />} />
        <Route path="servers" element={<ServersPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="diagnose" element={<Navigate to="/settings?tab=diagnose" replace />} />
        <Route path="log" element={<Navigate to="/settings?tab=log" replace />} />
        <Route path="domain-route" element={<Navigate to="/tun?tab=domain-route" replace />} />
      </Route>
    </Routes>
  )
}
