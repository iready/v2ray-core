import { useEffect, useState } from 'react'
import { NavLink, Outlet, useLocation } from 'react-router-dom'
import { Activity, FileText, Globe2, Moon, Network, ScanSearch, Server, Settings2, Stethoscope, Sun } from 'lucide-react'
import { fetchStatus } from '@/api/client'
import { cn } from '@/lib/utils'

const navItems = [
  { to: '/', label: '状态', icon: Activity, end: true },
  { to: '/mitm', label: '抓包', icon: ScanSearch, end: false },
  { to: '/tun', label: 'TUN', icon: Network, end: false },
  { to: '/servers', label: '服务配置', icon: Server, end: false },
  { to: '/diagnose', label: '排查', icon: Stethoscope, end: false },
  { to: '/domain-route', label: '域名录入', icon: Globe2, end: false },
  { to: '/log', label: '日志', icon: FileText, end: false },
  { to: '/settings', label: '运行配置', icon: Settings2, end: false },
]

export function AppShell() {
  const { pathname } = useLocation()
  const wide = pathname.startsWith('/mitm')
  const [mode, setMode] = useState<'remote' | 'local' | null>(null)
  const [dark, setDark] = useState<boolean>(() => document.documentElement.classList.contains('dark'))

  useEffect(() => {
    const syncMode = () => {
      fetchStatus()
        .then((st) => setMode(st.mode === 'local' ? 'local' : 'remote'))
        .catch(() => {})
    }
    syncMode()
    const onConfigUpdated = (e: Event) => {
      const custom = e as CustomEvent<{ mode?: 'remote' | 'local' }>
      if (custom.detail?.mode === 'local' || custom.detail?.mode === 'remote') {
        setMode(custom.detail.mode)
      } else {
        syncMode()
      }
    }
    window.addEventListener('rocket-config-updated', onConfigUpdated)
    return () => window.removeEventListener('rocket-config-updated', onConfigUpdated)
  }, [])

  const toggleTheme = () => {
    const next = !dark
    setDark(next)
    document.documentElement.classList.toggle('dark', next)
    window.localStorage.setItem('rocket-theme', next ? 'dark' : 'light')
  }

  return (
    <div className="bg-background min-h-svh">
      <header className="border-border bg-card/85 sticky top-0 z-20 border-b backdrop-blur-md">
        <div
          className={cn(
            'mx-auto flex h-12 items-center justify-between gap-3 px-4',
            wide ? 'max-w-7xl' : 'max-w-5xl',
          )}
        >
          <nav className="flex min-w-0 items-center gap-1 overflow-x-auto">
            {navItems
              .filter((item) => !(mode === 'local' && item.to === '/servers'))
              .map(({ to, label, icon: Icon, end }) => (
              <NavLink
                key={to}
                to={to}
                end={end}
                className={({ isActive }) =>
                  cn(
                    'inline-flex h-8 shrink-0 items-center gap-1.5 rounded-lg border px-2.5 text-sm font-medium whitespace-nowrap transition-colors',
                    isActive
                      ? 'border-border bg-accent text-accent-foreground shadow-xs'
                      : 'border-transparent text-muted-foreground hover:bg-muted/80 hover:text-foreground',
                  )
                }
              >
                <Icon className="size-3.5" />
                {label}
              </NavLink>
            ))}
          </nav>
          <div className="flex shrink-0 items-center gap-2">
            {mode ? (
              <NavLink
                to="/settings"
                className={cn(
                  'hidden items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-medium transition-colors sm:inline-flex',
                  mode === 'local'
                    ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                    : 'border-border bg-muted/60 text-muted-foreground hover:text-foreground',
                )}
                title="点击前往运行配置切换模式"
              >
                <span
                  className={cn(
                    'size-1.5 rounded-full',
                    mode === 'local' ? 'bg-emerald-500' : 'bg-sky-500',
                  )}
                />
                {mode === 'local' ? '本地模式' : '远程模式'}
              </NavLink>
            ) : null}
            <button
              type="button"
              onClick={toggleTheme}
              title={dark ? '切换到浅色模式' : '切换到深色模式'}
              aria-label={dark ? '切换到浅色模式' : '切换到深色模式'}
              className="border-border text-muted-foreground hover:bg-muted hover:text-foreground inline-flex size-8 items-center justify-center rounded-lg border transition-colors"
            >
              {dark ? <Sun className="size-3.5" /> : <Moon className="size-3.5" />}
            </button>
          </div>
        </div>
      </header>
      <main className={cn('mx-auto px-4 py-5', wide ? 'max-w-7xl py-4' : 'max-w-5xl')}>
        <Outlet />
      </main>
    </div>
  )
}
