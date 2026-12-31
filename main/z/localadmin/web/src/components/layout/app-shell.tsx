import { useState } from 'react'
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { Activity, Loader2, Moon, Network, ScanSearch, Server, Settings2, Sun } from 'lucide-react'
import { toast } from 'sonner'
import { apiErrorMessage, disableTun, enableTun } from '@/api/client'
import { formatRate } from '@/features/status/traffic-strip'
import { useHasEditableServers } from '@/lib/editable-servers-store'
import { refreshSharedStatus, useSharedStatus } from '@/lib/status-store'
import { cn } from '@/lib/utils'

const navItems = [
  { to: '/', label: '总览', icon: Activity, end: true },
  { to: '/tun', label: 'TUN 与分流', icon: Network, end: false },
  { to: '/mitm', label: '抓包', icon: ScanSearch, end: false },
  { to: '/servers', label: '服务配置', icon: Server, end: false },
  { to: '/settings', label: '设置与排查', icon: Settings2, end: false },
]

export function AppShell() {
  const { pathname } = useLocation()
  const navigate = useNavigate()
  const wide = pathname.startsWith('/mitm')
  const { status } = useSharedStatus({ intervalMs: 5000 })
  const hasEditableServers = useHasEditableServers(status)
  const [tunBusy, setTunBusy] = useState(false)
  const [dark, setDark] = useState<boolean>(() => document.documentElement.classList.contains('dark'))

  const mode = status ? (status.mode === 'local' ? 'local' : 'remote') : null
  const tunOn = !!status?.tun_enabled
  const tunDegraded = !tunOn && !!status?.tun_local_use && !!status?.tun_degraded_reason
  const mitmRunning = !!status?.mitm_running
  const mitmCount = status?.mitm_tapped_count ?? 0

  const toggleTun = async () => {
    if (tunBusy) return
    if (!status?.agent_ready) {
      toast.info('请先完成连接配置（输入 Token）')
      navigate('/settings')
      return
    }
    if (!tunOn && status.features?.elevated_auth && !status.elevated) {
      toast.info('开启 TUN 需要提权运行，请先开启提权自启')
      navigate('/settings')
      return
    }
    setTunBusy(true)
    try {
      if (tunOn) {
        await disableTun()
        toast.success('TUN 已关闭')
      } else {
        await enableTun()
        toast.success('TUN 已开启')
      }
      await refreshSharedStatus()
      window.dispatchEvent(new CustomEvent('rocket-status-changed'))
    } catch (e) {
      toast.error(apiErrorMessage(e, '切换 TUN 失败'))
    } finally {
      setTunBusy(false)
    }
  }

  const toggleTheme = () => {
    const next = !dark
    setDark(next)
    document.documentElement.classList.toggle('dark', next)
    window.localStorage.setItem('rocket-theme', next ? 'dark' : 'light')
  }

  return (
    <div className="bg-background min-h-svh">
      <header className="border-border bg-card/90 sticky top-0 z-20 border-b backdrop-blur-md">
        <div
          className={cn(
            'mx-auto flex h-12 items-center justify-between gap-2 px-4',
            wide ? 'max-w-7xl' : 'max-w-6xl',
          )}
        >
          <nav className="flex min-w-0 items-center gap-1 overflow-x-auto" aria-label="主导航">
            {navItems
              .filter((item) => item.to !== '/servers' || hasEditableServers)
              .map(({ to, label, icon: Icon, end }) => (
                <NavLink
                  key={to}
                  to={to}
                  end={end}
                  className={({ isActive }) =>
                    cn(
                      'inline-flex h-8 shrink-0 items-center gap-1.5 rounded-lg border px-2.5 text-sm font-medium whitespace-nowrap transition-colors',
                      isActive
                        ? 'border-border bg-accent text-accent-foreground'
                        : 'border-transparent text-muted-foreground hover:bg-muted/80 hover:text-foreground',
                    )
                  }
                >
                  <Icon className="size-3.5 shrink-0" />
                  {label}
                </NavLink>
              ))}
          </nav>

          <div className="flex shrink-0 items-center gap-1.5">
            {status ? (
              <>
                <span
                  className="text-muted-foreground hidden items-center gap-1 px-1 font-mono text-xs whitespace-nowrap tabular-nums lg:inline-flex"
                  title="当前实时上行与下行速率"
                >
                  <span>↑ {formatRate(status.upload_bps)}</span>
                  <span aria-hidden="true">·</span>
                  <span>↓ {formatRate(status.download_bps)}</span>
                </span>

                {mitmRunning ? (
                  <NavLink
                    to="/mitm"
                    title="正在进行流量抓包，点击查看抓包记录"
                    className="border-warning/45 bg-warning/10 text-warning hover:bg-warning/15 inline-flex h-7 items-center gap-1.5 rounded-full border px-2.5 text-xs font-medium whitespace-nowrap tabular-nums transition-colors"
                  >
                    <span className="bg-warning size-1.5 animate-pulse rounded-full motion-reduce:animate-none" />
                    <span>抓包中</span>
                    {mitmCount > 0 ? <span>{mitmCount}</span> : null}
                  </NavLink>
                ) : null}

                <button
                  type="button"
                  onClick={() => void toggleTun()}
                  disabled={tunBusy}
                  title={
                    !status.agent_ready
                      ? '请先完成连接配置'
                      : !tunOn && status.features?.elevated_auth && !status.elevated
                        ? '开启 TUN 需要提权运行，点击前往设置'
                        : tunOn
                          ? '点击关闭 TUN'
                          : '点击开启 TUN'
                  }
                  className={cn(
                    'inline-flex h-7 cursor-pointer items-center gap-1.5 rounded-full border px-2.5 text-xs font-medium whitespace-nowrap transition-colors disabled:cursor-not-allowed disabled:opacity-50',
                    tunOn
                      ? 'border-success/40 bg-success/10 text-success hover:bg-success/15'
                      : tunDegraded
                        ? 'border-warning/40 bg-warning/10 text-warning hover:bg-warning/15'
                        : 'border-border bg-muted/60 text-muted-foreground hover:bg-muted hover:text-foreground',
                  )}
                >
                  {tunBusy ? (
                    <Loader2 className="size-3 animate-spin" />
                  ) : (
                    <span
                      className={cn(
                        'size-1.5 rounded-full',
                        tunOn ? 'bg-success' : tunDegraded ? 'bg-warning' : 'bg-muted-foreground/60',
                      )}
                    />
                  )}
                  <span className="hidden sm:inline">
                    {tunOn ? 'TUN 运行中' : tunDegraded ? 'TUN 降级' : 'TUN 已关'}
                  </span>
                  <span className="sm:hidden">TUN</span>
                </button>

                <NavLink
                  to="/settings"
                  title="点击前往设置与排查切换模式"
                  className={cn(
                    'hidden h-7 items-center gap-1.5 rounded-full border px-2.5 text-xs font-medium whitespace-nowrap transition-colors md:inline-flex',
                    mode === 'local'
                      ? 'border-success/35 bg-success/10 text-success'
                      : status.wire_connected
                        ? 'border-border bg-muted/60 text-foreground hover:bg-muted'
                        : 'border-warning/40 bg-warning/10 text-warning hover:bg-warning/15',
                  )}
                >
                  <span
                    className={cn(
                      'size-1.5 rounded-full',
                      mode === 'local'
                        ? 'bg-success'
                        : status.wire_connected
                          ? 'bg-success'
                          : 'bg-warning',
                    )}
                  />
                  {mode === 'local' ? '本地模式' : status.wire_connected ? '远程已连' : '远程未连'}
                </NavLink>
              </>
            ) : null}

            <button
              type="button"
              onClick={toggleTheme}
              title={dark ? '切换到浅色模式' : '切换到深色模式'}
              aria-label={dark ? '切换到浅色模式' : '切换到深色模式'}
              className="border-border text-muted-foreground hover:bg-muted hover:text-foreground inline-flex size-8 cursor-pointer items-center justify-center rounded-lg border transition-colors"
            >
              {dark ? <Sun className="size-3.5" /> : <Moon className="size-3.5" />}
            </button>
          </div>
        </div>
      </header>
      <main className={cn('mx-auto px-4 py-4', wide ? 'max-w-7xl' : 'max-w-6xl')}>
        <Outlet />
      </main>
    </div>
  )
}
