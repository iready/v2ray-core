import { useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  KeyRound,
  Loader2,
  Power,
  RefreshCw,
  RotateCw,
  Route,
  Search,
  Shield,
  Trash2,
  X,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  apiErrorMessage,
  clearFaults,
  fetchConfig,
  fetchFaultCopy,
  fetchStatus,
  installAutostart,
  probeOutboundReach,
  reconnect,
  relaunchAutostart,
  restartAgent,
  saveConfig,
  setProcessPriority,
  stopAgent,
  tunTrafficLabel,
  waitForElevatedReady,
  type InboundSnapshot,
  type OutboundReach,
  type OutboundSnapshot,
  type ProbeLeg,
  type ProcessPriorityLevel,
  type ServerInstanceStatus,
} from '@/api/client'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { FlowTracePanel, type SelectedFlowEntry } from '@/components/flow/flow-trace-panel'
import { useSharedStatus } from '@/lib/status-store'
import { cn } from '@/lib/utils'
import { formatBytes, TrafficStrip } from './traffic-strip'

const MAX_COLLAPSED_INBOUNDS = 8
const REACH_STORAGE_KEY = 'rocket-outbound-reach-v1'

type OutboundSortMode = 'protocol' | 'latency'

const statusLabel: Record<string, string> = {
  STARTING: '启动中',
  STARTED: '运行中',
  FAILED: '失败',
  READY: '已停止',
}

function loadReachCache(): Record<string, OutboundReach> {
  try {
    const raw = window.sessionStorage.getItem(REACH_STORAGE_KEY)
    if (!raw) return {}
    const parsed = JSON.parse(raw)
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, OutboundReach>) : {}
  } catch {
    return {}
  }
}

function instanceBadge(inst: ServerInstanceStatus) {
  if (inst.healthy) return <Badge variant="success">健康</Badge>
  switch (inst.status) {
    case 'FAILED':
      return <Badge variant="destructive">{statusLabel.FAILED}</Badge>
    case 'STARTING':
      return <Badge variant="warning">{statusLabel.STARTING}</Badge>
    case 'READY':
      return <Badge variant="muted">{statusLabel.READY}</Badge>
    default:
      return <Badge variant="outline">{statusLabel[inst.status] ?? inst.status}</Badge>
  }
}

function outboundEndpoint(ob: OutboundSnapshot): string | undefined {
  if (!ob.address) return undefined
  return ob.port ? `${ob.address}:${ob.port}` : ob.address
}

function outboundTransport(ob: OutboundSnapshot): string | undefined {
  const parts = [ob.network, ob.security].filter((s) => s && s !== 'none')
  return parts.length ? parts.join('/') : undefined
}

function reachKey(serverKey: string, tag: string): string {
  return `${serverKey}\0${tag}`
}

function protocolLabel(protocol: string): string {
  switch ((protocol || '').toLowerCase()) {
    case 'dokodemo-door':
      return 'DOKODEMO'
    case 'shadowsocks':
      return 'SS'
    default:
      return (protocol || 'unknown').toUpperCase()
  }
}

function bestLatency(reach?: OutboundReach): { ok: boolean; ms: number } | null {
  if (!reach) return null
  const legs = [reach.protocol_foreign, reach.protocol_cn, reach.tcp].filter(Boolean)
  if (legs.length === 0) return null
  const okMs = legs
    .filter((l) => l.ok && typeof l.latency_ms === 'number' && Number.isFinite(l.latency_ms))
    .map((l) => l.latency_ms as number)
  if (okMs.length > 0) {
    return { ok: true, ms: Math.min(...okMs) }
  }
  return { ok: false, ms: Number.POSITIVE_INFINITY }
}

function normalizeCopyEndpoint(addr: string): string {
  const trimmed = addr.trim()
  if (trimmed.startsWith('0.0.0.0:')) return `127.0.0.1:${trimmed.slice('0.0.0.0:'.length)}`
  if (trimmed.startsWith('[::]:')) return `127.0.0.1:${trimmed.slice('[::]:'.length)}`
  if (trimmed.startsWith(':')) return `127.0.0.1${trimmed}`
  return trimmed
}

function effectiveInboundKind(ib: InboundSnapshot): NonNullable<InboundSnapshot['kind']> {
  if (ib.kind) return ib.kind
  const p = (ib.protocol || '').toLowerCase()
  if (p === 'tun') return 'tun'
  if (p === 'dokodemo-door') return 'mapping'
  if (p === 'http' || p === 'socks' || p === 'mixed') return 'proxy'
  if (p === 'dns') return 'internal'
  return 'other'
}

function proxyTypeLabel(protocol: string): string {
  switch ((protocol || '').toLowerCase()) {
    case 'http':
      return 'HTTP'
    case 'socks':
      return 'SOCKS'
    case 'mixed':
      return 'HTTP / SOCKS'
    default:
      return protocolLabel(protocol)
  }
}

function inboundEndpoint(ib: InboundSnapshot, tunIfName?: string): string {
  const kind = effectiveInboundKind(ib)
  if (kind === 'tun') return ib.listen || tunIfName || 'tun'
  if (kind === 'reverse') return ib.port ? `:${ib.port}` : ib.listen || '—'
  const host = ib.listen || (ib.port ? '0.0.0.0' : '')
  if (!host && !ib.port) return '—'
  return ib.port ? `${host}:${ib.port}` : host
}

function reverseCopyTarget(ib: InboundSnapshot): string | null {
  if (ib.target && ib.target.trim()) {
    const t = ib.target.trim()
    if (/:\d+$/.test(t)) return normalizeCopyEndpoint(t)
  }
  if (ib.port && /^\d+$/.test(ib.port)) {
    return normalizeCopyEndpoint(ib.listen ? `${ib.listen}:${ib.port}` : `:${ib.port}`)
  }
  return null
}

function matchesInboundQuery(ib: InboundSnapshot, query: string): boolean {
  const haystack = [ib.tag, ib.port, ib.listen, ib.protocol, ib.target, ib.route_outbound]
    .filter(Boolean)
    .join(' ')
    .toLowerCase()
  return haystack.includes(query)
}

function compareByLatency(
  a: OutboundSnapshot,
  b: OutboundSnapshot,
  reachByKey: Record<string, OutboundReach>,
): number {
  const ba = bestLatency(reachByKey[reachKey(a.server_key, a.tag)])
  const bb = bestLatency(reachByKey[reachKey(b.server_key, b.tag)])
  const rank = (x: { ok: boolean; ms: number } | null) => {
    if (!x) return 2
    return x.ok ? 0 : 1
  }
  const ra = rank(ba)
  const rb = rank(bb)
  if (ra !== rb) return ra - rb
  if (ra === 0 && ba && bb && ba.ms !== bb.ms) return ba.ms - bb.ms
  return a.tag.localeCompare(b.tag)
}

function groupOutbounds(
  list: OutboundSnapshot[],
  reachByKey: Record<string, OutboundReach>,
): { protocol: string; items: OutboundSnapshot[] }[] {
  const buckets = new Map<string, OutboundSnapshot[]>()
  for (const item of list) {
    const protocol = item.protocol || 'unknown'
    const bucket = buckets.get(protocol)
    if (bucket) bucket.push(item)
    else buckets.set(protocol, [item])
  }
  return [...buckets.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([protocol, items]) => ({
      protocol,
      items: [...items].sort((a, b) => compareByLatency(a, b, reachByKey)),
    }))
}

function ProbeBadge({ label, probing, leg }: { label: string; probing: boolean; leg?: ProbeLeg }) {
  if (probing) {
    return (
      <Badge variant="muted" className="tabular-nums">
        {label} …
      </Badge>
    )
  }
  if (!leg) return null
  return (
    <Badge variant={leg.ok ? 'success' : 'destructive'} className="tabular-nums">
      {label} {leg.ok ? `${leg.latency_ms}ms` : '不通'}
    </Badge>
  )
}

function LatencyBar({ reach }: { reach?: OutboundReach }) {
  const best = bestLatency(reach)
  if (!best) return null
  const colorClass = !best.ok
    ? 'bg-destructive'
    : best.ms < 150
      ? 'bg-success'
      : best.ms <= 400
        ? 'bg-warning'
        : 'bg-destructive'
  const widthPct = best.ok ? Math.max(8, Math.min(100, Math.round((best.ms / 600) * 100))) : 100
  const label = best.ok ? `最佳延迟 ${best.ms}ms` : '探测不通'

  return (
    <div className="flex items-center gap-1.5" title={label}>
      <div className="bg-muted h-1.5 w-16 overflow-hidden rounded-full sm:w-20" aria-hidden="true">
        <div
          className={cn('h-full rounded-full transition-[width] duration-300', colorClass)}
          style={{ width: `${widthPct}%` }}
        />
      </div>
      <span
        className={cn(
          'font-mono text-[11px] tabular-nums',
          !best.ok
            ? 'text-destructive'
            : best.ms < 150
              ? 'text-success'
              : best.ms <= 400
                ? 'text-warning'
                : 'text-destructive',
        )}
      >
        {best.ok ? `${best.ms}ms` : '不通'}
      </span>
    </div>
  )
}

function MetaItem({ label, value }: { label: string; value?: string | number }) {
  if (value === undefined || value === '') return null
  return (
    <div className="min-w-0">
      <dt className="text-muted-foreground text-[11px]">{label}</dt>
      <dd className="text-foreground mt-0.5 truncate font-mono text-xs" title={String(value)}>
        {value}
      </dd>
    </div>
  )
}

async function waitUntilBack(): Promise<boolean> {
  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 500))
    try {
      await fetchStatus()
      return true
    } catch {
      /* 进程退出期间接口会断 */
    }
  }
  return false
}

async function copyText(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text)
    toast.success(`已复制 ${text}`)
  } catch (e) {
    toast.error(apiErrorMessage(e, '复制失败'))
  }
}

export default function StatusPage() {
  const [restarting, setRestarting] = useState(false)
  const [stopping, setStopping] = useState(false)
  const [reconnecting, setReconnecting] = useState(false)
  const [savingPriority, setSavingPriority] = useState(false)
  const [reachByKey, setReachByKey] = useState<Record<string, OutboundReach>>(loadReachCache)
  const [probingKeys, setProbingKeys] = useState<Record<string, true>>({})
  const [sortMode, setSortMode] = useState<OutboundSortMode>('protocol')
  const [serverFilter, setServerFilter] = useState<string>('all')
  const [inboundQuery, setInboundQuery] = useState('')
  const [expandedInbounds, setExpandedInbounds] = useState<Record<string, boolean>>({})
  const [sysOpen, setSysOpen] = useState(false)
  const [flowPanelOpen, setFlowPanelOpen] = useState(false)
  const [selectedFlowEntry, setSelectedFlowEntry] = useState<SelectedFlowEntry | null>(null)
  const flowPanelRef = useRef<HTMLDivElement | null>(null)

  function openFlowTraceForInbound(ib: InboundSnapshot) {
    const kind = effectiveInboundKind(ib)
    const defaultTarget =
      kind === 'mapping' && ib.target?.trim()
        ? ib.target.trim()
        : kind === 'reverse' && ib.port && /^\d+$/.test(ib.port) && !ib.target?.trim()
          ? `127.0.0.1:${ib.port}`
          : 'www.google.com'
    setSelectedFlowEntry({
      serverKey: ib.server_key,
      tag: ib.tag,
      target: defaultTarget,
      autoRunKey: Date.now(),
    })
    setFlowPanelOpen(true)
    requestAnimationFrame(() => {
      flowPanelRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
    })
  }

  const { status, refresh } = useSharedStatus({
    intervalMs: 2000,
    paused: restarting || stopping,
  })
  const [onboardToken, setOnboardToken] = useState('')
  const [onboardSaving, setOnboardSaving] = useState(false)
  const [autostartBusy, setAutostartBusy] = useState(false)

  async function handleQuickTokenSave(): Promise<void> {
    const token = onboardToken.trim()
    if (!token || onboardSaving) return
    setOnboardSaving(true)
    try {
      const cfg = await fetchConfig()
      await saveConfig({ ...cfg, mode: 'remote', token })
      toast.success('Token 已保存，正在连接服务器…')
      await refresh()
    } catch (e: unknown) {
      toast.error(apiErrorMessage(e, '保存 Token 失败'))
    } finally {
      setOnboardSaving(false)
    }
  }

  async function handleQuickElevate(): Promise<void> {
    if (autostartBusy) return
    setAutostartBusy(true)
    try {
      const r = status?.autostart_installed ? await relaunchAutostart() : await installAutostart()
      toast.success(r.message || '正在切换到提权后台…')
      if (r.restarting) {
        const ok = await waitForElevatedReady(15000)
        await refresh()
        if (ok) {
          toast.success('已切换为提权运行，TUN 现已可用')
        }
      } else {
        await refresh()
      }
    } catch (e: unknown) {
      toast.error(apiErrorMessage(e, '提权操作失败'))
    } finally {
      setAutostartBusy(false)
    }
  }

  useEffect(() => {
    try {
      window.sessionStorage.setItem(REACH_STORAGE_KEY, JSON.stringify(reachByKey))
    } catch {
      /* sessionStorage 不可用时静默降级 */
    }
  }, [reachByKey])

  useEffect(() => {
    if (status?.process_priority_low) {
      setSysOpen(true)
    }
  }, [status?.process_priority_low])

  const allOutbounds = useMemo(
    () => (status?.outbounds ?? []).filter((o) => o.remote),
    [status?.outbounds],
  )

  const serverFilterKeys = useMemo(() => {
    const keys = new Set<string>()
    for (const ob of allOutbounds) {
      if (ob.server_key) keys.add(ob.server_key)
    }
    return [...keys].sort((a, b) => a.localeCompare(b))
  }, [allOutbounds])

  const effectiveServerFilter =
    serverFilter !== 'all' && serverFilterKeys.includes(serverFilter) ? serverFilter : 'all'

  const filteredOutbounds = useMemo(() => {
    if (effectiveServerFilter === 'all') return allOutbounds
    return allOutbounds.filter((ob) => ob.server_key === effectiveServerFilter)
  }, [allOutbounds, effectiveServerFilter])

  const probeSummary = useMemo(() => {
    let probed = 0
    let ok = 0
    let fastest = Number.POSITIVE_INFINITY
    for (const ob of allOutbounds) {
      const best = bestLatency(reachByKey[reachKey(ob.server_key, ob.tag)])
      if (!best) continue
      probed++
      if (best.ok) {
        ok++
        if (best.ms < fastest) fastest = best.ms
      }
    }
    if (probed === 0) return null
    return {
      probed,
      ok,
      fastest: Number.isFinite(fastest) ? fastest : null,
    }
  }, [allOutbounds, reachByKey])

  const sortedFlatOutbounds = useMemo(() => {
    return [...filteredOutbounds].sort((a, b) => compareByLatency(a, b, reachByKey))
  }, [filteredOutbounds, reachByKey])

  async function probeOne(ob: OutboundSnapshot): Promise<void> {
    if (!ob.remote) return
    const key = reachKey(ob.server_key, ob.tag)
    setProbingKeys((prev) => ({ ...prev, [key]: true }))
    try {
      const item = await probeOutboundReach(ob.server_key, ob.tag)
      setReachByKey((prev) => ({ ...prev, [key]: item }))
    } catch (e) {
      toast.error(apiErrorMessage(e, '出站探测失败'))
    } finally {
      setProbingKeys((prev) => {
        const next = { ...prev }
        delete next[key]
        return next
      })
    }
  }

  async function probeAll(list: OutboundSnapshot[]): Promise<void> {
    const remote = list.filter((o) => o.remote)
    for (let i = 0; i < remote.length; i += 4) {
      await Promise.all(remote.slice(i, i + 4).map((ob) => probeOne(ob)))
    }
    if (remote.length > 1) {
      setSortMode('latency')
    }
  }

  async function handleClearFaults(): Promise<void> {
    try {
      await clearFaults()
      await refresh()
      toast.success('已清空异常记录')
    } catch (e) {
      toast.error(apiErrorMessage(e, '清理失败'))
    }
  }

  async function copyFault(i: number): Promise<void> {
    try {
      const text = await fetchFaultCopy(i)
      await navigator.clipboard.writeText(text)
      toast.success('已复制错误上下文')
    } catch (e) {
      toast.error(apiErrorMessage(e, '复制失败'))
    }
  }

  async function handlePriorityChange(priority: ProcessPriorityLevel): Promise<void> {
    setSavingPriority(true)
    try {
      const res = await setProcessPriority(priority)
      await refresh()
      toast.success(`进程优先级已设为 ${res.current}`)
    } catch (e) {
      toast.error(apiErrorMessage(e, '设置优先级失败'))
    } finally {
      setSavingPriority(false)
    }
  }

  async function handleRestart(): Promise<void> {
    setRestarting(true)
    try {
      await restartAgent()
    } catch (e: unknown) {
      const msg = apiErrorMessage(e, '')
      if (msg && !/network|timeout|ECONN|Failed to fetch|Network Error/i.test(msg)) {
        toast.error(apiErrorMessage(e, '重启失败'))
        setRestarting(false)
        return
      }
    }
    toast.message('正在重启 Rocket…')
    const back = await waitUntilBack()
    setRestarting(false)
    if (back) {
      await refresh()
      window.dispatchEvent(new CustomEvent('rocket-status-changed'))
      toast.success('Rocket 已重启')
    } else {
      toast.error('等待重启超时，请稍后刷新页面')
    }
  }

  async function handleStop(): Promise<void> {
    if (!window.confirm('确认停止 Rocket？后台会同时关闭，之后需手动重新启动。')) return
    setStopping(true)
    try {
      await stopAgent()
    } catch (e: unknown) {
      const msg = apiErrorMessage(e, '')
      if (msg && !/network|timeout|ECONN|Failed to fetch|Network Error/i.test(msg)) {
        toast.error(apiErrorMessage(e, '停止失败'))
        setStopping(false)
        return
      }
    }
    toast.message('Rocket 已退出')
  }

  async function handleReconnectOrReload(): Promise<void> {
    setReconnecting(true)
    try {
      await reconnect()
      await refresh()
      window.dispatchEvent(new CustomEvent('rocket-status-changed'))
      toast.success(status?.mode === 'local' ? '已重载本地配置' : '已触发重连')
    } catch (e: unknown) {
      toast.error(apiErrorMessage(e, status?.mode === 'local' ? '重载失败' : '重连失败'))
    } finally {
      setReconnecting(false)
    }
  }

  if (!status) {
    return (
      <div className="space-y-4">
        <div className="bg-card border-border h-14 animate-pulse rounded-xl border" />
        <div className="bg-card border-border h-28 animate-pulse rounded-xl border" />
        <div className="grid gap-4 lg:grid-cols-12">
          <div className="bg-card border-border h-64 animate-pulse rounded-xl border lg:col-span-7" />
          <div className="bg-card border-border h-64 animate-pulse rounded-xl border lg:col-span-5" />
        </div>
      </div>
    )
  }

  const servers = status.servers ?? []
  const inbounds = [...(status.inbounds ?? [])].sort((a, b) => {
    const pa = Number(a.port) || 0
    const pb = Number(b.port) || 0
    if (pa !== pb) return pa - pb
    return a.tag.localeCompare(b.tag)
  })
  const probingAny = allOutbounds.some((o) => probingKeys[reachKey(o.server_key, o.tag)])
  const faults = status.faults ?? []
  const feat = status.features ?? {}
  const isLocalMode = status.mode === 'local'
  const showElevated = !!feat.elevated_auth
  const showLoginAutostart = !!feat.login_autostart
  const tunSummary = !status.tun_local_use
    ? 'TUN 未开启'
    : status.tun_degraded_reason && !status.tun_enabled
      ? 'TUN 降级'
      : `${status.tun_if_name || 'TUN'} · ${tunTrafficLabel(status)}`
  const directUp = status.direct_upload_bytes ?? 0
  const directDown = status.direct_download_bytes ?? 0
  const directActive = status.direct_active_conns ?? 0
  const showDirectFooter = directUp + directDown + directActive > 0

  const normalizedQuery = inboundQuery.trim().toLowerCase()
  const isSearchingInbounds = normalizedQuery.length > 0
  const visibleInstances = servers
    .map((inst) => {
      const allListeners = inbounds.filter((ib) => ib.server_key === inst.key)
      const listeners = isSearchingInbounds
        ? allListeners.filter((ib) => matchesInboundQuery(ib, normalizedQuery))
        : allListeners
      return { inst, listeners }
    })
    .filter(({ listeners }) => !isSearchingInbounds || listeners.length > 0)

  const renderOutboundRow = (ob: OutboundSnapshot) => {
    const key = reachKey(ob.server_key, ob.tag)
    const reach = reachByKey[key]
    const probing = !!probingKeys[key]
    const activeConns = ob.active_conns ?? 0
    const upBytes = ob.upload_bytes ?? 0
    const downBytes = ob.download_bytes ?? 0
    const hasTraffic = upBytes + downBytes > 0
    const hasErr =
      (reach?.tcp && !reach.tcp.ok && reach.tcp.error) ||
      (reach?.protocol_cn && !reach.protocol_cn.ok && reach.protocol_cn.error) ||
      (reach?.protocol_foreign && !reach.protocol_foreign.ok && reach.protocol_foreign.error)

    return (
      <div key={key} className="hover:bg-muted/25 px-4 py-2 transition-colors">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-mono text-sm font-medium">{ob.tag}</span>
              {sortMode === 'latency' ? (
                <span className="border-border text-muted-foreground rounded border px-1 py-0.5 font-mono text-[10px]">
                  {protocolLabel(ob.protocol)}
                </span>
              ) : null}
              {ob.server_key ? (
                <span className="bg-muted text-muted-foreground rounded px-1.5 py-0.5 font-mono text-[10px]">
                  {ob.server_key}
                </span>
              ) : null}
              {activeConns > 0 ? (
                <Badge variant="success" className="h-4 px-1.5 text-[10px] tabular-nums">
                  活跃 {activeConns}
                </Badge>
              ) : null}
            </div>
            <div className="text-muted-foreground mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-xs tabular-nums">
              <span className="truncate">
                {[outboundEndpoint(ob), outboundTransport(ob)].filter(Boolean).join(' · ') ||
                  '无远端地址'}
              </span>
              {hasTraffic ? (
                <span className="text-[11px]">
                  ↑ {formatBytes(upBytes)} · ↓ {formatBytes(downBytes)}
                </span>
              ) : null}
            </div>
          </div>

          <div className="flex shrink-0 flex-col items-start gap-1.5 sm:items-end">
            <div className="flex flex-wrap items-center gap-1.5">
              <ProbeBadge label="TCP" probing={probing} leg={reach?.tcp} />
              <ProbeBadge label="国内" probing={probing} leg={reach?.protocol_cn} />
              <ProbeBadge label="境外" probing={probing} leg={reach?.protocol_foreign} />
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-7 cursor-pointer px-2.5 text-xs"
                disabled={probing || restarting || stopping}
                onClick={() => void probeOne(ob)}
              >
                {probing ? '…' : '探测'}
              </Button>
            </div>
            {!probing && reach ? <LatencyBar reach={reach} /> : null}
          </div>
        </div>
        {hasErr ? (
          <div className="text-destructive mt-1 space-y-0.5 text-[11px] break-all">
            {reach?.tcp && !reach.tcp.ok && reach.tcp.error ? <p>TCP：{reach.tcp.error}</p> : null}
            {reach?.protocol_cn && !reach.protocol_cn.ok && reach.protocol_cn.error ? (
              <p>国内：{reach.protocol_cn.error}</p>
            ) : null}
            {reach?.protocol_foreign &&
            !reach.protocol_foreign.ok &&
            reach.protocol_foreign.error ? (
              <p>境外：{reach.protocol_foreign.error}</p>
            ) : null}
          </div>
        ) : null}
      </div>
    )
  }

  const renderInboundRow = (ib: InboundSnapshot) => {
    const kind = effectiveInboundKind(ib)
    const ep = inboundEndpoint(ib, status.tun_if_name)
    const rowKey = `${ib.tag}\0${ib.listen}\0${ib.port}\0${ib.target ?? ''}`
    const canTraceFlow =
      kind === 'mapping' || kind === 'proxy' || kind === 'reverse' || kind === 'tun'

    let badgeText = protocolLabel(ib.protocol)
    let badgeClass = 'bg-muted text-muted-foreground'
    let copyValue: string | null = null
    let mutedRow = false

    if (kind === 'mapping') {
      badgeText = '映射'
      badgeClass = 'bg-sky-500/12 text-sky-700 dark:text-sky-300'
      if (ep !== '—') copyValue = normalizeCopyEndpoint(ep)
    } else if (kind === 'proxy') {
      badgeText = proxyTypeLabel(ib.protocol)
      badgeClass = 'bg-success/12 text-success'
      if (ep !== '—') copyValue = normalizeCopyEndpoint(ep)
    } else if (kind === 'reverse') {
      badgeText = '穿透'
      badgeClass = 'bg-warning/15 text-warning'
      copyValue = reverseCopyTarget(ib)
    } else if (kind === 'tun') {
      badgeText = 'TUN'
      badgeClass = 'bg-success/15 text-success'
    } else if (kind === 'internal') {
      badgeText =
        ib.tag === 'tun-dns-in' || (ib.protocol || '').toLowerCase() === 'dns'
          ? '内部 DNS'
          : '内部入口'
      badgeClass = 'bg-muted text-muted-foreground'
      mutedRow = true
    } else if (ep !== '—' && ib.port) {
      copyValue = normalizeCopyEndpoint(ep)
    }

    return (
      <li
        key={rowKey}
        className={cn(
          'hover:bg-muted/30 flex items-center gap-2 rounded-md px-2 py-1 text-xs transition-colors',
          mutedRow && 'text-muted-foreground',
        )}
      >
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-1.5 gap-y-0.5">
          <span
            className={cn(
              'shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold',
              badgeClass,
            )}
          >
            {badgeText}
          </span>
          <span className="font-mono font-medium tabular-nums">{ep}</span>
          {kind !== 'tun' && kind !== 'internal' && ib.tag ? (
            <span className="text-muted-foreground truncate font-mono text-[11px]" title={ib.tag}>
              {ib.tag}
            </span>
          ) : null}
          {ib.target ? (
            <span
              className="text-foreground font-mono font-semibold break-all tabular-nums"
              title={`目标 ${ib.target}`}
            >
              → {ib.target}
            </span>
          ) : null}
          {ib.route_outbound ? (
            <span
              className="text-muted-foreground font-mono text-[11px]"
              title={`出站 ${ib.route_outbound}`}
            >
              · 经 {ib.route_outbound}
            </span>
          ) : null}
        </div>
        {canTraceFlow || copyValue ? (
          <div className="flex shrink-0 items-center gap-0.5">
            {canTraceFlow ? (
              <button
                type="button"
                onClick={() => openFlowTraceForInbound(ib)}
                title="测试从该入口进入的数据流向"
                aria-label="测流向"
                className="text-muted-foreground hover:bg-muted hover:text-foreground inline-flex size-6 shrink-0 cursor-pointer items-center justify-center rounded transition-colors"
              >
                <Route className="size-3" />
              </button>
            ) : null}
            {copyValue ? (
              <button
                type="button"
                onClick={() => void copyText(copyValue!)}
                title={`复制 ${copyValue}`}
                aria-label={`复制地址 ${copyValue}`}
                className="text-muted-foreground hover:bg-muted hover:text-foreground inline-flex size-6 shrink-0 cursor-pointer items-center justify-center rounded transition-colors"
              >
                <Copy className="size-3" />
              </button>
            ) : null}
          </div>
        ) : null}
      </li>
    )
  }

  return (
    <div className="space-y-4">
      {(!status.agent_ready || (showElevated && !status.elevated)) && (
        <section className="border-primary/25 bg-card space-y-3 rounded-xl border p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold">快速开始</h2>
              <p className="text-muted-foreground text-xs">
                完成以下两步即可开始使用系统代理与 TUN 全局接管
              </p>
            </div>
            <Link
              to="/settings"
              className="text-primary text-xs font-medium hover:underline"
            >
              高级设置 →
            </Link>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            <div className="border-border bg-muted/20 flex flex-col justify-between gap-2.5 rounded-lg border p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-medium">
                  <KeyRound className="size-3.5" />
                  1. 连接配置
                </span>
                {status.agent_ready ? (
                  <Badge variant="success" className="gap-1">
                    <CheckCircle2 className="size-3" />
                    已完成
                  </Badge>
                ) : (
                  <Badge variant="warning">待配置</Badge>
                )}
              </div>
              {status.agent_ready ? (
                <p className="text-muted-foreground text-xs">
                  {isLocalMode ? '已启用本地配置模式' : '已配置远程连接凭证'}
                </p>
              ) : (
                <div className="flex items-center gap-2">
                  <Input
                    value={onboardToken}
                    onChange={(e) => setOnboardToken(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault()
                        void handleQuickTokenSave()
                      }
                    }}
                    placeholder="粘贴接入 Token"
                    className="h-8 text-xs"
                  />
                  <Button
                    size="sm"
                    className="h-8 shrink-0"
                    onClick={() => void handleQuickTokenSave()}
                    disabled={!onboardToken.trim() || onboardSaving}
                  >
                    {onboardSaving ? <Loader2 className="size-3.5 animate-spin" /> : '保存并连接'}
                  </Button>
                </div>
              )}
            </div>

            {showElevated ? (
              <div className="border-border bg-muted/20 flex flex-col justify-between gap-2.5 rounded-lg border p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 text-xs font-medium">
                    <Shield className="size-3.5" />
                    2. 提权与自启（TUN 必需）
                  </span>
                  {status.elevated ? (
                    <Badge variant="success" className="gap-1">
                      <CheckCircle2 className="size-3" />
                      已提权
                    </Badge>
                  ) : (
                    <Badge variant="warning">未提权</Badge>
                  )}
                </div>
                {status.elevated ? (
                  <p className="text-muted-foreground text-xs">
                    当前以管理员/root 权限运行，可直接开启 TUN
                  </p>
                ) : (
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-muted-foreground text-xs">
                      {status.autostart_installed
                        ? '已开启提权自启，需切换至提权实例'
                        : '一键注册提权自启并自动切换'}
                    </span>
                    <Button
                      size="sm"
                      className="h-8 shrink-0"
                      onClick={() => void handleQuickElevate()}
                      disabled={autostartBusy}
                    >
                      {autostartBusy ? (
                        <Loader2 className="size-3.5 animate-spin" />
                      ) : status.autostart_installed ? (
                        '立即提权重启'
                      ) : (
                        '一键开启提权自启'
                      )}
                    </Button>
                  </div>
                )}
              </div>
            ) : null}
          </div>
        </section>
      )}

      {/* Top unified console bar */}
      <section className="border-border bg-card flex flex-col gap-3 rounded-xl border px-4 py-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <Badge variant={isLocalMode ? 'success' : status.wire_connected ? 'success' : 'warning'}>
            {isLocalMode ? '本地模式' : status.wire_connected ? '远程已连' : '远程未连'}
          </Badge>
          {!isLocalMode && status.token_version ? (
            <span className="text-muted-foreground font-mono text-xs tabular-nums">
              v{status.token_version}
            </span>
          ) : null}
          <span className="text-border hidden sm:inline">|</span>
          <span className="inline-flex items-center gap-1.5 text-xs">
            <span className="text-muted-foreground">实例</span>
            <span className="font-mono font-medium tabular-nums">
              {status.healthy_count}/{status.server_count}
            </span>
          </span>
          <span className="text-border hidden sm:inline">|</span>
          <Link to="/tun" className="text-xs hover:underline" title="前往 TUN 与分流设置">
            <span
              className={cn(
                'font-medium',
                status.tun_enabled
                  ? 'text-success'
                  : status.tun_degraded_reason && status.tun_local_use
                    ? 'text-warning'
                    : 'text-muted-foreground',
              )}
            >
              {tunSummary}
            </span>
            {status.tun_bind_interface ? (
              <span className="text-muted-foreground ml-1.5 font-mono">
                {status.tun_bind_interface}
              </span>
            ) : null}
          </Link>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          <Link
            to="/settings?tab=log"
            className="border-border text-muted-foreground hover:bg-muted hover:text-foreground inline-flex h-8 items-center rounded-md border px-2.5 text-xs font-medium transition-colors"
          >
            运行日志
          </Link>
          <Link
            to="/settings?tab=diagnose"
            className="border-border text-muted-foreground hover:bg-muted hover:text-foreground inline-flex h-8 items-center rounded-md border px-2.5 text-xs font-medium transition-colors"
          >
            一键排查
          </Link>
          <Button
            size="sm"
            variant="outline"
            className="h-8 cursor-pointer"
            onClick={() => void handleReconnectOrReload()}
            disabled={!status.agent_ready || reconnecting || restarting || stopping}
          >
            <RefreshCw className={cn('size-3.5', reconnecting && 'animate-spin')} />
            {isLocalMode ? '重载配置' : '重连'}
          </Button>
          <Button
            size="sm"
            className="h-8 cursor-pointer"
            onClick={() => void handleRestart()}
            disabled={restarting || stopping}
          >
            <RotateCw className={cn('size-3.5', restarting && 'animate-spin')} />
            {restarting ? '重启中…' : '重启'}
          </Button>
          <Button
            size="sm"
            variant="destructive"
            className="h-8 cursor-pointer"
            onClick={() => void handleStop()}
            disabled={restarting || stopping}
          >
            <Power className="size-3.5" />
            {stopping ? '退出中…' : '停止'}
          </Button>
        </div>
      </section>

      {/* Real-time traffic waveform strip */}
      <TrafficStrip status={status} />

      {/* Alert-only faults panel */}
      {faults.length > 0 || status.last_error ? (
        <section className="border-destructive/35 bg-destructive/5 rounded-xl border px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              <Badge variant="destructive" className="tabular-nums">
                异常 {faults.length}
              </Badge>
              {status.last_error ? (
                <span className="text-destructive truncate text-xs" title={status.last_error}>
                  {status.last_error}
                </span>
              ) : null}
            </div>
            {faults.length > 0 ? (
              <div className="flex shrink-0 items-center gap-1.5">
                <Link
                  to="/settings?tab=log"
                  className="border-destructive/30 text-destructive hover:bg-destructive/10 inline-flex h-7 items-center rounded-md border px-2 text-xs font-medium transition-colors"
                >
                  看日志
                </Link>
                <Link
                  to="/settings?tab=diagnose"
                  className="border-destructive/30 text-destructive hover:bg-destructive/10 inline-flex h-7 items-center rounded-md border px-2 text-xs font-medium transition-colors"
                >
                  去排查
                </Link>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 shrink-0 cursor-pointer px-2 text-xs"
                  onClick={() => void handleClearFaults()}
                >
                  <Trash2 className="size-3" />
                  清空
                </Button>
              </div>
            ) : null}
          </div>
          {faults.length > 0 ? (
            <ul className="divide-destructive/15 mt-2 divide-y">
              {faults.slice(0, 8).map((f, i) => (
                <li
                  key={`${f.at}-${f.dest}-${f.error}`}
                  className="flex flex-col gap-1 py-1.5 text-xs sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0 flex-1">
                    <span className="font-mono font-medium">{f.dest || '未知目的地'}</span>
                    <span className="text-destructive ml-2 break-all">{f.error}</span>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <span className="text-muted-foreground tabular-nums">
                      {f.tag ? `${f.tag} · ` : ''}
                      {f.n > 1 ? `${f.n}次 · ` : ''}
                      {new Date(f.at).toLocaleTimeString()}
                    </span>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 cursor-pointer px-1.5 text-xs"
                      onClick={() => void copyFault(i)}
                    >
                      <Copy className="size-3" />
                      复制
                    </Button>
                  </div>
                </li>
              ))}
            </ul>
          ) : null}
        </section>
      ) : null}

      {/* Flow Trace Panel (toggled from header or inbound row) */}
      {flowPanelOpen ? (
        <div ref={flowPanelRef} className="scroll-mt-4">
          <FlowTracePanel
            selectedEntry={selectedFlowEntry}
            onClose={() => setFlowPanelOpen(false)}
          />
        </div>
      ) : null}

      {/* Main 2-column desktop console */}
      <div className="grid items-start gap-4 lg:grid-cols-12">
        {/* Left: Outbounds */}
        <section className="border-border bg-card overflow-hidden rounded-xl border lg:col-span-7">
          <div className="border-border space-y-2 border-b px-4 py-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold">出站节点</h2>
                <span className="text-muted-foreground font-mono text-xs tabular-nums">
                  {filteredOutbounds.length}
                  {effectiveServerFilter !== 'all' ? `/${allOutbounds.length}` : ''}
                </span>
                {probeSummary ? (
                  <span className="text-muted-foreground font-mono text-xs tabular-nums">
                    · 可用 {probeSummary.ok}/{probeSummary.probed}
                    {probeSummary.fastest !== null ? ` · 最快 ${probeSummary.fastest}ms` : ''}
                  </span>
                ) : null}
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <div
                  className="border-border bg-muted/40 inline-flex rounded-lg border p-0.5"
                  role="group"
                  aria-label="节点排序方式"
                >
                  {(
                    [
                      { key: 'protocol', label: '按协议' },
                      { key: 'latency', label: '按延迟' },
                    ] as const
                  ).map((opt) => (
                    <button
                      key={opt.key}
                      type="button"
                      onClick={() => setSortMode(opt.key)}
                      className={cn(
                        'h-6 cursor-pointer rounded-md px-2 text-xs font-medium transition-colors',
                        sortMode === opt.key
                          ? 'bg-background text-foreground shadow-xs'
                          : 'text-muted-foreground hover:text-foreground',
                      )}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-7 cursor-pointer px-2.5 text-xs"
                  disabled={restarting || stopping || probingAny || filteredOutbounds.length === 0}
                  onClick={() => void probeAll(filteredOutbounds)}
                >
                  {probingAny ? '探测中…' : '测全部'}
                </Button>
              </div>
            </div>

            {serverFilterKeys.length > 1 ? (
              <div className="flex flex-wrap items-center gap-1" role="group" aria-label="按实例筛选">
                <button
                  type="button"
                  onClick={() => setServerFilter('all')}
                  className={cn(
                    'h-6 cursor-pointer rounded-full border px-2.5 text-[11px] font-medium transition-colors',
                    effectiveServerFilter === 'all'
                      ? 'border-primary/40 bg-primary text-primary-foreground'
                      : 'border-border text-muted-foreground hover:bg-muted hover:text-foreground',
                  )}
                >
                  全部
                </button>
                {serverFilterKeys.map((key) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setServerFilter(key)}
                    className={cn(
                      'h-6 cursor-pointer rounded-full border px-2.5 font-mono text-[11px] font-medium transition-colors',
                      effectiveServerFilter === key
                        ? 'border-primary/40 bg-primary text-primary-foreground'
                        : 'border-border text-muted-foreground hover:bg-muted hover:text-foreground',
                    )}
                  >
                    {key}
                  </button>
                ))}
              </div>
            ) : null}
          </div>

          {filteredOutbounds.length === 0 ? (
            <p className="text-muted-foreground px-4 py-6 text-sm">
              {allOutbounds.length === 0
                ? isLocalMode
                  ? '当前本地配置无远端代理节点'
                  : '暂无远端出站'
                : '当前筛选下无匹配出站'}
            </p>
          ) : sortMode === 'protocol' ? (
            <div className="divide-border divide-y">
              {groupOutbounds(filteredOutbounds, reachByKey).map((group) => (
                <div key={group.protocol}>
                  <div className="bg-muted/40 text-muted-foreground flex items-center justify-between px-4 py-1 text-[11px] font-semibold tracking-wider uppercase">
                    <span>{protocolLabel(group.protocol)}</span>
                    <span className="tabular-nums">{group.items.length}</span>
                  </div>
                  <div className="divide-border/70 divide-y">
                    {group.items.map((ob) => renderOutboundRow(ob))}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="divide-border/70 divide-y">
              {sortedFlatOutbounds.map((ob) => renderOutboundRow(ob))}
            </div>
          )}

          {showDirectFooter ? (
            <div className="border-border bg-muted/25 flex flex-wrap items-center justify-between gap-2 border-t px-4 py-2 text-xs">
              <div className="flex items-center gap-2">
                <span className="font-medium">直连出口 (direct)</span>
                {directActive > 0 ? (
                  <Badge variant="outline" className="h-4 px-1.5 text-[10px] tabular-nums">
                    活跃 {directActive}
                  </Badge>
                ) : null}
              </div>
              <span className="text-muted-foreground font-mono tabular-nums">
                ↑ {formatBytes(directUp)} · ↓ {formatBytes(directDown)}
              </span>
            </div>
          ) : null}
        </section>

        {/* Right: Core Instances & Listeners */}
        <section className="border-border bg-card overflow-hidden rounded-xl border lg:col-span-5">
          <div className="border-border flex flex-col gap-2 border-b px-4 py-2.5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex shrink-0 items-center gap-2">
              <h2 className="text-sm font-semibold">核心实例与端口</h2>
              <span className="text-muted-foreground font-mono text-xs tabular-nums">
                {servers.length}
              </span>
            </div>
            <div className="flex min-w-0 flex-wrap items-center gap-1.5">
              <div className="relative min-w-0 flex-1 sm:w-44 sm:flex-none">
                <Search className="text-muted-foreground pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2" />
                <Input
                  value={inboundQuery}
                  onChange={(e) => setInboundQuery(e.target.value)}
                  placeholder="搜端口 / 标签 / 目标…"
                  aria-label="筛选端口或标签"
                  className="h-7 pr-6 pl-7 text-xs"
                />
                {inboundQuery ? (
                  <button
                    type="button"
                    onClick={() => setInboundQuery('')}
                    aria-label="清空搜索"
                    className="text-muted-foreground hover:text-foreground absolute top-1/2 right-1.5 -translate-y-1/2 cursor-pointer rounded p-0.5"
                  >
                    <X className="size-3" />
                  </button>
                ) : null}
              </div>
              <Button
                type="button"
                size="sm"
                variant={flowPanelOpen ? 'default' : 'outline'}
                className="h-7 shrink-0 cursor-pointer px-2 text-xs"
                onClick={() => setFlowPanelOpen((v) => !v)}
              >
                <Route className="size-3.5" />
                流向推演
              </Button>
            </div>
          </div>
          {servers.length === 0 ? (
            <p className="text-muted-foreground px-4 py-6 text-sm">暂无运行中的核心实例</p>
          ) : visibleInstances.length === 0 ? (
            <p className="text-muted-foreground px-4 py-6 text-sm">
              没有匹配「{inboundQuery.trim()}」的监听或规则
            </p>
          ) : (
            <div className="divide-border divide-y">
              {visibleInstances.map(({ inst, listeners }) => {
                const isExpanded = isSearchingInbounds || !!expandedInbounds[inst.key]
                const visibleListeners = isExpanded
                  ? listeners
                  : listeners.slice(0, MAX_COLLAPSED_INBOUNDS)
                const hiddenCount = listeners.length - visibleListeners.length
                const isTunOwner = !!status.tun_enabled && inst.key === status.tun_owner_key

                return (
                  <div key={inst.key} className="space-y-2 px-4 py-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                        <span className="truncate font-mono text-sm font-medium">{inst.key}</span>
                        {instanceBadge(inst)}
                        {isTunOwner ? <Badge variant="success">TUN 承载</Badge> : null}
                      </div>
                      <span className="text-muted-foreground shrink-0 font-mono text-xs tabular-nums">
                        v{inst.version}
                      </span>
                    </div>
                    {inst.last_error ? (
                      <p className="text-destructive text-xs break-all">{inst.last_error}</p>
                    ) : null}
                    {listeners.length > 0 ? (
                      <div className="space-y-1">
                        <ul className="divide-border/40 divide-y">
                          {visibleListeners.map((ib) => renderInboundRow(ib))}
                        </ul>
                        {!isSearchingInbounds && hiddenCount > 0 ? (
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedInbounds((prev) => ({ ...prev, [inst.key]: true }))
                            }
                            className="border-border text-muted-foreground hover:bg-muted hover:text-foreground inline-flex cursor-pointer items-center rounded border px-2 py-0.5 text-[11px] tabular-nums transition-colors"
                          >
                            +{hiddenCount} 展开
                          </button>
                        ) : null}
                        {!isSearchingInbounds &&
                        isExpanded &&
                        listeners.length > MAX_COLLAPSED_INBOUNDS ? (
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedInbounds((prev) => ({ ...prev, [inst.key]: false }))
                            }
                            className="border-border text-muted-foreground hover:bg-muted hover:text-foreground inline-flex cursor-pointer items-center rounded border px-2 py-0.5 text-[11px] transition-colors"
                          >
                            收起
                          </button>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                )
              })}
            </div>
          )}
        </section>
      </div>

      {/* Collapsible system & process metadata footer */}
      <section className="border-border bg-card rounded-xl border">
        <button
          type="button"
          onClick={() => setSysOpen((v) => !v)}
          className="flex w-full cursor-pointer items-center justify-between gap-3 px-4 py-2.5 text-left"
        >
          <div className="flex flex-wrap items-center gap-2 text-xs">
            {sysOpen ? (
              <ChevronDown className="text-muted-foreground size-4" />
            ) : (
              <ChevronRight className="text-muted-foreground size-4" />
            )}
            <span className="font-medium">系统与进程详情</span>
            <span className="text-muted-foreground font-mono tabular-nums">
              PID {status.agent_pid || '—'} · {status.os}
            </span>
            {status.process_priority ? (
              <Badge variant={status.process_priority_low ? 'warning' : 'outline'}>
                {status.process_priority}
                {status.process_priority_low ? '（偏低）' : ''}
              </Badge>
            ) : null}
            {status.client_build ? (
              <span className="text-muted-foreground hidden font-mono md:inline">
                {status.client_build}
              </span>
            ) : null}
          </div>
          <span className="text-muted-foreground shrink-0 text-xs">{sysOpen ? '收起' : '展开'}</span>
        </button>

        {sysOpen ? (
          <div className="border-border space-y-4 border-t px-4 py-3">
            {status.os === 'windows' || status.process_priority ? (
              <div className="bg-muted/30 border-border flex flex-col gap-2 rounded-lg border px-3 py-2 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-medium">调度优先级</span>
                  {status.process_priority ? (
                    <Badge variant={status.process_priority_low ? 'warning' : 'outline'}>
                      {status.process_priority}
                      {status.process_priority_low ? '（偏低）' : ''}
                    </Badge>
                  ) : null}
                  {status.ecoqos_disabled ? (
                    <span className="text-muted-foreground">已禁 EcoQoS</span>
                  ) : null}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(
                    [
                      { key: 'high', label: '高' },
                      { key: 'above_normal', label: '高于正常' },
                      { key: 'normal', label: '正常' },
                    ] as const
                  ).map((opt) => {
                    const active = (status.process_priority_target || 'high') === opt.key
                    return (
                      <Button
                        key={opt.key}
                        size="sm"
                        variant={active ? 'default' : 'outline'}
                        className="h-7 cursor-pointer px-2.5 text-xs"
                        disabled={savingPriority || restarting || stopping}
                        onClick={() => void handlePriorityChange(opt.key)}
                      >
                        {opt.label}
                      </Button>
                    )
                  })}
                </div>
              </div>
            ) : null}

            <dl className="grid gap-x-6 gap-y-2.5 sm:grid-cols-2 lg:grid-cols-3">
              <MetaItem label="运行模式" value={isLocalMode ? 'local' : 'remote'} />
              {!isLocalMode ? <MetaItem label="控制面地址" value={status.addr} /> : null}
              <MetaItem
                label="本地后台"
                value={status.admin_port ? `http://127.0.0.1:${status.admin_port}` : undefined}
              />
              {showElevated ? (
                <MetaItem label="权限" value={status.elevated ? '已提权' : '未提权'} />
              ) : null}
              {showElevated || showLoginAutostart ? (
                <MetaItem
                  label="登录自启"
                  value={status.autostart_installed ? '已注册' : '未注册'}
                />
              ) : null}
              <MetaItem label="启动时间" value={status.started_at} />
              {!isLocalMode ? <MetaItem label="连接时间" value={status.connected_at} /> : null}
              <MetaItem label="配置路径" value={status.config_path} />
              <MetaItem label="程序路径" value={status.exe_path} />
              <MetaItem label="构建标记" value={status.client_build} />
            </dl>
          </div>
        ) : null}
      </section>
    </div>
  )
}
