import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import {
  ArrowLeftRight,
  ArrowUpRight,
  Ban,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  CornerUpRight,
  Eye,
  GitBranch,
  Globe,
  Loader2,
  LogIn,
  Repeat,
  Search,
  Send,
  Waypoints,
  X,
  type LucideIcon,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  apiErrorMessage,
  fetchFlowEntrypoints,
  traceFlow,
  type FlowEntrypoint,
  type FlowNodeTone,
  type FlowTraceNode,
  type FlowTraceResponse,
} from '@/api/client'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { cn } from '@/lib/utils'

export type SelectedFlowEntry = {
  serverKey: string
  tag: string
  target?: string
  autoRunKey?: number
}

const QUICK_EXAMPLES = [
  'www.baidu.com',
  'www.google.com',
  'icloud.com',
  '1.1.1.1',
  '192.168.10.47',
] as const

const NODE_TONE_META: Record<
  FlowNodeTone,
  { border: string; iconWrap: string; icon: LucideIcon }
> = {
  inbound: {
    border: 'border-l-sky-500',
    iconWrap: 'bg-sky-500/12 text-sky-700 dark:text-sky-300',
    icon: LogIn,
  },
  bypass: {
    border: 'border-l-muted-foreground',
    iconWrap: 'bg-muted text-muted-foreground',
    icon: CornerUpRight,
  },
  rewrite: {
    border: 'border-l-cyan-500',
    iconWrap: 'bg-cyan-500/12 text-cyan-700 dark:text-cyan-300',
    icon: ArrowLeftRight,
  },
  dns: {
    border: 'border-l-violet-500',
    iconWrap: 'bg-violet-500/12 text-violet-700 dark:text-violet-300',
    icon: Globe,
  },
  route: {
    border: 'border-l-warning',
    iconWrap: 'bg-warning/15 text-warning',
    icon: GitBranch,
  },
  loopback: {
    border: 'border-l-indigo-500',
    iconWrap: 'bg-indigo-500/12 text-indigo-700 dark:text-indigo-300',
    icon: Repeat,
  },
  mitm: {
    border: 'border-l-orange-500',
    iconWrap: 'bg-orange-500/12 text-orange-700 dark:text-orange-300',
    icon: Eye,
  },
  proxy: {
    border: 'border-l-success',
    iconWrap: 'bg-success/15 text-success',
    icon: Send,
  },
  direct: {
    border: 'border-l-teal-500',
    iconWrap: 'bg-teal-500/12 text-teal-700 dark:text-teal-300',
    icon: ArrowUpRight,
  },
  block: {
    border: 'border-l-destructive',
    iconWrap: 'bg-destructive/15 text-destructive',
    icon: Ban,
  },
  egress: {
    border: 'border-l-success',
    iconWrap: 'bg-success/15 text-success',
    icon: CheckCircle2,
  },
}

const FINAL_KIND_BADGE: Record<
  FlowTraceResponse['final_kind'],
  { label: string; variant: 'success' | 'warning' | 'destructive' | 'secondary' | 'muted' }
> = {
  proxy: { label: '代理', variant: 'success' },
  direct: { label: '直连', variant: 'secondary' },
  bypass: { label: '绕行', variant: 'muted' },
  block: { label: '拦截', variant: 'destructive' },
  dns: { label: 'DNS', variant: 'warning' },
}

const FLOW_KEYFRAMES = `
@keyframes flow-dash-move {
  to {
    stroke-dashoffset: -14;
  }
}
.flow-dash-line {
  animation: flow-dash-move 1.1s linear infinite;
}
@media (prefers-reduced-motion: reduce) {
  .flow-dash-line {
    animation: none;
  }
}
`

function formatEntryOption(entry: FlowEntrypoint): string {
  const proto = (entry.protocol || 'unknown').toUpperCase()
  switch (entry.kind) {
    case 'tun':
      return `[TUN] ${entry.tag} (${entry.listen || 'TUN'})${entry.preview ? ' · 预览' : ''}`
    case 'proxy':
      return `[${proto}] ${entry.tag}${entry.listen ? ` (${entry.listen})` : ''}`
    case 'mapping': {
      const detail = entry.fixed_target
        ? entry.listen
          ? `${entry.listen} → ${entry.fixed_target}`
          : entry.fixed_target
        : entry.listen || ''
      return `[映射] ${entry.tag}${detail ? ` (${detail})` : ''}`
    }
    case 'reverse':
      return `[穿透] ${entry.tag} (${entry.listen || 'bridge'})`
    default:
      return `[${proto}] ${entry.tag}${entry.listen ? ` (${entry.listen})` : ''}`
  }
}

function formatElapsed(elapsedUs: number): string {
  if (elapsedUs < 1000) return `${elapsedUs}µs`
  return `${(elapsedUs / 1000).toFixed(2)}ms`
}

function FlowConnector({ blocked }: { blocked: boolean }) {
  const strokeClass = blocked ? 'text-destructive' : 'text-muted-foreground/70'
  return (
    <div
      className={cn(
        'flex shrink-0 items-center justify-center',
        'h-6 w-full sm:h-auto sm:w-8',
        strokeClass,
      )}
      aria-hidden="true"
    >
      {/* Horizontal arrow (sm and up) */}
      <svg
        viewBox="0 0 32 16"
        className="hidden h-4 w-8 sm:block"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
      >
        <line
          x1="1"
          y1="8"
          x2="25"
          y2="8"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeDasharray="4 3"
          className="flow-dash-line motion-reduce:animate-none"
        />
        <path
          d="M23 4L29 8L23 12"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>

      {/* Vertical arrow (narrow mobile) */}
      <svg
        viewBox="0 0 16 24"
        className="block h-6 w-4 sm:hidden"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
      >
        <line
          x1="8"
          y1="1"
          x2="8"
          y2="17"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeDasharray="4 3"
          className="flow-dash-line motion-reduce:animate-none"
        />
        <path
          d="M4 15L8 21L12 15"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    </div>
  )
}

function FlowNodeCard({ node, index }: { node: FlowTraceNode; index: number }) {
  const meta = NODE_TONE_META[node.tone] ?? NODE_TONE_META.route
  const Icon = meta.icon
  const stepLabel = String(index + 1).padStart(2, '0')

  return (
    <article
      className={cn(
        'border-border bg-card flex flex-col gap-1.5 rounded-lg border border-l-4 px-3 py-2.5 shadow-xs',
        'w-full sm:w-auto sm:max-w-[260px] sm:min-w-[172px]',
        meta.border,
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-1.5">
          <span
            className={cn(
              'inline-flex size-5 shrink-0 items-center justify-center rounded-md',
              meta.iconWrap,
            )}
            aria-hidden="true"
          >
            <Icon className="size-3" />
          </span>
          <span className="text-muted-foreground truncate text-[11px] font-medium">
            {node.stage}
          </span>
        </div>
        <span className="text-muted-foreground shrink-0 font-mono text-[10px] font-semibold tabular-nums">
          {stepLabel}
        </span>
      </div>

      <div className="text-foreground font-mono text-xs font-semibold break-all">
        {node.title}
      </div>

      {node.subtitle ? (
        <p className="text-muted-foreground text-[11px] leading-relaxed break-words">
          {node.subtitle}
        </p>
      ) : null}

      {node.badges && node.badges.length > 0 ? (
        <div className="flex flex-wrap gap-1 pt-0.5">
          {node.badges.map((badge) => (
            <span
              key={badge}
              className="bg-muted text-muted-foreground inline-flex items-center rounded px-1.5 py-0.5 font-mono text-[10px] font-medium break-all"
            >
              {badge}
            </span>
          ))}
        </div>
      ) : null}
    </article>
  )
}

export function FlowTracePanel({
  embedded = false,
  preferTun = false,
  selectedEntry = null,
  refreshKey = 0,
  onClose,
}: {
  embedded?: boolean
  preferTun?: boolean
  selectedEntry?: SelectedFlowEntry | null
  refreshKey?: number
  onClose?: () => void
}) {
  const [entries, setEntries] = useState<FlowEntrypoint[]>([])
  const [loadingEntries, setLoadingEntries] = useState(true)
  const [entriesError, setEntriesError] = useState('')

  const [selectedId, setSelectedId] = useState('')
  const [target, setTarget] = useState('')
  const [network, setNetwork] = useState<'tcp' | 'udp'>('tcp')
  const [resolveIp, setResolveIp] = useState(false)

  const [tracing, setTracing] = useState(false)
  const [traceError, setTraceError] = useState('')
  const [result, setResult] = useState<FlowTraceResponse | null>(null)

  const [rulesOpen, setRulesOpen] = useState(false)
  const [onlyRelevantRules, setOnlyRelevantRules] = useState(true)

  const lastAutoRunKeyRef = useRef<number | undefined>(undefined)
  const lastSyncedEntrySigRef = useRef<string | undefined>(undefined)

  useEffect(() => {
    let active = true
    setLoadingEntries(true)
    setEntriesError('')
    fetchFlowEntrypoints()
      .then((list) => {
        if (!active) return
        setEntries(list)
      })
      .catch((e) => {
        if (!active) return
        setEntriesError(apiErrorMessage(e, '加载入口列表失败'))
      })
      .finally(() => {
        if (!active) return
        setLoadingEntries(false)
      })
    return () => {
      active = false
    }
  }, [refreshKey])

  const entryById = useMemo(() => {
    const map = new Map<string, FlowEntrypoint>()
    for (const entry of entries) map.set(entry.id, entry)
    return map
  }, [entries])

  const groupedEntries = useMemo(() => {
    const groups = new Map<string, FlowEntrypoint[]>()
    for (const entry of entries) {
      const key = entry.server_key || 'default'
      const list = groups.get(key)
      if (list) list.push(entry)
      else groups.set(key, [entry])
    }
    return [...groups.entries()]
  }, [entries])

  const currentEntry = entryById.get(selectedId) ?? null

  const runTrace = useCallback(
    async (opts: {
      serverKey: string
      inboundTag: string
      rawTarget: string
      net: 'tcp' | 'udp'
      resolve: boolean
      fixedTarget?: string
    }) => {
      const effectiveInput = opts.rawTarget.trim() || opts.fixedTarget?.trim() || ''
      if (!effectiveInput) {
        setTraceError('请输入域名、IP、host:port 或完整 URL')
        return
      }
      setTracing(true)
      setTraceError('')
      try {
        const res = await traceFlow({
          server_key: opts.serverKey,
          inbound_tag: opts.inboundTag,
          target: effectiveInput,
          network: opts.net,
          resolve_ip: opts.resolve,
        })
        setResult(res)
      } catch (e) {
        const msg = apiErrorMessage(e, '推演流向失败')
        setTraceError(msg)
        toast.error(msg)
      } finally {
        setTracing(false)
      }
    },
    [],
  )

  // Default / external selection synchronization
  useEffect(() => {
    if (entries.length === 0) return

    if (selectedEntry) {
      const sig = `${selectedEntry.serverKey}\0${selectedEntry.tag}\0${selectedEntry.target ?? ''}\0${selectedEntry.autoRunKey ?? ''}`
      if (lastSyncedEntrySigRef.current === sig) return
      const matched = entries.find(
        (e) => e.server_key === selectedEntry.serverKey && e.tag === selectedEntry.tag,
      )
      if (matched) {
        lastSyncedEntrySigRef.current = sig
        setSelectedId(matched.id)
        if (matched.default_network) setNetwork(matched.default_network)
        const nextTarget =
          selectedEntry.target !== undefined
            ? selectedEntry.target
            : matched.kind === 'mapping' && matched.fixed_target
              ? matched.fixed_target
              : undefined
        if (nextTarget !== undefined) setTarget(nextTarget)
      }
      return
    }

    setSelectedId((prev) => {
      if (prev && entries.some((e) => e.id === prev)) return prev
      const picked =
        (preferTun ? entries.find((e) => e.kind === 'tun') : undefined) ?? entries[0]
      if (picked.kind === 'mapping' && picked.fixed_target) {
        setTarget((t) => t || picked.fixed_target || '')
      }
      if (picked.default_network) {
        setNetwork(picked.default_network)
      }
      return picked.id
    })
  }, [entries, preferTun, selectedEntry])

  // Auto-run whenever selectedEntry.autoRunKey changes
  useEffect(() => {
    if (!selectedEntry || selectedEntry.autoRunKey === undefined) return
    if (lastAutoRunKeyRef.current === selectedEntry.autoRunKey) return
    lastAutoRunKeyRef.current = selectedEntry.autoRunKey

    const matched = entries.find(
      (e) => e.server_key === selectedEntry.serverKey && e.tag === selectedEntry.tag,
    )
    const nextNet = matched?.default_network ?? network
    const rawTarget =
      selectedEntry.target !== undefined
        ? selectedEntry.target
        : matched?.fixed_target || target

    if (selectedEntry.target !== undefined) setTarget(selectedEntry.target)
    if (matched?.default_network) setNetwork(matched.default_network)

    void runTrace({
      serverKey: selectedEntry.serverKey,
      inboundTag: selectedEntry.tag,
      rawTarget,
      net: nextNet,
      resolve: resolveIp,
      fixedTarget: matched?.fixed_target,
    })
  }, [selectedEntry, entries, network, target, resolveIp, runTrace])

  function handleEntryChange(nextId: string) {
    setSelectedId(nextId)
    setTraceError('')
    const nextEntry = entryById.get(nextId)
    if (!nextEntry) return
    if (nextEntry.default_network) {
      setNetwork(nextEntry.default_network)
    }
    if (nextEntry.kind === 'mapping' && nextEntry.fixed_target) {
      setTarget(nextEntry.fixed_target)
    }
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault()
    if (!currentEntry) {
      setTraceError('请先选择一个入站入口')
      return
    }
    void runTrace({
      serverKey: currentEntry.server_key,
      inboundTag: currentEntry.tag,
      rawTarget: target,
      net: network,
      resolve: resolveIp,
      fixedTarget: currentEntry.fixed_target,
    })
  }

  function handleQuickChip(value: string) {
    setTarget(value)
    if (!currentEntry) return
    void runTrace({
      serverKey: currentEntry.server_key,
      inboundTag: currentEntry.tag,
      rawTarget: value,
      net: network,
      resolve: resolveIp,
      fixedTarget: currentEntry.fixed_target,
    })
  }

  const allRules = result?.rules ?? []
  const visibleRules = useMemo(() => {
    if (!onlyRelevantRules) return allRules
    return allRules.filter((r) => r.skip_reason !== '入站不匹配')
  }, [allRules, onlyRelevantRules])

  const finalKindMeta = result ? FINAL_KIND_BADGE[result.final_kind] : null
  const isFixedMapping = currentEntry?.kind === 'mapping' && !!currentEntry.fixed_target

  return (
    <div
      className={cn(
        'space-y-3',
        !embedded && 'border-border bg-card rounded-xl border p-4',
      )}
    >
      <style>{FLOW_KEYFRAMES}</style>

      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          {!embedded ? (
            <Waypoints className="text-muted-foreground size-4 shrink-0" />
          ) : null}
          <h3 className={cn('font-semibold', embedded ? 'text-sm' : 'text-base')}>
            数据流向推演
          </h3>
          {currentEntry?.preview ? (
            <Badge variant="outline">预览模式</Badge>
          ) : null}
        </div>
        {!embedded && onClose ? (
          <Button
            type="button"
            size="sm"
            variant="ghost"
            className="h-7 cursor-pointer px-2 text-xs"
            onClick={onClose}
            aria-label="关闭流向推演面板"
          >
            <X className="size-3.5" />
            收起
          </Button>
        ) : null}
      </div>

      {/* Control Bar */}
      <div className="space-y-2.5">
        {entriesError ? (
          <div className="border-destructive/30 bg-destructive/10 text-destructive rounded-lg border px-3 py-2 text-xs">
            {entriesError}
          </div>
        ) : null}

        <form onSubmit={handleSubmit} className="space-y-2">
          <div className="grid gap-2 md:grid-cols-[minmax(220px,0.9fr)_minmax(0,1.4fr)_auto]">
            <Select
              value={selectedId}
              onChange={(e) => handleEntryChange(e.target.value)}
              disabled={loadingEntries || entries.length === 0}
              aria-label="选择入站入口"
              className="h-9 font-mono text-xs"
            >
              {loadingEntries ? (
                <option value="">正在读取入口…</option>
              ) : entries.length === 0 ? (
                <option value="">暂无可用入口</option>
              ) : (
                groupedEntries.map(([serverKey, list]) => (
                  <optgroup key={serverKey} label={serverKey}>
                    {list.map((entry) => (
                      <option key={entry.id} value={entry.id}>
                        {formatEntryOption(entry)}
                      </option>
                    ))}
                  </optgroup>
                ))
              )}
            </Select>

            <div className="relative min-w-0">
              <Search className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2" />
              <Input
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="输入域名、IP、host:port 或 URL"
                aria-label="目标域名或 IP"
                className="h-9 pl-8 font-mono text-xs"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div
                className="bg-muted/70 border-border inline-flex h-9 items-center rounded-lg border p-0.5"
                role="group"
                aria-label="传输协议"
              >
                {(['tcp', 'udp'] as const).map((proto) => (
                  <button
                    key={proto}
                    type="button"
                    onClick={() => setNetwork(proto)}
                    aria-pressed={network === proto}
                    className={cn(
                      'h-full cursor-pointer rounded-md px-2.5 text-xs font-medium uppercase transition-colors',
                      network === proto
                        ? 'bg-card text-foreground shadow-xs'
                        : 'text-muted-foreground hover:text-foreground',
                    )}
                  >
                    {proto}
                  </button>
                ))}
              </div>

              <label
                className="border-border bg-background hover:bg-muted/40 text-foreground inline-flex h-9 cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 text-xs select-none"
                title="先解析真实 IP，参与 geoip/IP 规则二阶段匹配"
              >
                <input
                  type="checkbox"
                  checked={resolveIp}
                  onChange={(e) => setResolveIp(e.target.checked)}
                  className="accent-primary size-3.5 rounded"
                />
                <span>解析 IP</span>
              </label>

              <Button
                type="submit"
                disabled={tracing || loadingEntries || entries.length === 0}
                className="h-9 shrink-0 cursor-pointer px-3.5 text-xs"
              >
                {tracing ? <Loader2 className="size-3.5 animate-spin" /> : null}
                推演流向
              </Button>
            </div>
          </div>

          {isFixedMapping ? (
            <p className="text-muted-foreground text-xs">
              此入口为定点映射，路由将按改写后的目标匹配
            </p>
          ) : null}
        </form>

        {/* Quick example chips */}
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-muted-foreground text-xs">快速示例：</span>
          {currentEntry?.fixed_target ? (
            <button
              type="button"
              onClick={() => handleQuickChip(currentEntry.fixed_target!)}
              className="border-sky-500/30 bg-sky-500/10 text-sky-700 hover:bg-sky-500/20 dark:text-sky-300 cursor-pointer rounded-md border px-2 py-0.5 font-mono text-xs transition-colors"
            >
              定点目标: {currentEntry.fixed_target}
            </button>
          ) : null}
          {QUICK_EXAMPLES.map((example) => (
            <button
              key={example}
              type="button"
              onClick={() => handleQuickChip(example)}
              className="bg-muted hover:bg-accent text-foreground cursor-pointer rounded-md px-2 py-0.5 font-mono text-xs transition-colors"
            >
              {example}
            </button>
          ))}
        </div>

        {traceError ? (
          <p className="text-destructive text-xs">{traceError}</p>
        ) : null}
      </div>

      {/* Flowchart Canvas */}
      {tracing && !result ? (
        <div className="border-border bg-muted/20 text-muted-foreground flex items-center justify-center gap-2 rounded-lg border border-dashed py-8 text-xs">
          <Loader2 className="size-4 animate-spin" />
          正在推演数据包流向…
        </div>
      ) : result ? (
        <div className="border-border bg-muted/20 space-y-3 rounded-lg border p-3.5">
          {/* Nodes & SVG Connectors */}
          <div
            className="flex flex-col items-stretch sm:flex-row sm:flex-wrap sm:items-center sm:gap-y-3"
            role="list"
            aria-label="数据流向节点"
          >
            {result.nodes.map((node, idx) => (
              <div
                key={node.id || `${idx}-${node.title}`}
                role="listitem"
                className="flex flex-col items-stretch sm:flex-row sm:items-center"
              >
                <FlowNodeCard node={node} index={idx} />
                {idx < result.nodes.length - 1 ? (
                  <FlowConnector blocked={result.nodes[idx + 1]?.tone === 'block'} />
                ) : null}
              </div>
            ))}
          </div>

          {/* Summary & Performance Footer Bar */}
          <div className="border-border/80 bg-card/80 flex flex-col gap-2 rounded-lg border px-3 py-2 text-xs sm:flex-row sm:items-center sm:justify-between">
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              {finalKindMeta ? (
                <Badge variant={finalKindMeta.variant}>{finalKindMeta.label}</Badge>
              ) : null}
              <p className="text-foreground break-words">{result.summary}</p>
            </div>
            <div className="flex shrink-0 flex-wrap items-center gap-1.5 font-mono tabular-nums">
              <Badge variant="muted" className="font-mono font-normal">
                {result.effective_host}:{result.effective_port} · {result.network.toUpperCase()}
                {result.resolved_ips && result.resolved_ips.length > 0
                  ? ` → ${result.resolved_ips.join(', ')}`
                  : ''}
              </Badge>
              <Badge variant="outline">
                {result.source === 'live_router' ? '实时路由引擎' : '静态规则推演'}
              </Badge>
              <Badge variant="outline" className="text-muted-foreground font-normal">
                推演 {formatElapsed(result.elapsed_us)} · 零转发损耗
              </Badge>
            </div>
          </div>

          {/* Collapsible Rule Evaluation Waterfall */}
          {allRules.length > 0 ? (
            <div className="border-border/80 bg-card/60 rounded-lg border">
              <button
                type="button"
                onClick={() => setRulesOpen((v) => !v)}
                aria-expanded={rulesOpen}
                className="hover:bg-muted/40 flex w-full cursor-pointer items-center justify-between gap-2 rounded-lg px-3 py-2 text-left text-xs font-medium transition-colors"
              >
                <span className="flex items-center gap-1.5">
                  {rulesOpen ? (
                    <ChevronDown className="text-muted-foreground size-3.5" />
                  ) : (
                    <ChevronRight className="text-muted-foreground size-3.5" />
                  )}
                  <span>查看规则匹配路径（评估 {allRules.length} 条）</span>
                </span>
                <span className="text-muted-foreground shrink-0 font-normal">
                  {rulesOpen ? '收起' : '展开'}
                </span>
              </button>

              {rulesOpen ? (
                <div className="border-border/80 space-y-2 border-t px-3 py-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <label className="inline-flex cursor-pointer items-center gap-1.5 select-none">
                      <input
                        type="checkbox"
                        checked={onlyRelevantRules}
                        onChange={(e) => setOnlyRelevantRules(e.target.checked)}
                        className="accent-primary size-3.5 rounded"
                      />
                      <span>仅看当前入站相关规则</span>
                    </label>
                    <span className="text-muted-foreground font-mono tabular-nums">
                      显示 {visibleRules.length} / {allRules.length}
                    </span>
                  </div>

                  {visibleRules.length === 0 ? (
                    <p className="text-muted-foreground py-2 text-xs">
                      当前过滤条件下没有相关规则，取消勾选可查看全部规则。
                    </p>
                  ) : (
                    <ul className="divide-border/60 max-h-72 divide-y overflow-y-auto rounded-md border">
                      {visibleRules.map((rule) => (
                        <li
                          key={`${rule.hop}-${rule.index}-${rule.outbound_tag}`}
                          className={cn(
                            'flex flex-col gap-1 px-2.5 py-2 text-xs sm:flex-row sm:items-center sm:justify-between',
                            rule.matched
                              ? 'bg-success/10'
                              : 'bg-background/60 text-muted-foreground',
                          )}
                        >
                          <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                            <span className="bg-muted text-foreground rounded px-1.5 py-0.5 font-mono text-[10px] font-medium tabular-nums">
                              Hop {rule.hop}
                            </span>
                            <span className="font-mono text-[11px] tabular-nums">
                              #{rule.index}
                            </span>
                            {rule.inbound_filter ? (
                              <span className="border-border rounded border px-1 py-0.5 font-mono text-[10px]">
                                {rule.inbound_filter}
                              </span>
                            ) : null}
                            <span
                              className={cn(
                                'font-mono break-all',
                                rule.matched && 'text-foreground font-medium',
                              )}
                            >
                              {rule.condition}
                            </span>
                          </div>

                          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                            <span
                              className={cn(
                                'font-mono text-[11px]',
                                rule.matched ? 'text-foreground font-semibold' : '',
                              )}
                            >
                              → {rule.outbound_tag}
                            </span>
                            {rule.matched ? (
                              <Badge variant="success">命中</Badge>
                            ) : rule.skip_reason ? (
                              <span className="bg-muted text-muted-foreground rounded px-1.5 py-0.5 text-[10px]">
                                {rule.skip_reason}
                              </span>
                            ) : null}
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              ) : null}
            </div>
          ) : null}
        </div>
      ) : (
        <div className="border-border bg-muted/15 text-muted-foreground rounded-lg border border-dashed px-4 py-5 text-center text-xs">
          选择入站入口并输入目标地址（或点击上方快速示例），即可可视化推演完整流向与命中规则。
        </div>
      )}
    </div>
  )
}
