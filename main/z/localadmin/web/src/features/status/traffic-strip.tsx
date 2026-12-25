import { useId, useMemo } from 'react'
import { ArrowDown, ArrowUp, Cpu, Network } from 'lucide-react'
import type { StatusSnapshot, TrafficSample } from '@/api/client'
import { cn } from '@/lib/utils'

const MAX_SAMPLES = 60
const MIN_PEAK_BPS = 1024
const VIEW_W = 600
const VIEW_H = 64
const PAD_TOP = 6
const PAD_BOTTOM = 4

export function formatBytes(bytes?: number): string {
  const n = typeof bytes === 'number' && Number.isFinite(bytes) && bytes > 0 ? bytes : 0
  if (n < 1024) return `${Math.round(n)} B`
  const units = ['KB', 'MB', 'GB', 'TB', 'PB']
  let value = n / 1024
  let idx = 0
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024
    idx++
  }
  const digits = value >= 100 ? 0 : value >= 10 ? 1 : 1
  return `${value.toFixed(digits)} ${units[idx]}`
}

export function formatRate(bps?: number): string {
  return `${formatBytes(bps)}/s`
}

function buildPaths(samples: TrafficSample[], peakBps: number) {
  const plotH = VIEW_H - PAD_TOP - PAD_BOTTOM
  const baseY = VIEW_H - PAD_BOTTOM
  const slots = MAX_SAMPLES
  const stepX = slots > 1 ? VIEW_W / (slots - 1) : VIEW_W

  const toY = (v: number) => {
    const safe = Number.isFinite(v) && v > 0 ? v : 0
    const ratio = Math.min(1, safe / peakBps)
    return baseY - ratio * plotH
  }

  if (samples.length === 0) {
    const flat = `M 0 ${baseY.toFixed(2)} L ${VIEW_W} ${baseY.toFixed(2)}`
    return {
      downLine: flat,
      downArea: `${flat} L ${VIEW_W} ${baseY.toFixed(2)} L 0 ${baseY.toFixed(2)} Z`,
      upLine: flat,
    }
  }

  // 右对齐到 60 采样窗口，新采样从右侧推入
  const offset = Math.max(0, slots - samples.length)
  const pts = samples.map((s, idx) => {
    const x = samples.length === 1 ? VIEW_W : (offset + idx) * stepX
    return {
      x,
      yd: toY(s.down_bps),
      yu: toY(s.up_bps),
    }
  })

  if (pts.length === 1) {
    const p = pts[0]
    const x0 = Math.max(0, VIEW_W - stepX)
    const downLine = `M ${x0.toFixed(2)} ${p.yd.toFixed(2)} L ${p.x.toFixed(2)} ${p.yd.toFixed(2)}`
    const downArea = `${downLine} L ${p.x.toFixed(2)} ${baseY.toFixed(2)} L ${x0.toFixed(2)} ${baseY.toFixed(2)} Z`
    const upLine = `M ${x0.toFixed(2)} ${p.yu.toFixed(2)} L ${p.x.toFixed(2)} ${p.yu.toFixed(2)}`
    return { downLine, downArea, upLine }
  }

  const downLine = pts
    .map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(2)} ${p.yd.toFixed(2)}`)
    .join(' ')
  const first = pts[0]
  const last = pts[pts.length - 1]
  const downArea = `${downLine} L ${last.x.toFixed(2)} ${baseY.toFixed(2)} L ${first.x.toFixed(2)} ${baseY.toFixed(2)} Z`
  const upLine = pts
    .map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(2)} ${p.yu.toFixed(2)}`)
    .join(' ')

  return { downLine, downArea, upLine }
}

interface StatCellProps {
  icon: React.ReactNode
  label: string
  value: string
  sub: string
  valueClassName?: string
  className?: string
}

function StatCell({ icon, label, value, sub, valueClassName, className }: StatCellProps) {
  return (
    <div className={cn('min-w-0 px-4 py-2.5', className)}>
      <div className="text-muted-foreground flex items-center gap-1.5 text-[11px] font-medium">
        {icon}
        <span className="truncate">{label}</span>
      </div>
      <div
        className={cn(
          'mt-0.5 truncate font-mono text-sm font-semibold tabular-nums',
          valueClassName,
        )}
        title={value}
      >
        {value}
      </div>
      <div
        className="text-muted-foreground mt-0.5 truncate font-mono text-[11px] tabular-nums"
        title={sub}
      >
        {sub}
      </div>
    </div>
  )
}

export function TrafficStrip({ status }: { status: StatusSnapshot }) {
  const gradId = useId().replace(/:/g, '')

  const { samples, peakBps, paths } = useMemo(() => {
    const raw = status.traffic_history ?? []
    const slice = raw.length > MAX_SAMPLES ? raw.slice(-MAX_SAMPLES) : raw
    let maxRate = MIN_PEAK_BPS
    for (const s of slice) {
      if (s.down_bps > maxRate) maxRate = s.down_bps
      if (s.up_bps > maxRate) maxRate = s.up_bps
    }
    return {
      samples: slice,
      peakBps: maxRate,
      paths: buildPaths(slice, maxRate),
    }
  }, [status.traffic_history])

  const downRate = formatRate(status.download_bps)
  const upRate = formatRate(status.upload_bps)
  const midY = PAD_TOP + (VIEW_H - PAD_TOP - PAD_BOTTOM) / 2
  const baseY = VIEW_H - PAD_BOTTOM

  return (
    <section
      className="border-border bg-card overflow-hidden rounded-xl border"
      aria-label="实时流量与资源概览"
    >
      {/* 4-stat readout */}
      <div className="divide-border grid grid-cols-2 md:grid-cols-4 md:divide-x">
        <StatCell
          icon={<ArrowDown className="text-success size-3.5 shrink-0" />}
          label="下行速率"
          value={`↓ ${downRate}`}
          sub={`累计 ${formatBytes(status.download_bytes)}`}
          valueClassName="text-success"
          className="border-border border-r border-b md:border-r-0 md:border-b-0"
        />
        <StatCell
          icon={<ArrowUp className="size-3.5 shrink-0 text-sky-500" />}
          label="上行速率"
          value={`↑ ${upRate}`}
          sub={`累计 ${formatBytes(status.upload_bytes)}`}
          valueClassName="text-sky-600 dark:text-sky-400"
          className="border-border border-b md:border-b-0"
        />
        <StatCell
          icon={<Network className="text-muted-foreground size-3.5 shrink-0" />}
          label="活跃连接"
          value={`出站 ${status.active_conns ?? 0}`}
          sub={`直连 ${status.direct_active_conns ?? 0} · TUN ${status.tcp_flows ?? 0}/${status.udp_flows ?? 0}`}
          className="border-border border-r md:border-r-0"
        />
        <StatCell
          icon={<Cpu className="text-muted-foreground size-3.5 shrink-0" />}
          label="资源占用"
          value={`协程 ${status.goroutines ?? 0}`}
          sub={`堆 ${status.heap_mb ?? 0}MB`}
        />
      </div>

      {/* Responsive SVG waveform sparkline */}
      <div className="border-border border-t px-4 pt-2 pb-2.5">
        <div className="mb-1 flex flex-wrap items-center justify-between gap-2 text-[11px]">
          <div className="text-muted-foreground flex flex-wrap items-center gap-3">
            <span className="inline-flex items-center gap-1.5">
              <svg width="16" height="4" viewBox="0 0 16 4" aria-hidden="true">
                <line
                  x1="0"
                  y1="2"
                  x2="16"
                  y2="2"
                  className="stroke-success"
                  strokeWidth="2"
                  strokeLinecap="round"
                />
              </svg>
              <span>↓ 下行实线</span>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <svg width="16" height="4" viewBox="0 0 16 4" aria-hidden="true">
                <line
                  x1="0"
                  y1="2"
                  x2="16"
                  y2="2"
                  className="stroke-sky-500"
                  strokeWidth="2"
                  strokeDasharray="3 2"
                  strokeLinecap="round"
                />
              </svg>
              <span>↑ 上行虚线</span>
            </span>
          </div>
          <span className="text-muted-foreground font-mono tabular-nums">
            峰值 {formatRate(peakBps)}
            {samples.length > 0 ? ` · ${samples.length} 点` : ''}
          </span>
        </div>

        <div className="relative h-14 w-full sm:h-16">
          <svg
            viewBox={`0 0 ${VIEW_W} ${VIEW_H}`}
            preserveAspectRatio="none"
            className="h-full w-full overflow-visible"
            role="img"
            aria-label={`最近 ${samples.length} 个采样点的流量波形，当前下行 ${downRate}，上行 ${upRate}，窗口峰值 ${formatRate(peakBps)}`}
          >
            <defs>
              <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--success)" stopOpacity="0.26" />
                <stop offset="100%" stopColor="var(--success)" stopOpacity="0.02" />
              </linearGradient>
            </defs>

            {/* Reference grid lines */}
            <line
              x1="0"
              y1={PAD_TOP}
              x2={VIEW_W}
              y2={PAD_TOP}
              stroke="var(--border)"
              strokeWidth="1"
              strokeDasharray="2 4"
              vectorEffect="non-scaling-stroke"
            />
            <line
              x1="0"
              y1={midY}
              x2={VIEW_W}
              y2={midY}
              stroke="var(--border)"
              strokeWidth="1"
              strokeDasharray="2 4"
              vectorEffect="non-scaling-stroke"
            />
            <line
              x1="0"
              y1={baseY}
              x2={VIEW_W}
              y2={baseY}
              stroke="var(--border)"
              strokeWidth="1"
              vectorEffect="non-scaling-stroke"
            />

            {/* Downlink gradient area & solid stroke */}
            <path d={paths.downArea} fill={`url(#${gradId})`} />
            <path
              d={paths.downLine}
              fill="none"
              className="stroke-success"
              strokeWidth="1.75"
              strokeLinejoin="round"
              strokeLinecap="round"
              vectorEffect="non-scaling-stroke"
            />

            {/* Uplink dashed stroke (distinct dash pattern beyond color) */}
            <path
              d={paths.upLine}
              fill="none"
              className="stroke-sky-500"
              strokeWidth="1.5"
              strokeDasharray="3 2"
              strokeLinejoin="round"
              strokeLinecap="round"
              vectorEffect="non-scaling-stroke"
            />
          </svg>
        </div>
      </div>
    </section>
  )
}
