import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Copy, Pause, Play, RefreshCw, Search, Terminal } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { cn } from '@/lib/utils'
import {
  apiErrorMessage,
  fetchLogTail,
  type LogCategory,
  type LogTailResponse,
} from '@/api/client'

type FilterCategory = 'all' | LogCategory

const POLL_INTERVAL_MS = 2500
const TAIL_LIMIT = 400
const NEAR_BOTTOM_PX = 80

const FILTER_OPTIONS: Array<{ id: FilterCategory; label: string }> = [
  { id: 'all', label: '全部' },
  { id: 'error', label: '异常与慢连接' },
  { id: 'tun', label: 'TUN 流量' },
  { id: 'dns', label: 'DNS' },
  { id: 'perf', label: '性能画像' },
  { id: 'system', label: '系统' },
]

const CATEGORY_BADGE_META: Record<LogCategory, { label: string; className: string }> = {
  error: {
    label: '异常',
    className: 'bg-destructive/15 text-destructive',
  },
  tun: {
    label: 'TUN',
    className: 'bg-success/15 text-success',
  },
  dns: {
    label: 'DNS',
    className: 'bg-sky-500/15 text-sky-600 dark:text-sky-400',
  },
  perf: {
    label: '性能',
    className: 'bg-violet-500/15 text-violet-600 dark:text-violet-400',
  },
  system: {
    label: '系统',
    className: 'bg-muted text-muted-foreground',
  },
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB']
  let val = bytes
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`
}

export function LogConsole() {
  const [data, setData] = useState<LogTailResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [error, setError] = useState('')
  const [live, setLive] = useState(true)
  const [category, setCategory] = useState<FilterCategory>('all')
  const [keyword, setKeyword] = useState('')
  const [visible, setVisible] = useState(() =>
    typeof document === 'undefined' ? true : document.visibilityState === 'visible',
  )

  const viewportRef = useRef<HTMLDivElement | null>(null)
  const stickToBottomRef = useRef(true)
  const initialScrolledRef = useRef(false)
  const inFlightRef = useRef(false)
  const liveRef = useRef(live)
  liveRef.current = live

  const fetchLogs = useCallback(async (manual = false) => {
    if (inFlightRef.current && !manual) return
    inFlightRef.current = true
    if (manual) setRefreshing(true)
    try {
      const res = await fetchLogTail(TAIL_LIMIT)
      setData(res)
      setError('')
    } catch (e) {
      const msg = apiErrorMessage(e, '读取运行日志失败')
      setError(msg)
      if (manual) toast.error(msg)
    } finally {
      inFlightRef.current = false
      setLoading(false)
      if (manual) setRefreshing(false)
    }
  }, [])

  // Track document visibility so hidden tabs issue zero polling requests.
  useEffect(() => {
    function handleVisibilityChange() {
      const isVisible = document.visibilityState === 'visible'
      setVisible(isVisible)
      if (isVisible && liveRef.current) {
        void fetchLogs(false)
      }
    }
    document.addEventListener('visibilitychange', handleVisibilityChange)
    return () => document.removeEventListener('visibilitychange', handleVisibilityChange)
  }, [fetchLogs])

  // Initial fetch on mount when visible.
  useEffect(() => {
    if (document.visibilityState === 'visible') {
      void fetchLogs(false)
    }
  }, [fetchLogs])

  // Interval polling strictly gated on live && visible (0 requests when hidden or paused).
  useEffect(() => {
    if (!live || !visible) return
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void fetchLogs(false)
      }
    }, POLL_INTERVAL_MS)
    return () => window.clearInterval(timer)
  }, [fetchLogs, live, visible])

  const lines = data?.lines ?? []

  const counts = useMemo(() => {
    const map: Record<FilterCategory, number> = {
      all: lines.length,
      error: 0,
      tun: 0,
      dns: 0,
      perf: 0,
      system: 0,
    }
    for (const line of lines) {
      map[line.category] = (map[line.category] ?? 0) + 1
    }
    return map
  }, [lines])

  const filteredLines = useMemo(() => {
    const q = keyword.trim().toLowerCase()
    return lines.filter((line) => {
      if (category !== 'all' && line.category !== category) return false
      if (q && !line.raw.toLowerCase().includes(q)) return false
      return true
    })
  }, [lines, category, keyword])

  // Auto-scroll smoothly when live is on and user is already near bottom.
  useEffect(() => {
    const el = viewportRef.current
    if (!el || filteredLines.length === 0) return
    if (!initialScrolledRef.current) {
      el.scrollTop = el.scrollHeight
      initialScrolledRef.current = true
      stickToBottomRef.current = true
      return
    }
    if (live && stickToBottomRef.current) {
      el.scrollTo({ top: el.scrollHeight, behavior: 'smooth' })
    }
  }, [filteredLines, live])

  function handleViewportScroll() {
    const el = viewportRef.current
    if (!el) return
    stickToBottomRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < NEAR_BOTTOM_PX
  }

  async function handleCopy() {
    if (filteredLines.length === 0) {
      toast.info('当前没有可复制的日志行')
      return
    }
    const text = filteredLines.map((line) => line.raw).join('\n')
    try {
      await navigator.clipboard.writeText(text)
      toast.success(`已复制 ${filteredLines.length} 行日志`)
    } catch {
      toast.error('复制失败，请检查剪贴板权限')
    }
  }

  function handleToggleLive() {
    setLive((prev) => {
      const next = !prev
      if (next) {
        stickToBottomRef.current = true
        if (document.visibilityState === 'visible') {
          void fetchLogs(false)
        }
      }
      return next
    })
  }

  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <Terminal className="size-4" />
              进程实时运行日志
            </CardTitle>
            <CardDescription>
              读取最近 {TAIL_LIMIT} 行日志；每 2.5 秒跟随刷新（页面隐藏时自动暂停轮询）。
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              type="button"
              size="sm"
              variant={live ? 'default' : 'outline'}
              onClick={handleToggleLive}
              aria-pressed={live}
            >
              {live ? (
                <>
                  <Pause className="size-3.5" />
                  实时跟随
                </>
              ) : (
                <>
                  <Play className="size-3.5" />
                  已暂停
                </>
              )}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => void fetchLogs(true)}
              disabled={refreshing}
            >
              <RefreshCw className={cn('size-3.5', refreshing && 'animate-spin')} />
              刷新
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => void handleCopy()}
              disabled={filteredLines.length === 0}
            >
              <Copy className="size-3.5" />
              复制
            </Button>
          </div>
        </div>
      </CardHeader>

      <CardContent className="space-y-3">
        {/* Filter pills + search */}
        <div className="flex flex-col gap-2 lg:flex-row lg:items-center lg:justify-between">
          <div
            className="flex flex-wrap items-center gap-1.5"
            role="group"
            aria-label="日志分类筛选"
          >
            {FILTER_OPTIONS.map((opt) => {
              const active = category === opt.id
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setCategory(opt.id)}
                  aria-pressed={active}
                  className={cn(
                    'inline-flex cursor-pointer items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium transition-colors',
                    active
                      ? 'border-primary bg-primary text-primary-foreground'
                      : 'border-border bg-muted/40 text-muted-foreground hover:text-foreground hover:bg-muted',
                  )}
                >
                  <span>{opt.label}</span>
                  <span
                    className={cn(
                      'font-mono text-[11px] tabular-nums',
                      active ? 'opacity-85' : 'text-muted-foreground/80',
                    )}
                  >
                    {counts[opt.id]}
                  </span>
                </button>
              )
            })}
          </div>

          <div className="relative w-full lg:w-64">
            <Search className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2" />
            <Input
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              placeholder="关键字搜索（不区分大小写）"
              aria-label="搜索日志关键字"
              className="h-8 pl-8 text-xs"
            />
          </div>
        </div>

        {error ? (
          <div className="border-destructive/30 bg-destructive/10 text-destructive rounded-lg border px-3 py-2 text-xs">
            {error}
          </div>
        ) : null}

        {/* Terminal viewport */}
        <div
          ref={viewportRef}
          onScroll={handleViewportScroll}
          role="log"
          aria-live={live ? 'polite' : 'off'}
          aria-label="实时运行日志输出"
          className="border-border bg-muted/30 max-h-[30rem] min-h-[14rem] overflow-y-auto rounded-lg border font-mono text-xs"
        >
          {loading && !data ? (
            <div className="text-muted-foreground flex h-56 items-center justify-center text-xs">
              正在加载日志…
            </div>
          ) : filteredLines.length === 0 ? (
            <div className="text-muted-foreground flex h-56 flex-col items-center justify-center gap-2 px-4 text-center text-xs">
              <p>
                {lines.length === 0 ? '暂无可显示的运行日志' : '当前分类或关键字下无匹配日志'}
              </p>
              {lines.length > 0 && (category !== 'all' || keyword.trim() !== '') ? (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setCategory('all')
                    setKeyword('')
                  }}
                >
                  清除筛选
                </Button>
              ) : null}
            </div>
          ) : (
            <ul className="divide-border/50 divide-y py-1">
              {filteredLines.map((line, idx) => {
                const meta = CATEGORY_BADGE_META[line.category] ?? CATEGORY_BADGE_META.system
                return (
                  <li
                    key={`${idx}-${line.time ?? ''}-${line.raw.length}`}
                    className="hover:bg-accent/50 flex items-start gap-2 px-3 py-1 leading-relaxed"
                  >
                    <span
                      className={cn(
                        'mt-0.5 inline-flex shrink-0 items-center rounded px-1.5 py-0.5 font-sans text-[10px] font-medium leading-none',
                        meta.className,
                      )}
                    >
                      {meta.label}
                    </span>
                    {line.time ? (
                      <span className="text-muted-foreground shrink-0 tabular-nums">
                        {line.time}
                      </span>
                    ) : null}
                    <span className="text-foreground min-w-0 flex-1 break-all whitespace-pre-wrap">
                      {line.message}
                    </span>
                  </li>
                )
              })}
            </ul>
          )}
        </div>

        {/* Footer strip */}
        {data ? (
          <div className="text-muted-foreground flex flex-wrap items-center justify-between gap-2 text-[11px] tabular-nums">
            <div className="flex min-w-0 items-center gap-2">
              <span className="truncate font-mono" title={data.file_path}>
                {data.file_path || '—'}
              </span>
              <span className="shrink-0">· {formatBytes(data.file_size)}</span>
              {data.truncated ? (
                <span className="text-warning shrink-0 font-medium">· 已截断（仅显示尾部）</span>
              ) : null}
            </div>
            <div className="flex shrink-0 flex-wrap items-center gap-3">
              <span>重复抑制 {data.suppressed_total}</span>
              {data.dropped_total > 0 ? (
                <span className="text-destructive font-medium">丢弃 {data.dropped_total}</span>
              ) : null}
            </div>
          </div>
        ) : null}
      </CardContent>
    </Card>
  )
}
