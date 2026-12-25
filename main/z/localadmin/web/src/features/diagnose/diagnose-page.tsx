import { useEffect, useRef, useState } from 'react'
import { Copy, RefreshCw, Stethoscope } from 'lucide-react'
import { toast } from 'sonner'
import {
  apiErrorMessage,
  fetchStatus,
  reconnect,
  runDiagnose,
  type DiagnoseReport,
} from '@/api/client'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'

function formatDiagnoseLog(report: DiagnoseReport): string {
  const lines: string[] = [`$ rocket diagnose`, `# ${new Date().toLocaleString()}`, '']
  if (report.verdict) {
    lines.push(`VERDICT: ${report.verdict}`)
    if (report.cause) lines.push(`CAUSE:   ${report.cause}`)
    if (report.fix) lines.push(`FIX:     ${report.fix}`)
    lines.push('')
  }
  let currentSection = ''
  for (const ch of report.checks) {
    const section = ch.section?.trim() || ''
    if (section && section !== currentSection) {
      currentSection = section
      lines.push(`[${section}]`)
      lines.push('')
    }
    const tag = ch.level === 'ok' ? 'PASS' : ch.level === 'warn' ? 'WARN' : 'FAIL'
    const mark = ch.level === 'ok' ? '✓' : ch.level === 'warn' ? '!' : '✗'
    lines.push(`[${mark}] ${tag.padEnd(4)} ${ch.title}${ch.elapsed ? ` (${ch.elapsed})` : ''}`)
    lines.push(`      ${ch.detail}`)
    if (ch.details && ch.details.length > 0) {
      for (const d of ch.details) {
        lines.push(`        ${d}`)
      }
    }
    if (ch.hint && ch.level !== 'ok') {
      lines.push(`      -> ${ch.hint}`)
    }
    lines.push('')
  }
  lines.push('─'.repeat(48))
  lines.push(report.summary)
  lines.push(report.ok ? 'RESULT: OK' : 'RESULT: FAILED')
  return lines.join('\n')
}

export function DiagnoseSection({ embedded = false }: { embedded?: boolean }) {
  const [agentReady, setAgentReady] = useState(false)
  const [isLocalMode, setIsLocalMode] = useState(false)
  const [diagLoading, setDiagLoading] = useState(false)
  const [reconnectLoading, setReconnectLoading] = useState(false)
  const [diag, setDiag] = useState<DiagnoseReport | null>(null)
  const [diagLog, setDiagLog] = useState('')
  const diagLogRef = useRef<HTMLPreElement>(null)

  useEffect(() => {
    fetchStatus()
      .then((s) => {
        setAgentReady(s.agent_ready)
        setIsLocalMode(s.mode === 'local')
      })
      .catch(() => setAgentReady(false))
  }, [])

  useEffect(() => {
    if (diagLogRef.current) {
      diagLogRef.current.scrollTop = diagLogRef.current.scrollHeight
    }
  }, [diagLog, diagLoading])

  async function handleDiagnose(): Promise<void> {
    setDiagLoading(true)
    setDiag(null)
    setDiagLog(
      [
        '$ rocket diagnose',
        `# ${new Date().toLocaleString()}`,
        '',
        '正在排查...',
        '',
      ].join('\n'),
    )
    try {
      const report = await runDiagnose()
      setDiag(report)
      setDiagLog(formatDiagnoseLog(report))
    } catch (e: unknown) {
      const msg = apiErrorMessage(e, '排查失败或超时')
      setDiagLog((prev) => `${prev}\n✗ ERROR ${msg}\n`)
      toast.error(msg)
    } finally {
      setDiagLoading(false)
    }
  }

  async function handleCopyDiagLog(): Promise<void> {
    if (!diagLog) return
    try {
      await navigator.clipboard.writeText(diagLog)
      toast.success('已复制排查日志')
    } catch {
      toast.error('复制失败')
    }
  }

  async function handleReconnect(): Promise<void> {
    setReconnectLoading(true)
    try {
      await reconnect()
      toast.success(isLocalMode ? '已重载本地配置' : '已触发重连')
      const s = await fetchStatus()
      setAgentReady(s.agent_ready)
      setIsLocalMode(s.mode === 'local')
    } catch (e: unknown) {
      toast.error(apiErrorMessage(e, isLocalMode ? '重载失败' : '重连失败'))
    } finally {
      setReconnectLoading(false)
    }
  }

  return (
    <div className={embedded ? 'space-y-4' : 'mx-auto max-w-4xl space-y-4'}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        {!embedded ? (
          <div>
            <h1 className="text-xl font-semibold tracking-tight">排查</h1>
            <p className="text-muted-foreground mt-0.5 text-sm">
              检测权限、TUN、路由、DNS 与代理连通性
            </p>
          </div>
        ) : (
          <p className="text-muted-foreground text-sm">
            检测权限、TUN、路由、DNS、进程优先级与代理连通性
          </p>
        )}
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => void handleDiagnose()} disabled={diagLoading} variant="secondary">
            <Stethoscope className={diagLoading ? 'animate-pulse' : ''} />
            {diagLoading ? '排查中…' : '开始排查'}
          </Button>
          <Button
            variant="outline"
            onClick={() => void handleCopyDiagLog()}
            disabled={!diagLog || diagLoading}
          >
            <Copy />
            复制日志
          </Button>
          <Button
            onClick={() => void handleReconnect()}
            disabled={!agentReady || reconnectLoading}
          >
            <RefreshCw className={reconnectLoading ? 'animate-spin' : ''} />
            {isLocalMode ? '重载本地配置' : '立即重连'}
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>检测结果</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {diag ? (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant={diag.ok ? 'success' : 'destructive'}>
                  {diag.ok ? '全部通过' : '存在失败项'}
                </Badge>
                {diag.cause ? <Badge variant="outline">{diag.cause}</Badge> : null}
                <span className="text-muted-foreground text-xs">{diag.summary}</span>
              </div>
              {diag.verdict ? (
                <div className="rounded-lg border border-amber-900/50 bg-amber-950/40 px-3 py-2 text-sm text-amber-100">
                  <div className="font-medium">根因：{diag.verdict}</div>
                  {diag.fix ? (
                    <div className="mt-1 text-xs text-amber-200/80">建议：{diag.fix}</div>
                  ) : null}
                </div>
              ) : null}
            </div>
          ) : (
            <p className="text-muted-foreground text-sm">尚未运行排查</p>
          )}
          <pre
            ref={diagLogRef}
            className="max-h-[36rem] overflow-auto rounded-lg border border-zinc-800 bg-zinc-950 p-4 font-mono text-xs leading-5 break-all whitespace-pre-wrap text-zinc-100"
          >
            {diagLog || '# 点击「开始排查」开始检测'}
          </pre>
        </CardContent>
      </Card>
    </div>
  )
}

export default function DiagnosePage() {
  return <DiagnoseSection />
}
