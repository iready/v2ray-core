import { useEffect, useState } from 'react'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { fetchMitmStatus, type MitmReportConfig, type MitmReportStats } from '@/api/client'

export function MitmReportSection({
  report,
  setReport,
}: {
  report: MitmReportConfig
  setReport: React.Dispatch<React.SetStateAction<MitmReportConfig>>
}) {
  const [stats, setStats] = useState<MitmReportStats | null>(null)

  useEffect(() => {
    let cancelled = false
    const pull = async () => {
      try {
        const st = await fetchMitmStatus()
        if (!cancelled && st.report) setStats(st.report)
      } catch {
        /* ignore */
      }
    }
    void pull()
    const timer = window.setInterval(() => void pull(), 2500)
    return () => {
      cancelled = true
      window.clearInterval(timer)
    }
  }, [])

  return (
    <div className="space-y-4">
      <p className="text-muted-foreground text-xs leading-relaxed">
        将匹配的请求/响应异步 JSON POST 到本地收件箱（如 <code>pushtest</code> / <code>Graylog</code> webhook），自带防自循环，不回传接收端自身流量。
      </p>

      {stats ? (
        <div className="border-border bg-muted/20 flex flex-wrap items-center gap-4 rounded-md border px-3 py-2 font-mono text-xs">
          <span>状态：{stats.enabled ? 'ON' : 'OFF'}</span>
          <span className="text-emerald-600 dark:text-emerald-400">Sent {stats.sent}</span>
          <span className={stats.failed > 0 ? 'text-destructive' : 'text-muted-foreground'}>Failed {stats.failed}</span>
          <span className="text-muted-foreground">Dropped {stats.dropped}</span>
          {stats.last_error ? <span className="text-destructive truncate">err: {stats.last_error}</span> : null}
        </div>
      ) : null}

      <label className="flex cursor-pointer items-center gap-2">
        <input
          type="checkbox"
          checked={!!report.enabled}
          onChange={(e) => setReport((prev) => ({ ...prev, enabled: e.target.checked }))}
          className="size-4"
        />
        <span className="text-sm">开启异步上报</span>
      </label>

      <div className="space-y-1.5">
        <Label htmlFor="mitm-rep-ep">接收 Endpoint（HTTP POST URL）</Label>
        <Input
          id="mitm-rep-ep"
          value={report.endpoint || ''}
          onChange={(e) => setReport((prev) => ({ ...prev, endpoint: e.target.value }))}
          placeholder="http://127.0.0.1:19600/mitm/ingest"
        />
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <div className="space-y-1.5">
          <Label htmlFor="mitm-rep-tag">Tag（请求头 X-Rocket-Reporter-Tag）</Label>
          <Input
            id="mitm-rep-tag"
            value={report.tag || ''}
            onChange={(e) => setReport((prev) => ({ ...prev, tag: e.target.value }))}
            placeholder="local-win"
          />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="mitm-rep-sec">
            Secret（请求头 X-Rocket-Reporter-Secret）
            {report.has_secret ? <span className="text-muted-foreground ml-1 font-normal">(已配置，留空保持不变)</span> : null}
          </Label>
          <Input
            id="mitm-rep-sec"
            type="password"
            autoComplete="off"
            value={report.secret || ''}
            onChange={(e) => setReport((prev) => ({ ...prev, secret: e.target.value }))}
            placeholder={report.has_secret ? '••••••（留空保留原密钥）' : '可选签名密钥'}
          />
        </div>
      </div>

      <div className="space-y-1.5">
        <Label htmlFor="mitm-rep-hosts">仅上报 Host（逗号分隔，支持 *.domain，留空表示全量）</Label>
        <Input
          id="mitm-rep-hosts"
          value={(report.hosts || []).join(', ')}
          onChange={(e) =>
            setReport((prev) => ({
              ...prev,
              hosts: e.target.value
                .split(/[,，\n]/)
                .map((s) => s.trim())
                .filter(Boolean),
            }))
          }
          placeholder="api.example.com, *.upstream.cn"
        />
      </div>

      <label className="flex cursor-pointer items-center gap-2">
        <input
          type="checkbox"
          checked={!!report.include_body}
          onChange={(e) => setReport((prev) => ({ ...prev, include_body: e.target.checked }))}
          className="size-4"
        />
        <span className="text-sm">携带解压后的请求 / 响应 Body（单条上限 16KB）</span>
      </label>
    </div>
  )
}
