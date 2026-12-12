import { useEffect, useState } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  apiErrorMessage,
  replayMitmFlow,
  type MitmFlowDetail,
} from '@/api/client'

function headersToText(h?: Record<string, string[]>): string {
  if (!h) return ''
  const lines: string[] = []
  for (const [k, vals] of Object.entries(h)) {
    const lk = k.toLowerCase()
    if (lk === 'content-length' || lk === 'host' || lk === 'connection' || lk === 'transfer-encoding') continue
    for (const v of vals) {
      lines.push(`${k}: ${v}`)
    }
  }
  return lines.join('\n')
}

function textToHeaders(txt: string): Record<string, string[]> {
  const out: Record<string, string[]> = {}
  for (const raw of txt.split('\n')) {
    const line = raw.trim()
    if (!line) continue
    const idx = line.indexOf(':')
    if (idx <= 0) continue
    const k = line.slice(0, idx).trim()
    const v = line.slice(idx + 1).trim()
    if (!k) continue
    if (!out[k]) out[k] = []
    out[k].push(v)
  }
  return out
}

export function MitmReplayDialog({
  seed,
  onClose,
  onReplayed,
}: {
  seed: MitmFlowDetail | null
  onClose: () => void
  onReplayed: (detail: MitmFlowDetail) => void
}) {
  const [method, setMethod] = useState(seed?.method || 'GET')
  const [url, setURL] = useState(seed?.url || '')
  const [hdrText, setHdrText] = useState(() => headersToText(seed?.req_headers))
  const [body, setBody] = useState(seed?.req_binary ? '' : seed?.req_body || '')
  const [sending, setSending] = useState(false)
  const [result, setResult] = useState<MitmFlowDetail | null>(null)
  const [errMsg, setErrMsg] = useState('')

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  const send = async () => {
    if (!url.trim()) {
      toast.error('请填写目标 URL')
      return
    }
    setSending(true)
    setErrMsg('')
    try {
      const detail = await replayMitmFlow({
        flow_id: seed?.id,
        method: method.trim().toUpperCase() || 'GET',
        url: url.trim(),
        headers: textToHeaders(hdrText),
        body,
      })
      setResult(detail)
      onReplayed(detail)
      toast.success(`重放成功 (${detail.status_code ?? 'OK'} · ${detail.duration_ms ?? 0}ms)`)
    } catch (e) {
      const msg = apiErrorMessage(e, '重放失败')
      setErrMsg(msg)
      toast.error(msg)
    } finally {
      setSending(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="dialog" aria-modal="true">
      <button type="button" className="absolute inset-0 bg-black/50" aria-label="关闭" onClick={onClose} />
      <div className="bg-background border-border relative z-10 flex max-h-[min(92svh,48rem)] w-full max-w-3xl flex-col overflow-hidden rounded-lg border shadow-lg">
        <div className="flex items-start justify-between gap-3 border-b px-4 py-3">
          <div>
            <h2 className="text-sm font-medium">重放 / 构造请求</h2>
            <p className="text-muted-foreground mt-0.5 text-xs">
              请求会通过当前代理出口发出，并作为 Replayed 记录写入 Flow 列表。
            </p>
          </div>
          <Button size="sm" variant="outline" onClick={onClose}>
            关闭
          </Button>
        </div>

        <div className="min-h-0 flex-1 space-y-3 overflow-y-auto p-4 text-xs">
          <div className="flex gap-2">
            <Input
              value={method}
              onChange={(e) => setMethod(e.target.value.toUpperCase())}
              className="h-8 w-24 font-mono text-xs"
              placeholder="GET"
            />
            <Input
              value={url}
              onChange={(e) => setURL(e.target.value)}
              className="h-8 flex-1 font-mono text-xs"
              placeholder="https://api.example.com/v1/..."
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label className="text-[11px]">Headers（Key: Value）</Label>
              <textarea
                value={hdrText}
                onChange={(e) => setHdrText(e.target.value)}
                className="border-border bg-background min-h-32 w-full rounded-md border p-2 font-mono text-xs"
              />
            </div>
            <div className="space-y-1">
              <Label className="text-[11px]">Request Body</Label>
              <textarea
                value={body}
                onChange={(e) => setBody(e.target.value)}
                className="border-border bg-background min-h-32 w-full rounded-md border p-2 font-mono text-xs"
              />
            </div>
          </div>

          {errMsg ? <p className="text-destructive font-mono text-xs">{errMsg}</p> : null}

          {result ? (
            <div className="border-border space-y-2 rounded-md border p-3">
              <div className="flex items-center gap-3 font-mono">
                <span className="font-semibold">Status: {result.status_code ?? '—'}</span>
                <span className="text-muted-foreground">{result.duration_ms ?? 0}ms</span>
                <span className="text-muted-foreground">{result.resp_size} B</span>
              </div>
              <pre className="bg-muted/40 max-h-56 overflow-auto rounded p-2 font-mono text-[11px] whitespace-pre-wrap break-all">
                {result.resp_body || '（空响应）'}
              </pre>
            </div>
          ) : null}
        </div>

        <div className="flex items-center justify-end gap-2 border-t px-4 py-2.5">
          <Button size="sm" variant="outline" onClick={onClose}>
            关闭
          </Button>
          <Button size="sm" disabled={sending} onClick={() => void send()}>
            {sending ? '发送中…' : '发送请求'}
          </Button>
        </div>
      </div>
    </div>
  )
}
