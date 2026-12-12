import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { type MitmRewriteAction, type MitmRewriteRule } from '@/api/client'

const ACTION_OPTIONS: { value: MitmRewriteAction; label: string }[] = [
  { value: 'mock', label: 'Mock 直接返回' },
  { value: 'block', label: 'Block 拦截' },
  { value: 'modify_response', label: '改响应 (Header/Body)' },
  { value: 'modify_request', label: '改请求 (Header/Body)' },
]

function newRewriteRule(seedHost: string): MitmRewriteRule {
  return {
    id: `rw_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
    enabled: true,
    note: '',
    method: '',
    host: seedHost,
    path: '',
    action: 'mock',
    status_code: 200,
    delay_ms: 0,
    set_headers: {},
    remove_headers: [],
    replace_body: '',
    find_text: '',
    replace_text: '',
  }
}

function headersToLines(h?: Record<string, string>): string {
  if (!h) return ''
  return Object.entries(h)
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n')
}

function linesToHeaders(text: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const raw of text.split('\n')) {
    const line = raw.trim()
    if (!line) continue
    const idx = line.indexOf(':')
    if (idx <= 0) continue
    const k = line.slice(0, idx).trim()
    const v = line.slice(idx + 1).trim()
    if (k) out[k] = v
  }
  return out
}

export function MitmRewriteSection({
  rules,
  setRules,
  seedHost,
}: {
  rules: MitmRewriteRule[]
  setRules: React.Dispatch<React.SetStateAction<MitmRewriteRule[]>>
  seedHost: string
}) {
  const patchRule = (index: number, patch: Partial<MitmRewriteRule>) => {
    setRules((prev) => prev.map((r, i) => (i === index ? { ...r, ...patch } : r)))
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-muted-foreground text-xs">
          按顺序匹配。Path 留空=全域名，<code>/api/*</code>=前缀，其余精确匹配。Host 支持 <code>*.domain.com</code>。
        </p>
        <Button size="sm" variant="outline" onClick={() => setRules((prev) => [...prev, newRewriteRule(seedHost)])}>
          新增规则
        </Button>
      </div>

      {rules.length === 0 ? (
        <p className="text-muted-foreground rounded-md border border-dashed p-6 text-center text-xs">
          暂无 Rewrite / Mock 规则，点击右上角「新增规则」。
        </p>
      ) : (
        <div className="space-y-3">
          {rules.map((r, idx) => (
            <div key={r.id || idx} className="border-border space-y-2.5 rounded-lg border p-3">
              <div className="flex flex-wrap items-center gap-2">
                <label className="flex cursor-pointer items-center gap-1.5 text-xs">
                  <input
                    type="checkbox"
                    checked={r.enabled}
                    onChange={(e) => patchRule(idx, { enabled: e.target.checked })}
                    className="size-4"
                  />
                  启用
                </label>
                <select
                  value={r.action}
                  onChange={(e) => {
                    const action = e.target.value as MitmRewriteAction
                    const patch: Partial<MitmRewriteRule> = { action }
                    if (action === 'block' && !r.status_code) patch.status_code = 403
                    if (action === 'mock' && !r.status_code) patch.status_code = 200
                    patchRule(idx, patch)
                  }}
                  className="border-border bg-background h-8 rounded-md border px-2 text-xs"
                >
                  {ACTION_OPTIONS.map((o) => (
                    <option key={o.value} value={o.value}>
                      {o.label}
                    </option>
                  ))}
                </select>
                <Input
                  value={r.note || ''}
                  onChange={(e) => patchRule(idx, { note: e.target.value })}
                  placeholder="规则备注（如 mock-订单）"
                  className="h-8 min-w-[10rem] flex-1 text-xs"
                />
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => setRules((prev) => prev.filter((_, i) => i !== idx))}
                >
                  删除
                </Button>
              </div>

              <div className="grid gap-2 sm:grid-cols-5">
                <div className="space-y-1">
                  <Label className="text-[11px]">Method</Label>
                  <Input
                    value={r.method || ''}
                    onChange={(e) => patchRule(idx, { method: e.target.value.toUpperCase() })}
                    placeholder="任意"
                    className="h-8 font-mono text-xs"
                  />
                </div>
                <div className="space-y-1 sm:col-span-2">
                  <Label className="text-[11px]">Host（含 *. 通配）</Label>
                  <Input
                    value={r.host || ''}
                    onChange={(e) => patchRule(idx, { host: e.target.value })}
                    placeholder="api.example.com"
                    className="h-8 font-mono text-xs"
                  />
                </div>
                <div className="space-y-1 sm:col-span-2">
                  <Label className="text-[11px]">Path</Label>
                  <Input
                    value={r.path || ''}
                    onChange={(e) => patchRule(idx, { path: e.target.value })}
                    placeholder="/v1/order/*"
                    className="h-8 font-mono text-xs"
                  />
                </div>
              </div>

              <div className="grid gap-2 sm:grid-cols-3">
                <div className="space-y-1">
                  <Label className="text-[11px]">状态码（0=不改）</Label>
                  <Input
                    type="number"
                    value={r.status_code ?? 0}
                    onChange={(e) => patchRule(idx, { status_code: parseInt(e.target.value, 10) || 0 })}
                    className="h-8 font-mono text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <Label className="text-[11px]">延迟 ms（0~30000）</Label>
                  <Input
                    type="number"
                    value={r.delay_ms ?? 0}
                    onChange={(e) => patchRule(idx, { delay_ms: parseInt(e.target.value, 10) || 0 })}
                    className="h-8 font-mono text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <Label className="text-[11px]">移除 Header（逗号分隔）</Label>
                  <Input
                    value={(r.remove_headers || []).join(', ')}
                    onChange={(e) =>
                      patchRule(idx, {
                        remove_headers: e.target.value
                          .split(/[,，\n]/)
                          .map((s) => s.trim())
                          .filter(Boolean),
                      })
                    }
                    placeholder="X-Secret, Cache-Control"
                    className="h-8 font-mono text-xs"
                  />
                </div>
              </div>

              <div className="grid gap-2 sm:grid-cols-2">
                <div className="space-y-1">
                  <Label className="text-[11px]">设置 Header（每行 Key: Value）</Label>
                  <textarea
                    value={headersToLines(r.set_headers)}
                    onChange={(e) => patchRule(idx, { set_headers: linesToHeaders(e.target.value) })}
                    placeholder={'Content-Type: application/json\nX-Env: qa'}
                    className="border-border bg-background min-h-16 w-full rounded-md border p-2 font-mono text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <Label className="text-[11px]">整体替换 Body（Mock 返回体 / 改包体）</Label>
                  <textarea
                    value={r.replace_body || ''}
                    onChange={(e) => patchRule(idx, { replace_body: e.target.value })}
                    placeholder='{"code":0,"msg":"mock ok"}'
                    className="border-border bg-background min-h-16 w-full rounded-md border p-2 font-mono text-xs"
                  />
                </div>
              </div>

              {r.action === 'modify_request' || r.action === 'modify_response' ? (
                <div className="grid gap-2 sm:grid-cols-2">
                  <div className="space-y-1">
                    <Label className="text-[11px]">文本查找（仅 ReplaceBody 为空时生效）</Label>
                    <Input
                      value={r.find_text || ''}
                      onChange={(e) => patchRule(idx, { find_text: e.target.value })}
                      placeholder='"vip":false'
                      className="h-8 font-mono text-xs"
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px]">替换为</Label>
                    <Input
                      value={r.replace_text || ''}
                      onChange={(e) => patchRule(idx, { replace_text: e.target.value })}
                      placeholder='"vip":true'
                      className="h-8 font-mono text-xs"
                    />
                  </div>
                </div>
              ) : null}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
