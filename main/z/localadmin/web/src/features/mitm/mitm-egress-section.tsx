import { useEffect, useMemo, useState } from 'react'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  fetchMitmStatus,
  type MitmStatus,
  type OutboundSnapshot,
} from '@/api/client'
import { cn } from '@/lib/utils'

export function MitmEgressSection({
  enabled,
  setEnabled,
  outboundTags,
  setOutboundTags,
  hosts,
  setHosts,
  availableOutbounds,
}: {
  enabled: boolean
  setEnabled: (v: boolean) => void
  outboundTags: string[]
  setOutboundTags: (v: string[]) => void
  hosts: string[]
  setHosts: (v: string[]) => void
  availableOutbounds?: OutboundSnapshot[]
}) {
  const [mitmStatus, setMitmStatus] = useState<MitmStatus | null>(null)

  useEffect(() => {
    let cancelled = false
    const pull = async () => {
      try {
        const ms = await fetchMitmStatus()
        if (!cancelled) {
          setMitmStatus(ms)
        }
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

  const knownTags = useMemo(() => {
    const map = new Map<string, { tag: string; protocol: string; serverKey: string }>()
    for (const o of availableOutbounds || []) {
      const tag = (o.tag || '').trim()
      if (!tag || o.protocol === 'dns' || o.protocol === 'blackhole' || o.protocol === 'loopback') continue
      if (!map.has(tag.toLowerCase())) {
        map.set(tag.toLowerCase(), { tag, protocol: o.protocol, serverKey: o.server_key })
      }
    }
    return Array.from(map.values())
  }, [availableOutbounds])

  const selectedSet = useMemo(() => {
    return new Set(outboundTags.map((t) => t.trim().toLowerCase()).filter(Boolean))
  }, [outboundTags])

  const toggleTag = (tag: string) => {
    const lower = tag.toLowerCase()
    const next = selectedSet.has(lower)
      ? outboundTags.filter((x) => x.trim().toLowerCase() !== lower)
      : [...outboundTags, tag]
    setOutboundTags(next)
  }

  return (
    <div className="space-y-4">
      <p className="text-muted-foreground text-xs leading-relaxed">
        <strong>零端口模式</strong>：直接在指定 v2fly 出站（<code>tag</code>）分发边界拆包。无需配置代理端口，配合 TUN 或现有入站即可生效（HTTPS 仍需信任本机 <code>CA.cer</code>，非 HTTP TCP 协议会自动直通）。
      </p>

      {mitmStatus ? (
        <div className="border-border bg-muted/20 flex flex-wrap items-center gap-4 rounded-md border px-3 py-2 font-mono text-xs">
          <span>
            出口 Tap：
            <strong className={mitmStatus.running ? 'text-emerald-600 dark:text-emerald-400' : 'text-muted-foreground'}>
              {mitmStatus.running ? 'ACTIVE' : 'OFF'}
            </strong>
          </span>
          <span>已捕获连接：{mitmStatus.tapped_count ?? 0}</span>
          {(mitmStatus.outbound_tags || []).length > 0 ? (
            <span className="text-muted-foreground">生效 tag：{(mitmStatus.outbound_tags || []).join(', ')}</span>
          ) : null}
        </div>
      ) : null}

      <label className="flex cursor-pointer items-center gap-2">
        <input
          type="checkbox"
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
          className="size-4"
        />
        <span className="text-sm">开启按出口 Tag 透明抓包（白名单模式）</span>
      </label>

      {knownTags.length > 0 ? (
        <div className="space-y-1.5">
          <Label className="text-xs">快速勾选当前实例出站 Tag</Label>
          <div className="flex flex-wrap gap-1.5">
            {knownTags.map((o) => {
              const active = selectedSet.has(o.tag.toLowerCase())
              return (
                <button
                  key={`${o.serverKey}:${o.tag}`}
                  type="button"
                  onClick={() => toggleTag(o.tag)}
                  className={cn(
                    'rounded border px-2 py-1 font-mono text-xs transition-colors',
                    active
                      ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                      : 'border-border text-muted-foreground hover:text-foreground',
                  )}
                  title={`${o.serverKey} · ${o.protocol}`}
                >
                  {o.tag}
                  <span className="text-muted-foreground ml-1 text-[10px]">({o.protocol})</span>
                </button>
              )
            })}
          </div>
        </div>
      ) : null}

      <div className="space-y-1.5">
        <Label htmlFor="mitm-egress-tags">抓取的出站 Tag（逗号分隔，区分大小写无关）</Label>
        <Input
          id="mitm-egress-tags"
          value={outboundTags.join(', ')}
          onChange={(e) =>
            setOutboundTags(
              e.target.value
                .split(/[,，\n]/)
                .map((s) => s.trim())
                .filter(Boolean),
            )
          }
          placeholder="server183, sr_jiang"
          className="font-mono text-xs"
        />
      </div>

      <div className="space-y-1.5">
        <Label htmlFor="mitm-egress-hosts">可选域名收窄（逗号分隔，支持 *.domain；留空=抓该出口全部 HTTP/HTTPS）</Label>
        <Input
          id="mitm-egress-hosts"
          value={hosts.join(', ')}
          onChange={(e) =>
            setHosts(
              e.target.value
                .split(/[,，\n]/)
                .map((s) => s.trim())
                .filter(Boolean),
            )
          }
          placeholder="api.example.com, *.upstream.cn"
          className="font-mono text-xs"
        />
      </div>
    </div>
  )
}
