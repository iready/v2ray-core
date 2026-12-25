import { useCallback, useEffect, useState } from 'react'
import {
  ArrowDown,
  ArrowRight,
  Loader2,
  Network,
  RefreshCw,
  Route,
  ShieldCheck,
  Waypoints,
} from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Separator } from '@/components/ui/separator'
import { FlowTracePanel } from '@/components/flow/flow-trace-panel'
import { cn } from '@/lib/utils'
import {
  apiErrorMessage,
  fetchTunTopology,
  type TunTopology,
} from '@/api/client'

const ROUTING_MODE_META: Record<
  TunTopology['routing_mode'],
  { label: string; desc: string; variant: 'success' | 'warning' | 'muted' }
> = {
  whitelist: {
    label: '白名单兜底模式',
    desc: '国内直连，其余全走代理',
    variant: 'success',
  },
  blacklist: {
    label: '黑名单模式',
    desc: '仅命中代理规则走代理，其余直连',
    variant: 'warning',
  },
  inactive: {
    label: '未激活',
    desc: 'TUN 或核心路由规则尚未生效',
    variant: 'muted',
  },
}

function FlowArrow() {
  return (
    <div
      className="text-muted-foreground/70 flex items-center justify-center py-0.5 lg:py-0"
      aria-hidden="true"
    >
      <ArrowRight className="hidden size-4 lg:block" />
      <ArrowDown className="size-4 lg:hidden" />
    </div>
  )
}

function MetaRow({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-2 text-xs">
      <span className="text-muted-foreground shrink-0">{label}</span>
      <span className="text-foreground min-w-0 break-all text-right">{value}</span>
    </div>
  )
}

export function TunTopologyCard({ refreshKey }: { refreshKey: number }) {
  const [topology, setTopology] = useState<TunTopology | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const loadTopology = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const data = await fetchTunTopology()
      setTopology(data)
    } catch (e) {
      setError(apiErrorMessage(e, '加载 TUN 拓扑信息失败'))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void loadTopology()
  }, [loadTopology, refreshKey])

  const modeMeta = topology ? ROUTING_MODE_META[topology.routing_mode] : null
  const isPreviewMode = !!topology && !topology.tun_enabled && !topology.tun_use

  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <Waypoints className="size-4" />
              流量路径与分流拓扑
            </CardTitle>
            <CardDescription>
              展示当前生效的绕行层、TUN/DNS 分工与核心路由模式，并支持实时试算任意域名或 IP 去向。
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            {isPreviewMode ? (
              <Badge variant="outline">TUN 未启用</Badge>
            ) : modeMeta ? (
              <Badge variant={modeMeta.variant}>{modeMeta.label}</Badge>
            ) : null}
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => void loadTopology()}
              disabled={loading}
              aria-label="刷新分流拓扑"
            >
              <RefreshCw className={cn('size-3.5', loading && 'animate-spin')} />
              刷新
            </Button>
          </div>
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {loading && !topology ? (
          <div className="text-muted-foreground flex items-center gap-2 py-4 text-xs">
            <Loader2 className="size-3.5 animate-spin" />
            正在读取当前拓扑…
          </div>
        ) : error && !topology ? (
          <div className="border-destructive/30 bg-destructive/10 text-destructive rounded-lg border px-3 py-2 text-xs">
            {error}
          </div>
        ) : topology ? (
          <div className="grid items-stretch gap-2 lg:grid-cols-[1fr_auto_1fr_auto_1fr]">
            {/* Stage 1: Physical Bypass */}
            <section
              aria-label="物理网卡直出（绕行层）"
              className="border-border bg-muted/25 flex flex-col gap-2.5 rounded-lg border p-3.5"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-sm font-medium">
                  <ShieldCheck className="text-muted-foreground size-4 shrink-0" />
                  <span>① 物理网卡直出</span>
                </div>
                <Badge variant="muted">绕行层</Badge>
              </div>

              <div className="space-y-1.5 pt-0.5">
                <MetaRow
                  label="物理网卡"
                  value={
                    <span className="font-mono">{topology.bind_interface || '自动 / 未绑定'}</span>
                  }
                />
                <MetaRow
                  label="局域网 / 回环"
                  value={
                    <span className="inline-flex flex-wrap justify-end gap-1">
                      <Badge variant={topology.bypass.lan ? 'secondary' : 'muted'}>
                        LAN {topology.bypass.lan ? '绕行' : '未绕行'}
                      </Badge>
                      <Badge variant={topology.bypass.loopback ? 'secondary' : 'muted'}>
                        回环 {topology.bypass.loopback ? '绕行' : '未绕行'}
                      </Badge>
                    </span>
                  }
                />
                <MetaRow
                  label="Rocket 控制面"
                  value={
                    topology.bypass.rocket_server ? (
                      <span className="font-mono">
                        {topology.bypass.rocket_hosts && topology.bypass.rocket_hosts.length > 0
                          ? topology.bypass.rocket_hosts.join('、')
                          : '已绕行'}
                      </span>
                    ) : (
                      <span className="text-muted-foreground">未开启</span>
                    )
                  }
                />
                <MetaRow
                  label="代理出站 IP"
                  value={
                    <span className="font-mono tabular-nums">
                      自动绕行 {topology.bypass.outbound_hosts_count} 个
                    </span>
                  }
                />
                <MetaRow
                  label="国内 DNS 主机"
                  value={
                    <span className="font-mono">
                      {topology.bypass.cn_dns_hosts && topology.bypass.cn_dns_hosts.length > 0
                        ? topology.bypass.cn_dns_hosts.join('、')
                        : '—'}
                    </span>
                  }
                />
                <MetaRow
                  label="额外绕行"
                  value={
                    topology.bypass.extra_hosts && topology.bypass.extra_hosts.length > 0 ? (
                      <span
                        className="font-mono tabular-nums"
                        title={topology.bypass.extra_hosts.join(', ')}
                      >
                        {topology.bypass.extra_hosts.length} 项
                      </span>
                    ) : (
                      <span className="text-muted-foreground">无</span>
                    )
                  }
                />
                <MetaRow
                  label="真实解析域名"
                  value={
                    <span className="font-mono tabular-nums">
                      {topology.bypass.true_resolve_domains_count} 个
                    </span>
                  }
                />
              </div>
            </section>

            <FlowArrow />

            {/* Stage 2: TUN & DNS */}
            <section
              aria-label="TUN 接管与 DNS 分工"
              className="border-border bg-muted/25 flex flex-col gap-2.5 rounded-lg border p-3.5"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-sm font-medium">
                  <Network className="text-muted-foreground size-4 shrink-0" />
                  <span>② TUN 接管与 DNS</span>
                </div>
                <Badge variant={topology.tun_enabled ? 'success' : 'muted'}>
                  {topology.tun_enabled ? '运行中' : '未运行'}
                </Badge>
              </div>

              <div className="space-y-1.5 pt-0.5">
                <MetaRow
                  label="TUN IPv4"
                  value={
                    <span className="font-mono tabular-nums">{topology.tun_ipv4 || '—'}</span>
                  }
                />
                <MetaRow
                  label="承载实例"
                  value={<span className="font-mono">{topology.owner_key || '—'}</span>}
                />
                <MetaRow
                  label="查询策略"
                  value={<span className="font-mono">{topology.dns.query_strategy || '—'}</span>}
                />
                <MetaRow
                  label="国内真实 DNS"
                  value={
                    <span className="font-mono">
                      {topology.dns.cn_resolvers.length > 0
                        ? topology.dns.cn_resolvers.join('、')
                        : '—'}
                    </span>
                  }
                />
                <MetaRow
                  label="FakeDNS 地址池"
                  value={
                    <span
                      className="font-mono tabular-nums"
                      title={
                        topology.dns.fakedns_sample?.length
                          ? `示例：${topology.dns.fakedns_sample.join(', ')}`
                          : undefined
                      }
                    >
                      {topology.dns.fakedns_pool || '—'}
                      <span className="text-muted-foreground ml-1">
                        ({topology.dns.fakedns_domains_count} 域名)
                      </span>
                    </span>
                  }
                />
                <MetaRow
                  label="境外 DNS"
                  value={
                    <span className="inline-flex flex-wrap items-center justify-end gap-1">
                      <span className="font-mono">{topology.dns.remote_resolver || '—'}</span>
                      {topology.dns.remote_via_proxy ? (
                        <Badge variant="success">经代理</Badge>
                      ) : null}
                    </span>
                  }
                />
              </div>
            </section>

            <FlowArrow />

            {/* Stage 3: Core Routing & Fallback */}
            <section
              aria-label="核心路由与兜底模式"
              className="border-border bg-muted/25 flex flex-col gap-2.5 rounded-lg border p-3.5"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-sm font-medium">
                  <Route className="text-muted-foreground size-4 shrink-0" />
                  <span>③ 核心路由与兜底</span>
                </div>
                {modeMeta ? (
                  <Badge variant={isPreviewMode ? 'outline' : modeMeta.variant}>
                    {isPreviewMode ? `开启后：${modeMeta.label}` : modeMeta.label}
                  </Badge>
                ) : null}
              </div>

              {modeMeta ? (
                <p className="text-muted-foreground bg-background/70 border-border/70 rounded-md border px-2.5 py-1.5 text-xs">
                  {isPreviewMode ? `当前未启用 TUN（预览）：${modeMeta.desc}` : modeMeta.desc}
                </p>
              ) : null}

              <div className="space-y-1.5">
                <MetaRow
                  label="主代理出口"
                  value={
                    <span className="font-mono">{topology.primary_proxy_outbound || '—'}</span>
                  }
                />
                <MetaRow
                  label="兜底出口"
                  value={
                    <span className="font-mono">{topology.catch_all_outbound || '—'}</span>
                  }
                />
                <MetaRow
                  label="代理规则"
                  value={
                    <span className="font-mono tabular-nums">
                      {topology.rules_summary.proxy_rule_count} 条
                      <span className="text-muted-foreground ml-1">
                        ({topology.rules_summary.proxy_domain_tokens} 域名项)
                      </span>
                    </span>
                  }
                />
                <MetaRow
                  label="直连规则"
                  value={
                    <span className="font-mono tabular-nums">
                      {topology.rules_summary.direct_rule_count} 条
                    </span>
                  }
                />
                <MetaRow
                  label="拦截 QUIC"
                  value={
                    <Badge variant={topology.rules_summary.block_quic ? 'warning' : 'muted'}>
                      {topology.rules_summary.block_quic ? '已启用 (UDP 443)' : '未启用'}
                    </Badge>
                  }
                />
              </div>
            </section>
          </div>
        ) : null}

        <Separator />

        <FlowTracePanel embedded preferTun refreshKey={refreshKey} />
      </CardContent>
    </Card>
  )
}
