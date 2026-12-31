import { useCallback, useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Braces, CheckCircle2, ChevronDown, ChevronRight, Cloud, Code2, Plus, Shield, Trash2, XCircle } from 'lucide-react'
import { toast } from 'sonner'
import { DiagnoseSection } from '@/features/diagnose/diagnose-page'
import { LogSettingsSection } from '@/features/log/log-page'
import {
  apiErrorMessage,
  fetchConfig,
  fetchStatus,
  installAutostart,
  relaunchAutostart,
  saveConfig,
  uninstallAutostart,
  waitForElevatedReady,
  type AddressPreset,
  type AgentConfig,
  type StatusSnapshot,
} from '@/api/client'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Separator } from '@/components/ui/separator'
import { cn } from '@/lib/utils'

const emptyPreset = (): AddressPreset => ({ name: '', url: '' })

const SAMPLE_V2FLY_CONFIG = JSON.stringify(
  {
    log: { loglevel: 'warning' },
    inbounds: [
      {
        tag: 'socks-in',
        listen: '127.0.0.1',
        port: 10808,
        protocol: 'socks',
        settings: { udp: true },
      },
      {
        tag: 'http-in',
        listen: '127.0.0.1',
        port: 10809,
        protocol: 'http',
      },
    ],
    outbounds: [
      {
        tag: 'direct',
        protocol: 'freedom',
        settings: {},
      },
    ],
  },
  null,
  2,
)

function StatusBadge({ ok, okLabel, failLabel }: { ok: boolean; okLabel: string; failLabel: string }) {
  return <Badge variant={ok ? 'success' : 'destructive'}>{ok ? okLabel : failLabel}</Badge>
}

export default function SettingsPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const rawTab = searchParams.get('tab')
  const activeTab: 'connection' | 'log' | 'diagnose' =
    rawTab === 'log' || rawTab === 'diagnose' ? rawTab : 'connection'
  const [cfg, setCfg] = useState<AgentConfig | null>(null)
  const [runtime, setRuntime] = useState<StatusSnapshot | null>(null)
  const [saving, setSaving] = useState(false)
  const [autostartLoading, setAutostartLoading] = useState(false)
  const [showAdvanced, setShowAdvanced] = useState(false)

  const loadRuntime = useCallback(async () => {
    try {
      setRuntime(await fetchStatus())
    } catch (e) {
      console.error(e)
    }
  }, [])

  useEffect(() => {
    fetchConfig()
      .then((c) => setCfg({ ...c, mode: c.mode === 'local' ? 'local' : 'remote', local_config: c.local_config || '' }))
      .catch(console.error)
    void loadRuntime()
  }, [loadRuntime])

  const mode = cfg?.mode === 'local' ? 'local' : 'remote'
  const localRaw = cfg?.local_config || ''

  const jsonCheck = useMemo(() => {
    const trimmed = localRaw.trim()
    if (!trimmed) {
      return { state: 'empty' as const, error: '' }
    }
    try {
      const parsed: unknown = JSON.parse(trimmed)
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return { state: 'invalid' as const, error: '根节点必须是 JSON 对象 {...}' }
      }
      return { state: 'valid' as const, error: '' }
    } catch (e: unknown) {
      return {
        state: 'invalid' as const,
        error: e instanceof Error ? e.message : 'JSON 解析失败',
      }
    }
  }, [localRaw])

  if (!cfg) {
    return <p className="text-muted-foreground text-sm">加载中...</p>
  }

  const feat = runtime?.features ?? {}
  const showElevatedAuth = !!feat.elevated_auth
  const showLoginAutostart = !!feat.login_autostart

  const updatePreset = (index: number, field: keyof AddressPreset, value: string) => {
    const presets = [...cfg.presets]
    presets[index] = { ...presets[index], [field]: value }
    setCfg({ ...cfg, presets })
  }

  const addPreset = () => setCfg({ ...cfg, presets: [...cfg.presets, emptyPreset()] })

  const removePreset = (index: number) => {
    const presets = cfg.presets.filter((_, i) => i !== index)
    const active = cfg.active === cfg.presets[index]?.name ? '' : cfg.active
    setCfg({ ...cfg, presets, active })
  }

  const formatLocalJSON = () => {
    const trimmed = localRaw.trim()
    if (!trimmed) return
    try {
      const parsed: unknown = JSON.parse(trimmed)
      setCfg({ ...cfg, local_config: JSON.stringify(parsed, null, 2) })
    } catch (e: unknown) {
      toast.error(e instanceof Error ? `无法格式化: ${e.message}` : '无法格式化 JSON')
    }
  }

  const fillTemplate = () => {
    if (localRaw.trim() && !window.confirm('当前输入框已有内容，确认替换为示例模板？')) {
      return
    }
    setCfg({ ...cfg, local_config: SAMPLE_V2FLY_CONFIG })
  }

  const handleSave = async () => {
    if (mode === 'local' && jsonCheck.state === 'invalid') {
      toast.error(`JSON 语法错误: ${jsonCheck.error}`)
      return
    }
    setSaving(true)
    try {
      const saved = await saveConfig({ ...cfg, mode })
      setCfg({
        ...saved,
        mode: saved.mode === 'local' ? 'local' : 'remote',
        local_config: saved.local_config ?? cfg.local_config ?? '',
      })
      window.dispatchEvent(new CustomEvent('rocket-config-updated', { detail: { mode } }))
      await loadRuntime()
      toast.success(mode === 'local' ? '已保存并应用本地 v2fly 配置' : '远程连接配置已保存并应用')
    } catch (e: unknown) {
      toast.error(apiErrorMessage(e, '保存失败'))
    } finally {
      setSaving(false)
    }
  }

  async function handleInstallAutostart(): Promise<void> {
    setAutostartLoading(true)
    try {
      const r = await installAutostart()
      toast.success(r.message || '已开启自启')
      if (r.restarting) {
        const ok = await waitForElevatedReady(15000)
        await loadRuntime()
        if (ok) {
          toast.success('已切换为提权运行，TUN 现已可用')
        }
      } else {
        await loadRuntime()
      }
    } catch (e: unknown) {
      toast.error(apiErrorMessage(e, '开启失败'))
    } finally {
      setAutostartLoading(false)
    }
  }

  async function handleUninstallAutostart(): Promise<void> {
    setAutostartLoading(true)
    try {
      const r = await uninstallAutostart()
      toast.success(r.message || '已关闭自启')
      await loadRuntime()
    } catch (e: unknown) {
      toast.error(apiErrorMessage(e, '关闭失败'))
    } finally {
      setAutostartLoading(false)
    }
  }

  async function handleRelaunchAutostart(): Promise<void> {
    setAutostartLoading(true)
    try {
      const r = await relaunchAutostart()
      toast.success(r.message || '正在提权重启')
      if (!r.elevated) {
        const ok = await waitForElevatedReady(15000)
        await loadRuntime()
        if (ok) {
          toast.success('已切换为提权运行')
        } else {
          window.location.reload()
        }
      } else {
        await loadRuntime()
      }
    } catch (e: unknown) {
      toast.error(apiErrorMessage(e, '提权重启失败'))
    } finally {
      setAutostartLoading(false)
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="text-xl font-semibold tracking-tight">设置与排查</h1>
          <div className="bg-muted/70 border-border inline-flex rounded-lg border p-0.5">
            {(
              [
                { id: 'connection', label: '连接与自启' },
                { id: 'log', label: '运行日志' },
                { id: 'diagnose', label: '一键排查' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() =>
                  setSearchParams(tab.id === 'connection' ? {} : { tab: tab.id }, { replace: true })
                }
                className={cn(
                  'cursor-pointer rounded-md px-3 py-1 text-xs font-medium transition-colors',
                  activeTab === tab.id
                    ? 'bg-card text-foreground shadow-xs'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {activeTab === 'log' ? (
        <LogSettingsSection embedded />
      ) : activeTab === 'diagnose' ? (
        <DiagnoseSection embedded />
      ) : (
        <>
          {/* Mode Switcher */}
      <div className="grid gap-3 sm:grid-cols-2">
        <button
          type="button"
          onClick={() => setCfg({ ...cfg, mode: 'remote' })}
          className={cn(
            'flex items-start gap-3 rounded-xl border p-4 text-left transition-all',
            mode === 'remote'
              ? 'border-primary/60 bg-card ring-ring/30 shadow-sm ring-1'
              : 'border-border bg-card/40 text-muted-foreground hover:bg-card/80 hover:text-foreground',
          )}
        >
          <div
            className={cn(
              'mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-lg border',
              mode === 'remote' ? 'border-primary/30 bg-primary/10 text-foreground' : 'border-border bg-muted',
            )}
          >
            <Cloud className="size-4" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <span className="text-foreground text-sm font-medium">远程模式</span>
              {mode === 'remote' ? <Badge variant="success">当前</Badge> : null}
            </div>
            <p className="text-muted-foreground mt-1 text-xs leading-relaxed">
              连接 Rocket 服务端下发并热更新配置，支持域名录入和服务端多实例调度。
            </p>
          </div>
        </button>

        <button
          type="button"
          onClick={() => setCfg({ ...cfg, mode: 'local' })}
          className={cn(
            'flex items-start gap-3 rounded-xl border p-4 text-left transition-all',
            mode === 'local'
              ? 'border-primary/60 bg-card ring-ring/30 shadow-sm ring-1'
              : 'border-border bg-card/40 text-muted-foreground hover:bg-card/80 hover:text-foreground',
          )}
        >
          <div
            className={cn(
              'mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-lg border',
              mode === 'local' ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-500' : 'border-border bg-muted',
            )}
          >
            <Code2 className="size-4" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <span className="text-foreground text-sm font-medium">本地模式</span>
              {mode === 'local' ? <Badge variant="success">当前</Badge> : null}
            </div>
            <p className="text-muted-foreground mt-1 text-xs leading-relaxed">
              直接贴入标准 v2fly JSON 配置立即运行，无需连接远程控制面（TUN / 抓包照常可用）。
            </p>
          </div>
        </button>
      </div>

      {mode === 'local' ? (
        <Card>
          <CardHeader className="pb-3">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <CardTitle>本地 v2fly 配置（JSON）</CardTitle>
                <CardDescription>
                  支持完整标准 v2fly 配置对象（log / dns / inbounds / outbounds / routing / services）。保存后立即校验并热重载核心。
                </CardDescription>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {jsonCheck.state === 'valid' ? (
                  <Badge variant="success" className="gap-1">
                    <CheckCircle2 className="size-3" />
                    JSON 有效
                  </Badge>
                ) : jsonCheck.state === 'invalid' ? (
                  <Badge variant="destructive" className="gap-1">
                    <XCircle className="size-3" />
                    语法错误
                  </Badge>
                ) : (
                  <Badge variant="muted">未填写</Badge>
                )}
              </div>
            </div>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap gap-1.5">
                <Button type="button" size="sm" variant="outline" onClick={formatLocalJSON} disabled={!localRaw.trim()}>
                  <Braces className="size-3.5" />
                  格式化 JSON
                </Button>
                <Button type="button" size="sm" variant="outline" onClick={fillTemplate}>
                  填入示例模板
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  disabled={!localRaw}
                  onClick={() => setCfg({ ...cfg, local_config: '' })}
                >
                  清空
                </Button>
              </div>
              <span className="text-muted-foreground font-mono text-xs">{localRaw.length} 字符</span>
            </div>

            <textarea
              value={localRaw}
              onChange={(e) => setCfg({ ...cfg, local_config: e.target.value })}
              onKeyDown={(e) => {
                if (e.key === 'Tab') {
                  e.preventDefault()
                  const el = e.currentTarget
                  const start = el.selectionStart
                  const end = el.selectionEnd
                  const next = localRaw.slice(0, start) + '  ' + localRaw.slice(end)
                  setCfg({ ...cfg, local_config: next })
                  requestAnimationFrame(() => {
                    el.selectionStart = el.selectionEnd = start + 2
                  })
                }
              }}
              spellCheck={false}
              placeholder={'{\n  "inbounds": [...],\n  "outbounds": [{"tag": "direct", "protocol": "freedom"}]\n}'}
              className="border-input bg-muted/25 focus-visible:border-ring focus-visible:ring-ring/50 min-h-[24rem] w-full rounded-lg border p-3 font-mono text-xs leading-relaxed outline-none focus-visible:ring-2"
            />

            {jsonCheck.state === 'invalid' ? (
              <p className="text-destructive font-mono text-xs">{jsonCheck.error}</p>
            ) : null}

            <div className="flex items-center justify-between pt-1">
              <span className="text-muted-foreground text-xs">
                切换到远程模式不会丢失此处已保存的 JSON 草稿。
              </span>
              <Button onClick={() => void handleSave()} disabled={saving || jsonCheck.state === 'invalid'}>
                {saving ? '应用中…' : '保存并应用'}
              </Button>
            </div>
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardHeader>
            <CardTitle>Rocket 服务端连接</CardTitle>
            <CardDescription>可维护多个环境地址预设，并选择当前生效项</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="token">接入 Token</Label>
              <Input
                id="token"
                placeholder="粘贴接入 Token 后点击「保存并应用」即可连接"
                value={cfg.token}
                onChange={(e) => setCfg({ ...cfg, token: e.target.value })}
              />
            </div>

            <button
              type="button"
              onClick={() => setShowAdvanced((v) => !v)}
              className="text-muted-foreground hover:text-foreground inline-flex cursor-pointer items-center gap-1.5 text-xs font-medium"
            >
              {showAdvanced ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
              高级连接选项（服务器地址 / Sign / mTLS）
            </button>

            {showAdvanced && (
              <div className="border-border space-y-4 rounded-lg border p-3.5">
                <div className="space-y-2">
                  {cfg.presets.map((p, i) => (
                    <div key={i} className="flex flex-col gap-2 sm:flex-row sm:items-center">
                      <Input
                        placeholder="名称"
                        value={p.name}
                        onChange={(e) => updatePreset(i, 'name', e.target.value)}
                        className="sm:w-36"
                      />
                      <Input
                        placeholder="ws://host/rpc"
                        value={p.url}
                        onChange={(e) => updatePreset(i, 'url', e.target.value)}
                        className="flex-1 font-mono text-xs"
                      />
                      <Button type="button" variant="destructive" size="sm" onClick={() => removePreset(i)}>
                        <Trash2 />
                        删除
                      </Button>
                    </div>
                  ))}
                  <Button type="button" variant="outline" size="sm" onClick={addPreset}>
                    <Plus />
                    添加预设
                  </Button>
                </div>

                <Separator />

                <div className="grid gap-4 sm:grid-cols-2">
                  <div className="space-y-2">
                    <Label htmlFor="active">当前地址</Label>
                    <Select
                      id="active"
                      value={cfg.active}
                      onChange={(e) => setCfg({ ...cfg, active: e.target.value })}
                    >
                      <option value="">选择预设</option>
                      {cfg.presets
                        .filter((p) => p.name)
                        .map((p) => (
                          <option key={p.name} value={p.name}>
                            {p.name} ({p.url})
                          </option>
                        ))}
                    </Select>
                  </div>

                  <div className="space-y-2">
                    <Label htmlFor="sign">Sign（可选）</Label>
                    <Input
                      id="sign"
                      value={cfg.sign}
                      onChange={(e) => setCfg({ ...cfg, sign: e.target.value })}
                    />
                  </div>
                </div>

                <Separator />

                <div className="space-y-3">
                  <Label>mTLS（仅 wss）</Label>
                  <div className="flex flex-wrap gap-2">
                    {(['off', 'embed', 'file'] as const).map((tlsMode) => (
                      <Button
                        key={tlsMode}
                        type="button"
                        size="sm"
                        variant={cfg.tls.mode === tlsMode ? 'default' : 'outline'}
                        onClick={() => setCfg({ ...cfg, tls: { ...cfg.tls, mode: tlsMode } })}
                      >
                        {tlsMode === 'off' ? '关闭' : tlsMode === 'embed' ? '内嵌证书' : '文件'}
                      </Button>
                    ))}
                  </div>
                  {cfg.tls.mode === 'embed' && (
                    <p className="text-muted-foreground text-xs">
                      使用编译时打入二进制的根 CA 与 P12 客户端证书。
                    </p>
                  )}
                  {cfg.tls.mode === 'file' && (
                    <div className="grid gap-3 sm:grid-cols-2">
                      <Input
                        placeholder="CA 文件路径（默认 ~/Downloads/顶级证书.pem）"
                        value={cfg.tls.ca_file || ''}
                        onChange={(e) => setCfg({ ...cfg, tls: { ...cfg.tls, ca_file: e.target.value } })}
                      />
                      <Input
                        placeholder="客户端证书 PEM"
                        value={cfg.tls.cert_file || ''}
                        onChange={(e) => setCfg({ ...cfg, tls: { ...cfg.tls, cert_file: e.target.value } })}
                      />
                      <Input
                        placeholder="客户端私钥"
                        value={cfg.tls.key_file || ''}
                        onChange={(e) => setCfg({ ...cfg, tls: { ...cfg.tls, key_file: e.target.value } })}
                      />
                      <Input
                        placeholder="P12 文件路径（与 PEM 二选一）"
                        value={cfg.tls.p12_file || ''}
                        onChange={(e) => setCfg({ ...cfg, tls: { ...cfg.tls, p12_file: e.target.value } })}
                      />
                      <Input
                        type="password"
                        placeholder="P12 密码"
                        value={cfg.tls.p12_pass || ''}
                        onChange={(e) => setCfg({ ...cfg, tls: { ...cfg.tls, p12_pass: e.target.value } })}
                      />
                      <Input
                        placeholder="Server Name（可选）"
                        value={cfg.tls.server_name || ''}
                        onChange={(e) =>
                          setCfg({ ...cfg, tls: { ...cfg.tls, server_name: e.target.value } })
                        }
                      />
                    </div>
                  )}
                </div>
              </div>
            )}

            <div className="flex justify-end pt-1">
              <Button onClick={() => void handleSave()} disabled={saving}>
                {saving ? '应用中…' : '保存并应用'}
              </Button>
            </div>
          </CardContent>
        </Card>
      )}

      {(showElevatedAuth || showLoginAutostart) && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Shield className="size-4" />
              {showElevatedAuth ? '权限与自启' : '登录自启'}
            </CardTitle>
            <CardDescription>
              {showElevatedAuth
                ? '开 TUN 需提权运行；可注册提权自启或立即提权重启'
                : '注册自启服务，登录后自动拉起 rocket'}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              {showElevatedAuth ? (
                <StatusBadge ok={!!runtime?.elevated} okLabel="已提权" failLabel="未提权" />
              ) : null}
              <StatusBadge
                ok={!!runtime?.autostart_installed}
                okLabel={showElevatedAuth ? '提权自启已开' : '登录自启已开'}
                failLabel={showElevatedAuth ? '提权自启未开' : '登录自启未开'}
              />
            </div>
            <div className="flex flex-wrap gap-2">
              {!runtime?.autostart_installed ? (
                <Button size="sm" onClick={() => void handleInstallAutostart()} disabled={autostartLoading}>
                  {showElevatedAuth ? '开启提权自启' : '开启登录自启'}
                </Button>
              ) : (
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => void handleUninstallAutostart()}
                  disabled={autostartLoading}
                >
                  {showElevatedAuth ? '关闭提权自启' : '关闭登录自启'}
                </Button>
              )}
              {showElevatedAuth && !runtime?.elevated ? (
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => void handleRelaunchAutostart()}
                  disabled={autostartLoading || !runtime?.autostart_installed}
                >
                  立即提权重启
                </Button>
              ) : null}
            </div>
          </CardContent>
        </Card>
      )}
        </>
      )}
    </div>
  )
}
