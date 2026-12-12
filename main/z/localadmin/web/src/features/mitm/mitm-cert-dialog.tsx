import { useEffect, useState } from 'react'
import { toast } from 'sonner'
import { Button, buttonVariants } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { cn } from '@/lib/utils'
import {
  apiErrorMessage,
  exportMitmCABase64,
  importMitmCA,
  installMitmCA,
  mitmCAAndroidURL,
  mitmCADownloadURL,
  mitmCAMobileConfigURL,
  mitmCAPEMDownloadURL,
  resetMitmCA,
  startMitmCAPortal,
  stopMitmCAPortal,
  uninstallMitmCA,
  type MitmCAInfoResponse,
  type MitmProfile,
} from '@/api/client'

type CertTab = 'system' | 'mobile' | 'runtime' | 'import'

export function MitmCertDialog({
  info,
  onInfoChange,
  onProfileChange,
  onRefreshInfo,
  onCopy,
  onClose,
}: {
  info: MitmCAInfoResponse | null
  onInfoChange: (next: MitmCAInfoResponse) => void
  onProfileChange: (next: MitmProfile) => void
  onRefreshInfo: () => Promise<void>
  onCopy: (text: string, label: string) => void
  onClose: () => void
}) {
  const [tab, setTab] = useState<CertTab>('system')
  const [busy, setBusy] = useState(false)
  const [selectedIP, setSelectedIP] = useState('')
  const [caBase64, setCaBase64] = useState('')
  const [caImportText, setCaImportText] = useState('')
  const [caImportPassword, setCaImportPassword] = useState('')

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  useEffect(() => {
    const urls = info?.portal?.urls || []
    if (urls.length > 0 && !urls.some((u) => u.ip === selectedIP)) {
      setSelectedIP(urls[0].ip)
    }
  }, [info?.portal?.urls, selectedIP])

  const status = info?.status
  const portal = info?.portal
  const guides = info?.guides
  const portalURLs = portal?.urls || []
  const currentPortalURL = portalURLs.find((u) => u.ip === selectedIP) || portalURLs[0]

  const handleInstall = async () => {
    setBusy(true)
    try {
      const next = await installMitmCA()
      onInfoChange(next)
      toast.success(next.status.installed ? '已安装并信任根 CA' : '已提交安装，请刷新检查信任状态')
    } catch (e) {
      toast.error(apiErrorMessage(e, '安装根证书失败'))
    } finally {
      setBusy(false)
    }
  }

  const handleUninstall = async () => {
    if (!window.confirm('确认从当前系统受信任根存储移除该抓包 CA？移除后 HTTPS 抓包将恢复未信任。')) {
      return
    }
    setBusy(true)
    try {
      const next = await uninstallMitmCA()
      onInfoChange(next)
      toast.success('已从受信任根存储卸载')
    } catch (e) {
      toast.error(apiErrorMessage(e, '卸载失败'))
    } finally {
      setBusy(false)
    }
  }

  const handleTogglePortal = async () => {
    setBusy(true)
    try {
      const nextPortal = portal?.running ? await stopMitmCAPortal() : await startMitmCAPortal()
      if (info) {
        onInfoChange({ ...info, portal: nextPortal })
      } else {
        await onRefreshInfo()
      }
      toast.success(nextPortal.running ? '已开启局域网扫码安装（10 分钟后自动关闭）' : '已关闭扫码安装门户')
    } catch (e) {
      toast.error(apiErrorMessage(e, '操作扫码门户失败'))
    } finally {
      setBusy(false)
    }
  }

  const handleExport = async (kind: 'cert' | 'bundle') => {
    setBusy(true)
    try {
      const content = await exportMitmCABase64(kind)
      setCaBase64(content)
      toast.success(kind === 'bundle' ? '已导出 CA Bundle（含私钥）' : '已导出公钥证书 Base64')
    } catch (e) {
      toast.error(apiErrorMessage(e, '导出失败'))
    } finally {
      setBusy(false)
    }
  }

  const handleImport = async () => {
    if (!caImportText.trim()) {
      toast.error('请粘贴 Base64 或 PEM')
      return
    }
    const looksPEM = caImportText.includes('-----BEGIN')
    if (!looksPEM && !caImportPassword.trim()) {
      toast.error('P12 Base64 需要填写导出时的密码')
      return
    }
    setBusy(true)
    try {
      const nextProfile = await importMitmCA(caImportText, caImportPassword)
      onProfileChange(nextProfile)
      setCaImportText('')
      setCaImportPassword('')
      await onRefreshInfo()
      toast.success('CA 已导入，请按需为本机或手机重新安装信任')
    } catch (e) {
      toast.error(apiErrorMessage(e, '导入失败'))
    } finally {
      setBusy(false)
    }
  }

  const handleReset = async () => {
    if (!window.confirm('将删除当前 CA 并重新生成内置 RSA CA，需重新给设备安装信任。继续？')) {
      return
    }
    setBusy(true)
    try {
      const nextProfile = await resetMitmCA()
      onProfileChange(nextProfile)
      setCaBase64('')
      await onRefreshInfo()
      toast.success('已重置为内置 RSA CA')
    } catch (e) {
      toast.error(apiErrorMessage(e, '重置失败'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="dialog" aria-modal="true">
      <button type="button" className="absolute inset-0 bg-black/50" aria-label="关闭" onClick={onClose} />
      <div className="bg-background border-border relative z-10 flex max-h-[min(90svh,44rem)] w-full max-w-2xl flex-col overflow-hidden rounded-lg border shadow-lg">
        <div className="flex items-start justify-between gap-3 border-b px-4 py-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-medium">CA 证书与设备信任</h2>
              <span
                className={cn(
                  'inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[11px]',
                  status?.installed
                    ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400'
                    : 'bg-amber-500/15 text-amber-700 dark:text-amber-400',
                )}
              >
                <span className={cn('size-1.5 rounded-full', status?.installed ? 'bg-emerald-500' : 'bg-amber-500')} />
                {status?.installed ? '本机已信任' : '本机未信任'}
              </span>
            </div>
            <p className="text-muted-foreground mt-0.5 text-xs">
              解密 HTTPS 需客户端信任此根 CA；支持本机一键安装、手机扫码与开发运行时环境变量。
            </p>
          </div>
          <Button size="sm" variant="outline" onClick={onClose}>
            关闭
          </Button>
        </div>

        <div className="border-border flex flex-wrap gap-1 border-b px-4 py-2">
          {(
            [
              ['system', '本机系统'],
              ['mobile', '手机扫码'],
              ['runtime', '开发运行时'],
              ['import', '导入与重置'],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={cn(
                'rounded-md border px-2.5 py-1 text-xs transition-colors',
                tab === id
                  ? 'border-foreground/30 bg-accent text-accent-foreground font-medium'
                  : 'border-border text-muted-foreground hover:text-foreground',
              )}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-4 py-3 text-xs">
          {tab === 'system' ? (
            <div className="space-y-4">
              <div className="border-border bg-muted/20 space-y-1.5 rounded-md border p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-medium">{status?.detail || '正在读取证书状态…'}</span>
                  <Button size="sm" variant="outline" disabled={busy} onClick={() => void onRefreshInfo()}>
                    刷新状态
                  </Button>
                </div>
                {status ? (
                  <dl className="text-muted-foreground grid grid-cols-[5.5rem_1fr] gap-x-2 gap-y-1 pt-1 font-mono text-[11px]">
                    <dt>Subject</dt>
                    <dd className="text-foreground break-all">{status.subject || '—'}</dd>
                    <dt>Store</dt>
                    <dd>{status.store || '—'}</dd>
                    <dt>SHA-1</dt>
                    <dd className="break-all">{status.sha1 || '—'}</dd>
                    <dt>Expires</dt>
                    <dd>{status.not_after || '—'}</dd>
                    <dt>Public PEM</dt>
                    <dd className="break-all">{status.pem_path || '—'}</dd>
                  </dl>
                ) : null}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {status?.can_auto_install ? (
                  <Button size="sm" disabled={busy} onClick={() => void handleInstall()}>
                    {busy ? '处理中…' : status.installed ? '重新安装到受信任根' : '一键安装到本机受信任根'}
                  </Button>
                ) : null}
                {status?.can_auto_install && status.installed ? (
                  <Button size="sm" variant="outline" disabled={busy} onClick={() => void handleUninstall()}>
                    卸载根证书
                  </Button>
                ) : null}
                <a
                  className={cn(buttonVariants({ variant: 'outline', size: 'sm' }))}
                  href={mitmCADownloadURL()}
                  download="rocket-mitm-ca.cer"
                >
                  下载 CA.cer
                </a>
                <a
                  className={cn(buttonVariants({ variant: 'outline', size: 'sm' }))}
                  href={mitmCAPEMDownloadURL()}
                  download="rocket-mitm-ca.pem"
                >
                  下载 CA.pem
                </a>
              </div>
              <p className="text-muted-foreground leading-relaxed">
                Windows 首次安装时会弹出「安全警告」系统框，点「是」即可；装入当前用户受信任根存储后，Chrome / Edge /
                系统代理与多数桌面客户端立即生效，Firefox 需在隐私与安全设置中启用允许导入系统证书。
              </p>
            </div>
          ) : null}

          {tab === 'mobile' ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-medium">局域网临时扫码安装门户（仅公钥，10 分钟后自动关闭）</div>
                  <div className="text-muted-foreground mt-0.5">
                    手机与本机连在同一局域网（Wi-Fi），直接扫码打开网页下载证书，不暴露抓包流量与管理接口。
                  </div>
                </div>
                <Button size="sm" variant={portal?.running ? 'outline' : 'default'} disabled={busy} onClick={() => void handleTogglePortal()}>
                  {portal?.running ? '关闭扫码门户' : '开启扫码门户'}
                </Button>
              </div>

              {portal?.running && currentPortalURL ? (
                <div className="border-border bg-muted/20 flex flex-col gap-4 rounded-md border p-3 sm:flex-row sm:items-start">
                  {currentPortalURL.qr_data_url ? (
                    <img
                      src={currentPortalURL.qr_data_url}
                      alt="扫码安装证书"
                      className="size-44 shrink-0 self-center rounded-md border bg-white p-1.5"
                    />
                  ) : null}
                  <div className="min-w-0 flex-1 space-y-2">
                    {portalURLs.length > 1 ? (
                      <div className="flex flex-wrap gap-1">
                        {portalURLs.map((u) => (
                          <button
                            key={u.ip}
                            type="button"
                            onClick={() => setSelectedIP(u.ip)}
                            className={cn(
                              'rounded border px-2 py-0.5 font-mono text-[11px]',
                              u.ip === currentPortalURL.ip
                                ? 'border-foreground/40 bg-accent text-accent-foreground'
                                : 'border-border text-muted-foreground hover:text-foreground',
                            )}
                          >
                            {u.interface} · {u.ip}
                          </button>
                        ))}
                      </div>
                    ) : null}
                    <div className="flex flex-wrap items-center gap-2">
                      <code className="bg-background rounded border px-2 py-1 font-mono text-[11px] break-all">
                        {currentPortalURL.url}
                      </code>
                      <Button size="sm" variant="outline" onClick={() => onCopy(currentPortalURL.url, '已复制安装地址')}>
                        复制链接
                      </Button>
                    </div>
                    <ol className="text-muted-foreground list-decimal space-y-1 pl-4 leading-relaxed">
                      <li>
                        <strong className="text-foreground">iOS / iPadOS</strong>：用自带 Safari 扫码下载 <code>.mobileconfig</code>，前往「设置 → 已下载描述文件」安装后，再到「设置 → 通用 → 关于本机 → 证书信任设置」打开完全信任。
                      </li>
                      <li>
                        <strong className="text-foreground">Android</strong>：在手机浏览器下载 <code>CA.cer</code> 后于「设置 → 安全 → 加密与凭据 → 安装 CA 证书」导入（若测试系统级 App，需使用下方 <code>{status?.android_hash}.0</code>）。
                      </li>
                    </ol>
                  </div>
                </div>
              ) : (
                <div className="border-border text-muted-foreground rounded-md border border-dashed p-4 text-center">
                  点击右上角「开启扫码门户」生成局域网二维码；关闭或超时后监听端口自动回收。
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2 border-t pt-3">
                <span className="text-muted-foreground">本机直接导出移动端格式：</span>
                <a
                  className={cn(buttonVariants({ variant: 'outline', size: 'sm' }))}
                  href={mitmCAMobileConfigURL()}
                  download="rocket-mitm-ca.mobileconfig"
                >
                  iOS 描述文件 (.mobileconfig)
                </a>
                <a
                  className={cn(buttonVariants({ variant: 'outline', size: 'sm' }))}
                  href={mitmCAAndroidURL()}
                  download={status?.android_hash ? `${status.android_hash}.0` : 'android-ca.0'}
                >
                  Android 系统证书 ({status?.android_hash || 'hash'}.0)
                </a>
              </div>
            </div>
          ) : null}

          {tab === 'runtime' ? (
            <div className="space-y-3">
              <p className="text-muted-foreground leading-relaxed">
                Node.js、Python <code>requests</code>、Go、<code>curl</code>、Java 等运行时不完全读取 Windows/macOS 系统证书库；指向下方的<strong className="text-foreground">纯公钥 PEM</strong>（不含私钥）即可生效。
              </p>
              {guides ? (
                <>
                  <GuideBlock label="PowerShell（当前终端会话）" text={guides.powershell} onCopy={() => onCopy(guides.powershell, '已复制 PowerShell 环境变量')} />
                  <GuideBlock label="Bash / Zsh（Git Bash / macOS / Linux）" text={guides.bash} onCopy={() => onCopy(guides.bash, '已复制 Bash 环境变量')} />
                  <GuideBlock label="Java keytool" text={guides.java} onCopy={() => onCopy(guides.java, '已复制 keytool 命令')} />
                  <GuideBlock label="Android / ADB 系统证书" text={guides.android} onCopy={() => onCopy(guides.android, '已复制 Android 指引')} />
                </>
              ) : null}
            </div>
          ) : null}

          {tab === 'import' ? (
            <div className="space-y-3">
              <p className="text-muted-foreground">
                多端（Windows / macOS / Linux）复用同一套 CA 时，可导出 Bundle Base64 到另一台设备导入。仅支持 <strong>RSA 根 CA</strong>（叶证书、EC 证书或异常有效期将被拒绝）。
              </p>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="outline" disabled={busy} onClick={() => void handleExport('cert')}>
                  导出公钥 Base64
                </Button>
                <Button size="sm" variant="outline" disabled={busy} onClick={() => void handleExport('bundle')}>
                  导出 Bundle Base64（含私钥）
                </Button>
                {caBase64 ? (
                  <Button size="sm" variant="outline" onClick={() => onCopy(caBase64, '已复制 Base64')}>
                    复制 Base64
                  </Button>
                ) : null}
              </div>
              {caBase64 ? (
                <textarea
                  className="border-border bg-muted/30 min-h-24 w-full rounded-md border p-2 font-mono text-xs"
                  readOnly
                  value={caBase64}
                />
              ) : null}
              <div className="space-y-1.5">
                <Label htmlFor="mitm-ca-import">导入内容（P12 Base64 / PEM Bundle）</Label>
                <textarea
                  id="mitm-ca-import"
                  className="border-border bg-background min-h-24 w-full rounded-md border p-2 font-mono text-xs"
                  placeholder="粘贴 P12 Base64 或含私钥与证书的 PEM Bundle"
                  value={caImportText}
                  onChange={(e) => setCaImportText(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="mitm-ca-pwd">P12 密码（PEM 可留空）</Label>
                <Input
                  id="mitm-ca-pwd"
                  type="password"
                  autoComplete="off"
                  placeholder="导出 P12 时填写的密码"
                  value={caImportPassword}
                  onChange={(e) => setCaImportPassword(e.target.value)}
                />
              </div>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" disabled={busy} onClick={() => void handleImport()}>
                  {busy ? '处理中…' : '导入 CA'}
                </Button>
                <Button size="sm" variant="outline" disabled={busy} onClick={() => void handleReset()}>
                  重置为内置 RSA CA
                </Button>
              </div>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  )
}

function GuideBlock({ label, text, onCopy }: { label: string; text: string; onCopy: () => void }) {
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between gap-2">
        <span className="text-muted-foreground font-mono text-[11px]">{label}</span>
        <button
          type="button"
          onClick={onCopy}
          className="border-border hover:bg-muted rounded border px-1.5 py-0.5 font-mono text-[11px]"
        >
          复制
        </button>
      </div>
      <pre className="bg-muted/40 overflow-x-auto rounded-md p-2 font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-all">
        {text}
      </pre>
    </div>
  )
}
