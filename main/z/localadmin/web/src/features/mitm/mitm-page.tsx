import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  ArrowRightLeft,
  Copy,
  FileCode2,
  FileText,
  Filter,
  Globe,
  Link2,
  MoreHorizontal,
  Pin,
  ShieldCheck,
  ShieldOff,
  Terminal,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { cn } from '@/lib/utils'
import { ContextMenu, type ContextMenuEntry } from './context-menu'
import {
  formatFullFlow,
  formatHeaders,
  parentWildcardPath,
  parseFlowToMapSeed,
  pathnameOf,
  prettyMaybe,
  toCurl,
  toFetch,
} from './flow-actions'
import {
  addMitmIgnoreHost,
  apiErrorMessage,
  clearMitmFlows,
  fetchMitmCAInfo,
  fetchMitmFlow,
  fetchMitmProfile,
  fetchStatus,
  getMitmFlowCurl,
  listMitmFlows,
  mitmFlowBodyDownloadURL,
  mitmFlowsExportHarURL,
  parseMitmHostCert,
  saveMitmProfile,
  type MitmCAInfoResponse,
  type MitmFlowDetail,
  type MitmFlowSummary,
  type MitmHostCertRule,
  type MitmMapRemoteRule,
  type MitmProfile,
  type MitmReportConfig,
  type MitmRewriteRule,
  type OutboundSnapshot,
} from '@/api/client'
import { MitmCertDialog } from './mitm-cert-dialog'
import { MitmEgressSection } from './mitm-egress-section'
import { MitmRewriteSection } from './mitm-rewrite-section'
import { MitmReportSection } from './mitm-report-section'
import { MitmReplayDialog } from './mitm-replay-dialog'

type DetailPane = 'resp' | 'req' | 'headers'
type NoiseMode = 'all' | 'api' | 'errors'
type ToolDialog = 'egress' | 'map' | 'rewrite' | 'hostcert' | 'report' | 'settings' | 'cert' | null
type MenuState =
  | { kind: 'flow'; x: number; y: number; flow: MitmFlowSummary }
  | { kind: 'host'; x: number; y: number; host: string; pinned: boolean }
  | null

const VISITED_KEY = 'rocket-mitm-visited-hosts'
const PINNED_KEY = 'rocket-mitm-pinned-hosts'
const PREFS_KEY = 'rocket-mitm-prefs'
const MAX_VISITED = 100

type VisitedHost = { host: string; hits: number; lastAt: number }
type MitmPrefs = { hideOptions: boolean; hideStatic: boolean; onlyMatched: boolean; noise: NoiseMode }

const DEFAULT_PREFS: MitmPrefs = { hideOptions: true, hideStatic: true, onlyMatched: false, noise: 'all' }

const STATIC_RE =
  /\.(js|css|map|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|mp4|webm|m3u8|mp3)(\?|$)/i

export default function MitmPage() {
  const [profile, setProfile] = useState<MitmProfile | null>(null)
  const [enabled, setEnabled] = useState(false)
  const [outboundTags, setOutboundTags] = useState<string[]>([])
  const [tapHosts, setTapHosts] = useState<string[]>([])
  const [sslMode, setSslMode] = useState<'exclude' | 'include'>('exclude')
  const [includeHosts, setIncludeHosts] = useState('')
  const [ignoreHosts, setIgnoreHosts] = useState('localhost, 127.0.0.1, ::1')
  const [mediaBypass, setMediaBypass] = useState(false)
  const [sslInsecure, setSslInsecure] = useState(false)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [toggling, setToggling] = useState(false)
  const [flows, setFlows] = useState<MitmFlowSummary[]>([])
  const [selectedID, setSelectedID] = useState<string | null>(null)
  const [detail, setDetail] = useState<MitmFlowDetail | null>(null)
  const [loadingFull, setLoadingFull] = useState(false)
  const [composeMode, setComposeMode] = useState<'detail' | 'blank' | null>(null)
  const [live, setLive] = useState(true)
  const [visitedHosts, setVisitedHosts] = useState<VisitedHost[]>(() => loadVisited())
  const [pinnedHosts, setPinnedHosts] = useState<string[]>(() => loadPinned())
  const [hostFilter, setHostFilter] = useState<string | null>(null)
  const [query, setQuery] = useState('')
  const [debouncedQuery, setDebouncedQuery] = useState('')
  const [prefs, setPrefs] = useState<MitmPrefs>(() => loadPrefs())
  const [detailPane, setDetailPane] = useState<DetailPane>('resp')
  const [caInfo, setCaInfo] = useState<MitmCAInfoResponse | null>(null)
  const [mapRules, setMapRules] = useState<MitmMapRemoteRule[]>([])
  const [rewriteRules, setRewriteRules] = useState<MitmRewriteRule[]>([])
  const [hostCerts, setHostCerts] = useState<MitmHostCertRule[]>([])
  const [reportConfig, setReportConfig] = useState<MitmReportConfig>({ enabled: false, hosts: [] })
  const [outbounds, setOutbounds] = useState<OutboundSnapshot[]>([])
  const [tool, setTool] = useState<ToolDialog>(null)
  const [mapSeed, setMapSeed] = useState<Partial<MitmMapRemoteRule> | null>(null)
  const [hostCertSeed, setHostCertSeed] = useState<string>('')
  const [menu, setMenu] = useState<MenuState>(null)

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedQuery(query.trim()), 250)
    return () => window.clearTimeout(t)
  }, [query])

  const hostCounts = useMemo(() => {
    const m = new Map<string, number>()
    for (const f of flows) m.set(f.host, (m.get(f.host) || 0) + 1)
    return m
  }, [flows])

  const filteredFlows = useMemo(() => {
    const q = query.trim().toLowerCase()
    const serverFiltered = debouncedQuery !== '' && q === debouncedQuery.toLowerCase()
    return flows.filter((f) => {
      if (hostFilter && f.host !== hostFilter) return false
      if (prefs.hideOptions && f.method === 'OPTIONS') return false
      if (prefs.hideStatic && isStaticAsset(f)) return false
      if (prefs.onlyMatched && !(f.matched_rules && f.matched_rules.length > 0)) return false
      if (prefs.noise === 'errors' && !(f.status_code && f.status_code >= 400) && !f.error) return false
      if (prefs.noise === 'api' && !looksLikeAPI(f)) return false
      if (!q || serverFiltered) return true
      return (
        f.host.toLowerCase().includes(q) ||
        f.url.toLowerCase().includes(q) ||
        f.method.toLowerCase().includes(q) ||
        (f.outbound_tag || '').toLowerCase().includes(q) ||
        String(f.status_code || '').includes(q) ||
        (f.error || '').toLowerCase().includes(q)
      )
    })
  }, [flows, hostFilter, query, debouncedQuery, prefs])

  const hostRail = useMemo(() => {
    const pinned = pinnedHosts.map((host) => ({
      host,
      pinned: true,
      hits: visitedHosts.find((v) => v.host === host)?.hits || 0,
      live: hostCounts.get(host) || 0,
      lastAt: visitedHosts.find((v) => v.host === host)?.lastAt || 0,
    }))
    const pinnedSet = new Set(pinnedHosts)
    const rest = visitedHosts
      .filter((v) => !pinnedSet.has(v.host))
      .map((v) => ({
        host: v.host,
        pinned: false,
        hits: v.hits,
        live: hostCounts.get(v.host) || 0,
        lastAt: v.lastAt,
      }))
    return [...pinned, ...rest]
  }, [pinnedHosts, visitedHosts, hostCounts])

  const applyLocal = (p: MitmProfile) => {
    setProfile(p)
    setEnabled(!!p.enabled)
    setOutboundTags(Array.isArray(p.outbound_tags) ? p.outbound_tags : [])
    setTapHosts(Array.isArray(p.hosts) ? p.hosts : [])
    setSslMode(p.ssl_mode === 'include' ? 'include' : 'exclude')
    setIncludeHosts((p.include_hosts || []).join(', '))
    setIgnoreHosts(stripMediaHosts((p.ignore_hosts || []).join(', ')))
    setMediaBypass(!!p.media_bypass)
    setSslInsecure(!!p.ssl_insecure)
    setMapRules(Array.isArray(p.map_remote) ? p.map_remote : [])
    setRewriteRules(Array.isArray(p.rewrite_rules) ? p.rewrite_rules : [])
    setHostCerts(Array.isArray(p.host_certs) ? p.host_certs : [])
    setReportConfig(p.report || { enabled: false, hosts: [] })
    if (Array.isArray(p.available_outbounds) && p.available_outbounds.length > 0) {
      setOutbounds(p.available_outbounds)
    }
  }

  const refreshCAInfo = useCallback(async () => {
    try {
      setCaInfo(await fetchMitmCAInfo())
    } catch {
      /* ignore */
    }
  }, [])

  const loadProfile = useCallback(async () => {
    setLoading(true)
    try {
      const [p, st, ca] = await Promise.all([
        fetchMitmProfile(),
        fetchStatus().catch(() => null),
        fetchMitmCAInfo().catch(() => null),
      ])
      applyLocal(p)
      if (!Array.isArray(p.available_outbounds) && st && Array.isArray(st.outbounds)) {
        setOutbounds(st.outbounds)
      }
      if (ca) {
        setCaInfo(ca)
      }
    } catch (e) {
      toast.error(apiErrorMessage(e, '加载抓包配置失败'))
    } finally {
      setLoading(false)
    }
  }, [])

  const flowsSigRef = useRef('')

  const loadFlows = useCallback(async () => {
    try {
      const res = await listMitmFlows({
        q: debouncedQuery || undefined,
        limit: 1000,
      })
      const next = res.flows
      const sig = flowsSignature(next)
      if (sig === flowsSigRef.current) return
      flowsSigRef.current = sig
      setFlows(next)
    } catch {
      /* ignore */
    }
  }, [debouncedQuery])

  useEffect(() => {
    void loadProfile()
  }, [loadProfile])

  useEffect(() => {
    void loadFlows()
    if (!live) return
    const t = window.setInterval(() => void loadFlows(), 1000)
    return () => window.clearInterval(t)
  }, [live, loadFlows])

  useEffect(() => {
    if (!selectedID) {
      setDetail(null)
      return
    }
    let cancelled = false
    void (async () => {
      try {
        const d = await fetchMitmFlow(selectedID)
        if (!cancelled) setDetail(d)
      } catch (e) {
        if (!cancelled) toast.error(apiErrorMessage(e, '加载详情失败'))
      }
    })()
    return () => {
      cancelled = true
    }
  }, [selectedID])

  useEffect(() => {
    savePrefs(prefs)
  }, [prefs])

  const availableEgressTags = useMemo(() => {
    const map = new Map<string, { tag: string; protocol?: string }>()
    for (const o of outbounds) {
      const t = (o.tag || '').trim()
      if (!t || o.protocol === 'dns' || o.protocol === 'blackhole') continue
      if (!map.has(t.toLowerCase())) {
        map.set(t.toLowerCase(), { tag: t, protocol: o.protocol })
      }
    }
    for (const raw of outboundTags) {
      const t = raw.trim()
      if (!t) continue
      if (!map.has(t.toLowerCase())) {
        map.set(t.toLowerCase(), { tag: t })
      }
    }
    return Array.from(map.values())
  }, [outbounds, outboundTags])

  const buildPayload = (): MitmProfile => ({
    enabled,
    outbound_tags: outboundTags,
    hosts: tapHosts,
    ssl_insecure: sslInsecure,
    ssl_mode: sslMode,
    include_hosts: includeHosts
      .split(/[,，\n]/)
      .map((s) => s.trim())
      .filter(Boolean),
    ignore_hosts: ignoreHosts
      .split(/[,，\n]/)
      .map((s) => s.trim())
      .filter(Boolean),
    media_bypass: mediaBypass,
    map_remote: mapRules,
    rewrite_rules: rewriteRules,
    host_certs: hostCerts,
    report: reportConfig,
  })

  const rememberHost = (host: string) => {
    const h = host.trim()
    if (!h) return
    setVisitedHosts((prev) => {
      const next = touchVisited(prev, h)
      saveVisited(next)
      return next
    })
  }

  const selectFlow = useCallback((f: MitmFlowSummary) => {
    setSelectedID(f.id)
    rememberHost(f.host)
  }, [])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (tool || menu) return
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return
      const tag = (e.target as HTMLElement | null)?.tagName
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return
      if (filteredFlows.length === 0) return
      e.preventDefault()
      const idx = filteredFlows.findIndex((f) => f.id === selectedID)
      const nextIdx =
        e.key === 'ArrowDown'
          ? idx < 0
            ? 0
            : Math.min(filteredFlows.length - 1, idx + 1)
          : idx < 0
            ? filteredFlows.length - 1
            : Math.max(0, idx - 1)
      const next = filteredFlows[nextIdx]
      if (next) selectFlow(next)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [filteredFlows, selectedID, selectFlow, tool, menu])

  const copyText = async (text: string, okMsg: string) => {
    try {
      await navigator.clipboard.writeText(text)
      toast.success(okMsg)
    } catch {
      toast.error('复制失败')
    }
  }

  const copyCurl = async (id: string, shell: 'bash' | 'powershell') => {
    try {
      const cmd = await getMitmFlowCurl(id, shell)
      await copyText(cmd, shell === 'powershell' ? '已复制 PowerShell cURL' : '已复制 Bash cURL')
    } catch (e) {
      toast.error(apiErrorMessage(e, '生成 cURL 失败'))
    }
  }

  const loadFullDetail = async (id: string) => {
    setLoadingFull(true)
    try {
      const full = await fetchMitmFlow(id, true)
      setDetail(full)
      toast.success('已加载完整 Body')
    } catch (e) {
      toast.error(apiErrorMessage(e, '加载完整 Body 失败'))
    } finally {
      setLoadingFull(false)
    }
  }

  const ensureFlowDetail = async (f: MitmFlowSummary): Promise<MitmFlowDetail | null> => {
    if (detail && detail.id === f.id) return detail
    try {
      return await fetchMitmFlow(f.id)
    } catch (e) {
      toast.error(apiErrorMessage(e, '加载流量详情失败'))
      return null
    }
  }

  const openMapRemoteFromFlow = (f: MitmFlowSummary, wholeHost = false) => {
    setMapSeed(parseFlowToMapSeed(f.url, f.host, wholeHost))
    setTool('map')
  }

  const openMapRemoteFromHost = (host: string) => {
    setMapSeed({ from_host: host })
    setTool('map')
  }

  const openHostCertFor = (host: string) => {
    setHostCertSeed(host)
    setTool('hostcert')
  }

  const saveMapRulesNow = async (nextRules: MitmMapRemoteRule[], okMsg = 'Map Remote 已保存并生效') => {
    if (!profile) return
    setMapRules(nextRules)
    setSaving(true)
    try {
      applyLocal(await saveMitmProfile({ ...buildPayload(), map_remote: nextRules }))
      toast.success(okMsg)
    } catch (e) {
      toast.error(apiErrorMessage(e, '保存 Map Remote 失败'))
    } finally {
      setSaving(false)
    }
  }

  const addIgnoreHost = async (host: string) => {
    const h = host.trim()
    if (!h) return
    setSaving(true)
    try {
      applyLocal(await addMitmIgnoreHost(h))
      toast.success(`已将 ${h} 加入不解密列表（后续直通 TLS 隧道）`)
    } catch (e) {
      toast.error(apiErrorMessage(e, '加入透传失败'))
    } finally {
      setSaving(false)
    }
  }

  const handleSave = async () => {
    if (!profile) return
    setSaving(true)
    try {
      applyLocal(await saveMitmProfile(buildPayload()))
      toast.success('已保存并应用')
    } catch (e) {
      toast.error(apiErrorMessage(e, '保存失败'))
    } finally {
      setSaving(false)
    }
  }

  const handleToggleEgress = async () => {
    if (!profile) return
    const curTags = outboundTags.map((s) => s.trim()).filter(Boolean)
    const active = enabled && curTags.length > 0
    if (!active && curTags.length === 0) {
      setTool('egress')
      toast.info('请先选择要抓取的出口 Tag')
      return
    }
    const nextEnabled = !active
    setToggling(true)
    setEnabled(nextEnabled)
    try {
      applyLocal(await saveMitmProfile({ ...buildPayload(), enabled: nextEnabled }))
      toast.success(nextEnabled ? `已启用出口抓包（${curTags.join(', ')}）` : '已关闭出口抓包')
      await loadFlows()
    } catch (e) {
      setEnabled(enabled)
      toast.error(apiErrorMessage(e, '切换出口抓包失败'))
    } finally {
      setToggling(false)
    }
  }

  const toggleEgressTagInline = async (tag: string) => {
    if (!profile) return
    const lower = tag.toLowerCase()
    const exists = outboundTags.some((x) => x.trim().toLowerCase() === lower)
    const nextTags = exists ? outboundTags.filter((x) => x.trim().toLowerCase() !== lower) : [...outboundTags, tag]
    const nextEnabled = nextTags.length > 0
    setOutboundTags(nextTags)
    setEnabled(nextEnabled)
    try {
      applyLocal(await saveMitmProfile({ ...buildPayload(), enabled: nextEnabled, outbound_tags: nextTags }))
      toast.success(nextEnabled ? `出口抓包：${nextTags.join(', ')}` : '已清空出口 Tag（抓包已关闭）')
      await loadFlows()
    } catch (e) {
      setOutboundTags(outboundTags)
      setEnabled(enabled)
      toast.error(apiErrorMessage(e, '切换出口 Tag 失败'))
    }
  }

  const toggleMediaBypass = async () => {
    const next = !mediaBypass
    setMediaBypass(next)
    try {
      applyLocal(
        await saveMitmProfile({
          ...buildPayload(),
          media_bypass: next,
          ignore_hosts: stripMediaHosts(ignoreHosts)
            .split(/[,，\n]/)
            .map((s) => s.trim())
            .filter(Boolean),
        }),
      )
      toast.success(next ? '媒体绕行已开（图片/视频 CDN 不解密）' : '媒体绕行已关')
    } catch (e) {
      setMediaBypass(!next)
      toast.error(apiErrorMessage(e, '切换失败'))
    }
  }

  const handleClear = async () => {
    try {
      await clearMitmFlows()
      setSelectedID(null)
      setDetail(null)
      await loadFlows()
    } catch (e) {
      toast.error(apiErrorMessage(e, '清空失败'))
    }
  }

  const togglePin = (host: string) => {
    setPinnedHosts((prev) => {
      const next = prev.includes(host) ? prev.filter((h) => h !== host) : [host, ...prev]
      savePinned(next)
      return next
    })
  }

  const clearVisitedHosts = () => {
    setVisitedHosts([])
    saveVisited([])
    setHostFilter(null)
  }

  const buildContextMenuEntries = (m: NonNullable<MenuState>): ContextMenuEntry[] => {
    if (m.kind === 'host') {
      const focused = hostFilter === m.host
      return [
        { type: 'label', text: m.host },
        {
          type: 'item',
          label: focused ? '取消 Focus（显示全部）' : '只看该 Host（Focus）',
          icon: <Filter className="size-3.5" />,
          onSelect: () => setHostFilter(focused ? null : m.host),
        },
        {
          type: 'item',
          label: m.pinned ? '取消置顶' : '置顶该 Host',
          icon: <Pin className="size-3.5" />,
          onSelect: () => togglePin(m.host),
        },
        { type: 'separator' },
        {
          type: 'item',
          label: '复制 Host',
          icon: <Copy className="size-3.5" />,
          onSelect: () => void copyText(m.host, '已复制 Host'),
        },
        { type: 'separator' },
        {
          type: 'item',
          label: 'Map Remote（整站）…',
          icon: <ArrowRightLeft className="size-3.5" />,
          onSelect: () => openMapRemoteFromHost(m.host),
        },
        {
          type: 'item',
          label: '配置域名证书…',
          icon: <ShieldCheck className="size-3.5" />,
          onSelect: () => openHostCertFor(m.host),
        },
        {
          type: 'item',
          label: '忽略该域名（不解密）',
          icon: <ShieldOff className="size-3.5" />,
          onSelect: () => void addIgnoreHost(m.host),
        },
      ]
    }

    const f = m.flow
    const pinned = pinnedHosts.includes(f.host)
    const focused = hostFilter === f.host
    const path = pathnameOf(f.url)
    return [
      { type: 'label', text: `${f.method} ${shortHost(f.host)}` },
      {
        type: 'item',
        label: '复制 URL',
        icon: <Link2 className="size-3.5" />,
        onSelect: () => void copyText(f.url, '已复制 URL'),
      },
      {
        type: 'item',
        label: '复制 cURL',
        icon: <Terminal className="size-3.5" />,
        onSelect: () => {
          void ensureFlowDetail(f).then((d) => {
            if (d) void copyText(toCurl(d), '已复制 cURL')
          })
        },
      },
      {
        type: 'item',
        label: '复制 fetch',
        icon: <FileCode2 className="size-3.5" />,
        onSelect: () => {
          void ensureFlowDetail(f).then((d) => {
            if (d) void copyText(toFetch(d), '已复制 fetch')
          })
        },
      },
      {
        type: 'item',
        label: '复制响应 Body',
        icon: <Copy className="size-3.5" />,
        onSelect: () => {
          void ensureFlowDetail(f).then((d) => {
            if (!d) return
            if (!d.resp_body) {
              toast.info('响应 Body 为空')
              return
            }
            void copyText(prettyMaybe(d.resp_body), '已复制响应 Body')
          })
        },
      },
      {
        type: 'item',
        label: '复制请求 Body',
        icon: <Copy className="size-3.5" />,
        onSelect: () => {
          void ensureFlowDetail(f).then((d) => {
            if (!d) return
            if (!d.req_body) {
              toast.info('请求 Body 为空')
              return
            }
            void copyText(prettyMaybe(d.req_body), '已复制请求 Body')
          })
        },
      },
      {
        type: 'item',
        label: '复制完整报文（请求+响应）',
        icon: <FileText className="size-3.5" />,
        onSelect: () => {
          void ensureFlowDetail(f).then((d) => {
            if (d) void copyText(formatFullFlow(d), '已复制完整报文')
          })
        },
      },
      {
        type: 'item',
        label: '复制 Host',
        icon: <Globe className="size-3.5" />,
        onSelect: () => void copyText(f.host, '已复制 Host'),
      },
      { type: 'separator' },
      {
        type: 'item',
        label: 'Map Remote（当前接口）…',
        hint: '路径',
        icon: <ArrowRightLeft className="size-3.5" />,
        onSelect: () => openMapRemoteFromFlow(f, false),
      },
      {
        type: 'item',
        label: 'Map Remote（整个 Host）…',
        hint: '整站',
        icon: <ArrowRightLeft className="size-3.5" />,
        onSelect: () => openMapRemoteFromFlow(f, true),
      },
      {
        type: 'item',
        label: '配置域名证书…',
        icon: <ShieldCheck className="size-3.5" />,
        onSelect: () => openHostCertFor(f.host),
      },
      {
        type: 'item',
        label: '忽略该域名（不解密）',
        icon: <ShieldOff className="size-3.5" />,
        onSelect: () => void addIgnoreHost(f.host),
      },
      { type: 'separator' },
      {
        type: 'item',
        label: focused ? '取消 Focus（显示全部）' : '只看该 Host（Focus）',
        icon: <Filter className="size-3.5" />,
        onSelect: () => {
          setHostFilter(focused ? null : f.host)
          rememberHost(f.host)
        },
      },
      {
        type: 'item',
        label: '按该路径筛选',
        hint: path.length > 18 ? `${path.slice(0, 18)}…` : path,
        icon: <Filter className="size-3.5" />,
        onSelect: () => setQuery(path),
      },
      {
        type: 'item',
        label: pinned ? '取消置顶 Host' : '置顶 Host',
        icon: <Pin className="size-3.5" />,
        onSelect: () => togglePin(f.host),
      },
      { type: 'separator' },
      {
        type: 'item',
        label: '清空流',
        danger: true,
        icon: <Trash2 className="size-3.5" />,
        onSelect: () => void handleClear(),
      },
    ]
  }

  if (loading || !profile) {
    return <p className="text-muted-foreground text-sm">加载中…</p>
  }

  const selectedEgressTags = outboundTags.map((s) => s.trim()).filter(Boolean)
  const selectedEgressSet = new Set(selectedEgressTags.map((s) => s.toLowerCase()))
  const egressActive = enabled && selectedEgressTags.length > 0

  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <h1 className="text-xl font-semibold tracking-tight">抓包台</h1>
          <span
            className={cn(
              'inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[11px]',
              egressActive ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400' : 'bg-muted text-muted-foreground',
            )}
          >
            <span className={cn('size-1.5 rounded-full', egressActive ? 'bg-emerald-500 animate-pulse' : 'bg-muted-foreground')} />
            {egressActive ? `EGRESS (${selectedEgressTags.length})` : 'OFF'}
            {profile.error ? ` · ERR` : ''}
          </span>
          {profile.error ? <span className="text-destructive max-w-md truncate text-xs">{profile.error}</span> : null}
        </div>
        <div className="flex flex-wrap gap-1 rounded-lg border p-0.5">
          <ToolBtn
            active={tool === 'egress'}
            count={egressActive ? selectedEgressTags.length : 0}
            onClick={() => setTool('egress')}
          >
            出口抓包
          </ToolBtn>
          <ToolBtn
            active={tool === 'map'}
            count={mapRules.filter((r) => r.enabled).length}
            onClick={() => {
              setMapSeed(detail ? parseFlowToMapSeed(detail.url, detail.host) : hostFilter ? { from_host: hostFilter } : null)
              setTool('map')
            }}
          >
            Map Remote
          </ToolBtn>
          <ToolBtn
            active={tool === 'rewrite'}
            count={rewriteRules.filter((r) => r.enabled).length}
            onClick={() => setTool('rewrite')}
          >
            Rewrite
          </ToolBtn>
          <ToolBtn
            active={tool === 'hostcert'}
            count={hostCerts.filter((r) => r.enabled).length}
            onClick={() => {
              setHostCertSeed(hostFilter || detail?.host || '')
              setTool('hostcert')
            }}
          >
            域名证书
          </ToolBtn>
          <ToolBtn active={tool === 'report'} count={reportConfig.enabled ? 1 : 0} onClick={() => setTool('report')}>
            上报
          </ToolBtn>
          <ToolBtn active={tool === 'settings'} onClick={() => setTool('settings')}>
            过滤规则
          </ToolBtn>
        </div>
      </div>

      <div className="border-border bg-muted/20 flex flex-wrap items-center gap-1.5 rounded-md border px-2.5 py-1.5 font-mono text-xs">
        <span className="text-muted-foreground">egress</span>
        {availableEgressTags.length > 0 ? (
          <div className="flex flex-wrap items-center gap-1">
            {availableEgressTags.map((o) => {
              const active = enabled && selectedEgressSet.has(o.tag.toLowerCase())
              return (
                <button
                  key={o.tag}
                  type="button"
                  onClick={() => void toggleEgressTagInline(o.tag)}
                  title={
                    o.protocol === 'freedom'
                      ? `${o.tag} (直连 freedom) · 点击一键切换出口抓包`
                      : o.protocol
                        ? `${o.tag} (${o.protocol}) · 点击一键切换出口抓包`
                        : '点击切换出口抓包'
                  }
                  className={cn(
                    'rounded border px-1.5 py-0.5 text-[11px] transition-colors',
                    active
                      ? 'border-emerald-500/60 bg-emerald-500/15 font-medium text-emerald-700 dark:text-emerald-300'
                      : 'border-border text-muted-foreground hover:bg-muted hover:text-foreground',
                  )}
                >
                  {o.tag}
                  {o.protocol === 'freedom' ? '·直连' : ''}
                </button>
              )
            })}
          </div>
        ) : (
          <button
            type="button"
            className="text-muted-foreground hover:text-foreground underline-offset-2 hover:underline"
            onClick={() => setTool('egress')}
          >
            点「出口抓包」添加要抓的出站 Tag
          </button>
        )}
        <button
          type="button"
          className="text-muted-foreground hover:text-foreground rounded px-1.5 py-0.5 text-[11px]"
          onClick={() => setTool('egress')}
        >
          {tapHosts.length > 0 ? `域名(${tapHosts.length})` : '高级…'}
        </button>
        <span className="text-muted-foreground ml-auto hidden text-[11px] sm:inline">
          零端口 · 点出口 Tag 即刻抓包
        </span>
      </div>

      <div className="flex min-h-0 flex-col gap-2" style={{ height: 'calc(100svh - 9.5rem)' }}>
          <div className="flex flex-wrap items-center gap-1.5">
            <Button onClick={() => void handleToggleEgress()} disabled={toggling} size="sm">
              {egressActive ? '停' : '开'}
            </Button>
            <Button variant="outline" size="sm" onClick={() => setTool('cert')} className="gap-1.5">
              <span
                className={cn(
                  'size-1.5 rounded-full',
                  caInfo?.status.installed ? 'bg-emerald-500' : 'bg-amber-500',
                )}
              />
              证书
            </Button>
            <Button variant="outline" size="sm" onClick={() => void handleClear()}>
              清空流
            </Button>
            <Button variant="outline" size="sm" onClick={() => setComposeMode('blank')}>
              构造
            </Button>
            <Chip active={live} onClick={() => setLive((v) => !v)}>
              {live ? '● LIVE' : '○ PAUSE'}
            </Chip>
            <Chip active={mediaBypass} onClick={() => void toggleMediaBypass()} title="图片/视频 CDN 隧道直通，不解密">
              媒体绕行
            </Chip>
            <div className="bg-background border-border flex min-w-[12rem] flex-1 items-center gap-1 rounded-md border px-2">
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="筛选 host / path / body / tag / status"
                className="h-8 w-full bg-transparent text-xs outline-none"
              />
              {query ? (
                <button type="button" className="text-muted-foreground text-[11px]" onClick={() => setQuery('')}>
                  ×
                </button>
              ) : null}
            </div>
            <Chip active={prefs.hideOptions} onClick={() => setPrefs((p) => ({ ...p, hideOptions: !p.hideOptions }))}>
              −OPTIONS
            </Chip>
            <Chip active={prefs.hideStatic} onClick={() => setPrefs((p) => ({ ...p, hideStatic: !p.hideStatic }))}>
              −静态
            </Chip>
            <Chip active={prefs.noise === 'api'} onClick={() => setPrefs((p) => ({ ...p, noise: p.noise === 'api' ? 'all' : 'api' }))}>
              API
            </Chip>
            <Chip
              active={prefs.noise === 'errors'}
              onClick={() => setPrefs((p) => ({ ...p, noise: p.noise === 'errors' ? 'all' : 'errors' }))}
            >
              ≥400
            </Chip>
            <Chip
              active={prefs.onlyMatched}
              onClick={() => setPrefs((p) => ({ ...p, onlyMatched: !p.onlyMatched }))}
              title="仅显示命中 Rewrite 规则的流"
            >
              命中规则
            </Chip>
            <a
              className="border-border hover:bg-muted text-muted-foreground hover:text-foreground rounded border px-1.5 py-0.5 font-mono text-[11px]"
              href={mitmFlowsExportHarURL({
                q: query.trim() || undefined,
                host: hostFilter || undefined,
                only_matched: prefs.onlyMatched || undefined,
              })}
              download="rocket-mitm-flows.har"
              title="导出当前过滤结果为 HAR 1.2"
            >
              HAR
            </a>
            <span className="text-muted-foreground ml-auto font-mono text-[11px]">
              {filteredFlows.length}/{flows.length}
            </span>
          </div>

          <div className="grid min-h-0 flex-1 gap-2 lg:grid-cols-[minmax(12rem,0.75fr)_minmax(0,1.25fr)_minmax(0,1.15fr)]">
            {/* Host rail */}
            <div className="border-border flex min-h-0 flex-col overflow-hidden rounded-md border">
              <div className="bg-muted/40 text-muted-foreground flex items-center justify-between border-b px-2 py-1 font-mono text-[11px]">
                <span>HOSTS</span>
                {visitedHosts.length > 0 ? (
                  <button type="button" className="hover:text-foreground" onClick={clearVisitedHosts}>
                    clr
                  </button>
                ) : null}
              </div>
              <div className="min-h-0 flex-1 overflow-y-auto">
                <HostRow
                  label="*"
                  sub={`${flows.length} flows`}
                  active={hostFilter == null}
                  onClick={() => setHostFilter(null)}
                />
                {hostRail.length === 0 ? (
                  <p className="text-muted-foreground p-3 text-[11px] leading-relaxed">
                    点过的域名会钉在这里（localStorage）。可 ★ 置顶重点 API 域。
                  </p>
                ) : (
                  hostRail.map((h) => (
                    <HostRow
                      key={h.host}
                      label={h.host}
                      sub={`×${h.hits} · live ${h.live}`}
                      active={hostFilter === h.host}
                      pinned={h.pinned}
                      onClick={() => setHostFilter(h.host === hostFilter ? null : h.host)}
                      onPin={() => togglePin(h.host)}
                      onContextMenu={(e) => {
                        e.preventDefault()
                        setMenu({ kind: 'host', x: e.clientX, y: e.clientY, host: h.host, pinned: h.pinned })
                      }}
                    />
                  ))
                )}
              </div>
            </div>

            {/* Live stream */}
            <div className="border-border flex min-h-0 flex-col overflow-hidden rounded-md border">
              <div className="bg-muted/40 text-muted-foreground flex items-center justify-between border-b px-2 py-1 font-mono text-[11px]">
                <span>STREAM {live ? '↻' : '∥'}</span>
                <span className="truncate pl-2 text-[10px]">
                  {hostFilter ? hostFilter : '右键流量行可复制 / Map Remote'}
                </span>
              </div>
              <div className="min-h-0 flex-1 overflow-y-auto">
                {filteredFlows.length === 0 ? (
                  <p className="text-muted-foreground p-4 text-sm">
                    {flows.length === 0 ? '无流量 — 点上方出口 Tag 即刻抓包（HTTPS 需信任 CA.cer）' : '当前过滤无结果'}
                  </p>
                ) : (
                  <table className="w-full table-fixed text-left text-xs">
                    <tbody>
                      {filteredFlows.map((f) => (
                        <tr
                          key={f.id}
                          data-flow-id={f.id}
                          className={cn(
                            'group hover:bg-muted/50 cursor-pointer border-b border-border/60',
                            selectedID === f.id && 'bg-accent/60',
                          )}
                          onClick={() => selectFlow(f)}
                          onContextMenu={(e) => {
                            e.preventDefault()
                            selectFlow(f)
                            setMenu({ kind: 'flow', x: e.clientX, y: e.clientY, flow: f })
                          }}
                        >
                          <td className={cn('w-11 px-1.5 py-1 font-mono tabular-nums', statusClass(f.status_code))}>
                            {f.error && !f.status_code ? 'ERR' : f.status_code || '…'}
                          </td>
                          <td className="text-muted-foreground w-12 px-0.5 py-1 font-mono">{f.method.slice(0, 4)}</td>
                          <td className="max-w-0 truncate px-1.5 py-1" title={f.url}>
                            {f.tls_failed ? (
                              <span
                                className="bg-destructive/15 text-destructive mr-1 rounded px-1 py-0.2 font-mono text-[10px]"
                                title={f.error || 'TLS 握手失败'}
                              >
                                TLS
                              </span>
                            ) : null}
                            {f.outbound_tag ? (
                              <span
                                className="mr-1 rounded bg-emerald-500/15 px-1 py-0.2 font-mono text-[10px] text-emerald-700 dark:text-emerald-400"
                                title={`出站 ${f.outbound_tag}`}
                              >
                                {f.outbound_tag}
                              </span>
                            ) : null}
                            {f.replayed ? (
                              <span className="mr-1 rounded bg-sky-500/15 px-1 py-0.2 font-mono text-[10px] text-sky-600 dark:text-sky-400">
                                R
                              </span>
                            ) : null}
                            {f.matched_rules && f.matched_rules.length > 0 ? (
                              <span
                                className="mr-1 rounded bg-amber-500/15 px-1 py-0.2 font-mono text-[10px] text-amber-700 dark:text-amber-400"
                                title={f.matched_rules.join(', ')}
                              >
                                {f.matched_rules[0].split(':')[0]}
                              </span>
                            ) : null}
                            <span className="font-medium">{shortHost(f.host)}</span>
                            <span className="text-muted-foreground"> {pathOf(f.url)}</span>
                          </td>
                          <td className="text-muted-foreground w-12 px-1 py-1 text-right font-mono tabular-nums">
                            {fmtSize(f.resp_size)}
                          </td>
                          <td className="text-muted-foreground w-12 px-1 py-1 text-right font-mono tabular-nums">
                            {f.duration_ms != null ? `${f.duration_ms}` : ''}
                          </td>
                          <td className="w-7 px-0.5 py-0.5 text-right">
                            <button
                              type="button"
                              aria-label="更多操作"
                              title="操作（右键同菜单）"
                              onClick={(e) => {
                                e.stopPropagation()
                                selectFlow(f)
                                const rect = e.currentTarget.getBoundingClientRect()
                                setMenu({ kind: 'flow', x: rect.right, y: rect.bottom + 2, flow: f })
                              }}
                              className="text-muted-foreground hover:bg-muted hover:text-foreground inline-flex size-5 items-center justify-center rounded opacity-0 transition-opacity group-hover:opacity-100 focus:opacity-100"
                            >
                              <MoreHorizontal className="size-3.5" />
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>

            {/* Inspector */}
            <div className="border-border flex min-h-0 flex-col overflow-hidden rounded-md border">
              <div className="bg-muted/40 flex flex-wrap items-center gap-1 border-b px-2 py-1">
                <span className="text-muted-foreground mr-1 font-mono text-[11px]">INSPECT</span>
                {(['resp', 'req', 'headers'] as DetailPane[]).map((p) => (
                  <Chip key={p} active={detailPane === p} onClick={() => setDetailPane(p)}>
                    {p}
                  </Chip>
                ))}
                {detail ? (
                  <div className="ml-auto flex flex-wrap items-center gap-1">
                    <MiniBtn
                      onClick={() => openMapRemoteFromFlow(detail)}
                      title="以当前请求预填 Map Remote"
                    >
                      Map Remote
                    </MiniBtn>
                    <MiniBtn onClick={() => void copyCurl(detail.id, 'bash')}>curl</MiniBtn>
                    <MiniBtn onClick={() => void copyCurl(detail.id, 'powershell')}>ps-curl</MiniBtn>
                    <MiniBtn onClick={() => setComposeMode('detail')}>重放</MiniBtn>
                    {detail.req_body_truncated || detail.resp_body_truncated ? (
                      <MiniBtn onClick={() => void loadFullDetail(detail.id)}>
                        {loadingFull ? '加载中…' : '完整Body'}
                      </MiniBtn>
                    ) : null}
                    <a
                      href={mitmFlowBodyDownloadURL(detail.id, detailPane === 'req' ? 'req' : 'resp')}
                      download
                      className="border-border hover:bg-muted rounded border px-1.5 py-0.5 font-mono text-[11px]"
                      title="下载当前 Tab 的原始解压 Body"
                    >
                      下载Body
                    </a>
                    <MiniBtn onClick={() => void copyText(detail.url, '已复制 URL')}>url</MiniBtn>
                    {detail.req_body ? (
                      <MiniBtn onClick={() => void copyText(prettyMaybe(detail.req_body!), '已复制请求 Body')}>
                        req
                      </MiniBtn>
                    ) : null}
                    {detail.resp_body ? (
                      <MiniBtn onClick={() => void copyText(prettyMaybe(detail.resp_body!), '已复制响应 Body')}>
                        resp
                      </MiniBtn>
                    ) : null}
                    <MiniBtn onClick={() => void copyText(formatFullFlow(detail), '已复制完整报文')}>全部</MiniBtn>
                  </div>
                ) : null}
              </div>
              <div className="min-h-0 flex-1 overflow-y-auto p-2">
                {!detail ? (
                  <p className="text-muted-foreground p-2 text-xs leading-relaxed">
                    选中 STREAM 一行查看详情，或右键流量行进行复制 / Map Remote / Focus 操作。已自动解压 gzip / deflate / br / zstd，支持 UTF-8 / GB18030 自动识别。
                  </p>
                ) : (
                  <div className="space-y-2 text-xs">
                    <div className="border-border rounded border px-2 py-1.5">
                      <div className="flex flex-wrap items-baseline gap-2 font-mono">
                        <span className={statusClass(detail.status_code)}>{detail.status_code || '—'}</span>
                        <span className="font-semibold">{detail.method}</span>
                        <span className="text-muted-foreground">{fmtSize(detail.resp_size)}</span>
                        <span className="text-muted-foreground">{detail.duration_ms}ms</span>
                        {detail.outbound_tag ? (
                          <span className="rounded bg-emerald-500/15 px-1 text-[10px] text-emerald-700 dark:text-emerald-400">
                            out:{detail.outbound_tag}
                          </span>
                        ) : null}
                        {detail.resp_encoding ? (
                          <span className="bg-muted text-muted-foreground rounded px-1 text-[10px]">
                            {detail.resp_encoding}
                          </span>
                        ) : null}
                        {detail.resp_charset && detail.resp_charset !== 'utf-8' ? (
                          <span className="bg-muted text-muted-foreground rounded px-1 text-[10px]">
                            {detail.resp_charset}
                          </span>
                        ) : null}
                        {detail.replayed ? (
                          <span className="rounded bg-sky-500/15 px-1 text-[10px] text-sky-600 dark:text-sky-400">
                            Replayed
                          </span>
                        ) : null}
                        <div className="ml-auto flex items-center gap-1">
                          <MiniBtn
                            onClick={() => {
                              setHostFilter(hostFilter === detail.host ? null : detail.host)
                              rememberHost(detail.host)
                            }}
                            title="只看该 Host（Focus）"
                          >
                            {hostFilter === detail.host ? '取消 Focus' : 'Focus'}
                          </MiniBtn>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => void copyText(detail.url, '已复制 URL')}
                        title="点击复制 URL"
                        className="text-muted-foreground hover:text-foreground mt-1 block w-full break-all text-left font-mono text-[11px] transition-colors"
                      >
                        {detail.url}
                      </button>
                      {detail.error ? (
                        <div className="text-destructive mt-1 break-all font-mono text-[11px]">{detail.error}</div>
                      ) : null}
                      {detail.tls_failed && detail.host ? (
                        <div className="border-destructive/40 bg-destructive/10 mt-1.5 flex flex-wrap items-center justify-between gap-2 rounded border px-2 py-1.5">
                          <span className="text-destructive text-[11px]">
                            可能是客户端未信任根 CA，或该域名启用了 SSL Pinning（证书固定）。
                          </span>
                          <div className="flex gap-1.5">
                            <Button size="sm" variant="outline" onClick={() => setTool('cert')}>
                              检查证书
                            </Button>
                            <Button size="sm" onClick={() => void addIgnoreHost(detail.host)}>
                              一键透传此域名
                            </Button>
                          </div>
                        </div>
                      ) : null}
                      {detail.matched_rules && detail.matched_rules.length > 0 ? (
                        <div className="mt-1 flex flex-wrap gap-1">
                          {detail.matched_rules.map((mr) => (
                            <span
                              key={mr}
                              className="rounded bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] text-amber-700 dark:text-amber-400"
                            >
                              {mr}
                            </span>
                          ))}
                        </div>
                      ) : null}
                      {headerFirst(detail.req_headers, 'X-Rocket-Map-From') ? (
                        <div className="mt-1 break-all font-mono text-[11px] text-amber-700 dark:text-amber-400">
                          mapped from {headerFirst(detail.req_headers, 'X-Rocket-Map-From')}
                        </div>
                      ) : null}
                    </div>
                    {detailPane === 'resp' ? (
                      <CodeBlock
                        label={`response${detail.resp_body_truncated ? ' truncated' : ''}`}
                        text={prettyMaybe(detail.resp_body || '（空）')}
                        onCopy={
                          detail.resp_body
                            ? () => void copyText(prettyMaybe(detail.resp_body!), '已复制响应 Body')
                            : undefined
                        }
                      />
                    ) : null}
                    {detailPane === 'req' ? (
                      <CodeBlock
                        label={`request${detail.req_body_truncated ? ' truncated' : ''}`}
                        text={prettyMaybe(detail.req_body || '（空）')}
                        onCopy={
                          detail.req_body
                            ? () => void copyText(prettyMaybe(detail.req_body!), '已复制请求 Body')
                            : undefined
                        }
                      />
                    ) : null}
                    {detailPane === 'headers' ? (
                      <div className="space-y-2">
                        <CodeBlock
                          label="req headers"
                          text={formatHeaders(detail.req_headers)}
                          onCopy={() => void copyText(formatHeaders(detail.req_headers), '已复制请求头')}
                        />
                        <CodeBlock
                          label="resp headers"
                          text={formatHeaders(detail.resp_headers)}
                          onCopy={() => void copyText(formatHeaders(detail.resp_headers), '已复制响应头')}
                        />
                      </div>
                    ) : null}
                  </div>
                )}
              </div>
            </div>
          </div>
      </div>

      {tool === 'egress' ? (
        <MitmDialog
          title="出口透明抓包（零端口模式）"
          description="直接在指定 v2fly 出站 tag 的连接分发层拆解 HTTP / TLS 明文，无需开启或配置代理端口。"
          onClose={() => setTool(null)}
          footer={
            <>
              <Button size="sm" variant="outline" onClick={() => setTool(null)}>
                关闭
              </Button>
              <Button size="sm" disabled={saving} onClick={() => void handleSave()}>
                {saving ? '保存中…' : '保存并应用'}
              </Button>
            </>
          }
        >
          <MitmEgressSection
            enabled={enabled}
            setEnabled={setEnabled}
            outboundTags={outboundTags}
            setOutboundTags={setOutboundTags}
            hosts={tapHosts}
            setHosts={setTapHosts}
            availableOutbounds={outbounds}
          />
        </MitmDialog>
      ) : null}

      {menu ? (
        <ContextMenu
          x={menu.x}
          y={menu.y}
          onClose={() => setMenu(null)}
          entries={buildContextMenuEntries(menu)}
        />
      ) : null}

      {tool === 'map' ? (
        <MapRemoteDialog
          onClose={() => {
            setTool(null)
            setMapSeed(null)
          }}
          rules={mapRules}
          setRules={setMapRules}
          saving={saving}
          onSave={() => void handleSave()}
          onSaveRules={(next, msg) => void saveMapRulesNow(next, msg)}
          seed={mapSeed || (hostFilter ? { from_host: hostFilter } : detail ? parseFlowToMapSeed(detail.url, detail.host) : null)}
        />
      ) : null}

      {tool === 'hostcert' ? (
        <HostCertDialog
          onClose={() => {
            setTool(null)
            setHostCertSeed('')
          }}
          rules={hostCerts}
          setRules={setHostCerts}
          saving={saving}
          onSave={() => void handleSave()}
          seedHost={hostCertSeed || hostFilter || detail?.host || ''}
        />
      ) : null}

      {tool === 'rewrite' ? (
        <MitmDialog
          title="Rewrite / Mock / Block"
          description="对匹配请求进行拦截、直接 Mock 返回或修改请求/响应头与文本 Body。"
          onClose={() => setTool(null)}
          footer={
            <>
              <Button size="sm" variant="outline" onClick={() => setTool(null)}>
                关闭
              </Button>
              <Button size="sm" disabled={saving} onClick={() => void handleSave()}>
                {saving ? '保存中…' : '保存并应用'}
              </Button>
            </>
          }
        >
          <MitmRewriteSection
            rules={rewriteRules}
            setRules={setRewriteRules}
            seedHost={hostFilter || detail?.host || ''}
          />
        </MitmDialog>
      ) : null}

      {tool === 'report' ? (
        <MitmDialog
          title="流量异步上报 (Report Server)"
          description="命中指定域名后异步 JSON POST 到接收服务（pushtest / webhook），带防自循环保护。"
          onClose={() => setTool(null)}
          footer={
            <>
              <Button size="sm" variant="outline" onClick={() => setTool(null)}>
                关闭
              </Button>
              <Button size="sm" disabled={saving} onClick={() => void handleSave()}>
                {saving ? '保存中…' : '保存并应用'}
              </Button>
            </>
          }
        >
          <MitmReportSection report={reportConfig} setReport={setReportConfig} />
        </MitmDialog>
      ) : null}

      {tool === 'cert' ? (
        <MitmCertDialog
          info={caInfo}
          onInfoChange={setCaInfo}
          onProfileChange={applyLocal}
          onRefreshInfo={refreshCAInfo}
          onCopy={(t, m) => void copyText(t, m)}
          onClose={() => setTool(null)}
        />
      ) : null}

      {tool === 'settings' ? (
        <MitmDialog
          title="TLS 解密过滤规则"
          description="配置哪些域名需要解密或透传；证书安装、扫码与环境变量请在工具栏「证书」中管理。"
          onClose={() => setTool(null)}
          footer={
            <>
              <Button size="sm" variant="outline" onClick={() => setTool(null)}>
                关闭
              </Button>
              <Button size="sm" disabled={saving} onClick={() => void handleSave()}>
                {saving ? '保存中…' : '保存并应用'}
              </Button>
            </>
          }
        >
          <SettingsPanel
            profile={profile}
            enabled={enabled}
            setEnabled={setEnabled}
            sslMode={sslMode}
            setSslMode={setSslMode}
            includeHosts={includeHosts}
            setIncludeHosts={setIncludeHosts}
            ignoreHosts={ignoreHosts}
            setIgnoreHosts={setIgnoreHosts}
            mediaBypass={mediaBypass}
            onToggleMediaBypass={() => void toggleMediaBypass()}
            sslInsecure={sslInsecure}
            setSslInsecure={setSslInsecure}
          />
        </MitmDialog>
      ) : null}

      {composeMode ? (
        <MitmReplayDialog
          seed={composeMode === 'detail' ? detail : null}
          onClose={() => setComposeMode(null)}
          onReplayed={(next) => {
            setSelectedID(next.id)
            setDetail(next)
            void loadFlows()
          }}
        />
      ) : null}
    </div>
  )
}

function MitmDialog({
  title,
  description,
  onClose,
  children,
  footer,
}: {
  title: string
  description?: React.ReactNode
  onClose: () => void
  children: React.ReactNode
  footer?: React.ReactNode
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="dialog" aria-modal="true">
      <button type="button" className="absolute inset-0 bg-black/50" aria-label="关闭" onClick={onClose} />
      <div className="bg-background border-border relative z-10 flex max-h-[min(90svh,42rem)] w-full max-w-3xl flex-col overflow-hidden rounded-lg border shadow-lg">
        <div className="flex items-start justify-between gap-3 border-b px-4 py-3">
          <div className="min-w-0">
            <h2 className="text-sm font-medium">{title}</h2>
            {description ? (
              <p className="text-muted-foreground mt-0.5 text-xs leading-relaxed">{description}</p>
            ) : null}
          </div>
          <Button size="sm" variant="outline" onClick={onClose}>
            关闭
          </Button>
        </div>
        <div className="min-h-0 flex-1 space-y-3 overflow-y-auto px-4 py-3">{children}</div>
        {footer ? (
          <div className="flex flex-wrap items-center justify-end gap-2 border-t px-4 py-3">{footer}</div>
        ) : null}
      </div>
    </div>
  )
}

function dialogSaveFooter(onClose: () => void, saving: boolean, onSave: () => void) {
  return (
    <>
      <Button size="sm" variant="outline" onClick={onClose}>
        取消
      </Button>
      <Button size="sm" disabled={saving} onClick={onSave}>
        {saving ? '保存中…' : '保存并应用'}
      </Button>
    </>
  )
}

function MapRemoteDialog({
  onClose,
  rules,
  setRules,
  saving,
  onSave,
  onSaveRules,
  seed,
}: {
  onClose: () => void
  rules: MitmMapRemoteRule[]
  setRules: (r: MitmMapRemoteRule[]) => void
  saving: boolean
  onSave: () => void
  onSaveRules: (next: MitmMapRemoteRule[], okMsg?: string) => void
  seed: Partial<MitmMapRemoteRule> | null
}) {
  const [draft, setDraft] = useState<MitmMapRemoteRule>(() => emptyMapRule(seed))
  const [editingID, setEditingID] = useState<string | null>(null)
  const seededPath = seed?.from_path || ''
  const seededQuery = seed?.from_query || ''

  const update = (id: string | undefined, patch: Partial<MitmMapRemoteRule>) => {
    setRules(rules.map((r) => (r.id === id ? { ...r, ...patch } : r)))
  }

  const remove = (id: string | undefined) => {
    setRules(rules.filter((r) => r.id !== id))
    if (editingID && editingID === id) {
      setEditingID(null)
      setDraft(emptyMapRule(seed))
    }
  }

  const startEdit = (r: MitmMapRemoteRule) => {
    setEditingID(r.id || null)
    setDraft({ ...r })
  }

  const cancelEdit = () => {
    setEditingID(null)
    setDraft(emptyMapRule(seed))
  }

  const commitDraft = (saveImmediately: boolean) => {
    if (!draft.from_host?.trim()) {
      toast.error('From Host 必填')
      return
    }
    if (!draft.to_host?.trim() && !draft.to_proto?.trim() && !draft.to_path && !draft.to_port) {
      toast.error('To 至少填一项（通常是 Host）')
      return
    }
    const nextRule: MitmMapRemoteRule = {
      ...draft,
      id: editingID || draft.id || newMapID(),
      enabled: draft.enabled !== false,
    }
    const nextRules = editingID
      ? rules.map((r) => (r.id === editingID ? nextRule : r))
      : [nextRule, ...rules]
    if (saveImmediately) {
      onSaveRules(nextRules, editingID ? 'Map Remote 规则已更新并生效' : 'Map Remote 规则已加入并生效')
    } else {
      setRules(nextRules)
    }
    setEditingID(null)
    setDraft(emptyMapRule(seed))
  }

  const wildcardPath = seededPath ? parentWildcardPath(seededPath) : ''

  return (
    <MitmDialog
      title="Map Remote"
      description={
        <>
          把打向 A 的请求改打到 B。Path 以 <code>*</code> 结尾匹配子路径；空 Path=整个 Host。命中带{' '}
          <code>X-Rocket-Map-From</code>。
        </>
      }
      onClose={onClose}
      footer={dialogSaveFooter(onClose, saving, onSave)}
    >
      {seededPath && !editingID ? (
        <div className="bg-muted/30 border-border flex flex-wrap items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs">
          <span className="text-muted-foreground font-mono text-[11px]">匹配范围</span>
          <Chip
            active={draft.from_path === seededPath}
            onClick={() => setDraft((d) => ({ ...d, from_path: seededPath, from_query: seededQuery }))}
          >
            精确路径
          </Chip>
          <Chip
            active={draft.from_path === wildcardPath}
            onClick={() => setDraft((d) => ({ ...d, from_path: wildcardPath, from_query: '' }))}
          >
            前缀通配 ({wildcardPath})
          </Chip>
          <Chip
            active={!draft.from_path}
            onClick={() => setDraft((d) => ({ ...d, from_path: '', from_query: '' }))}
          >
            整个 Host
          </Chip>
        </div>
      ) : null}
      <div className="grid gap-3 lg:grid-cols-2">
        <fieldset className="space-y-2">
          <legend className="text-muted-foreground mb-1 font-mono text-[11px] tracking-wider uppercase">Map From</legend>
          <MapFields
            proto={draft.from_proto || ''}
            host={draft.from_host || ''}
            port={draft.from_port || ''}
            path={draft.from_path || ''}
            query={draft.from_query || ''}
            onChange={(p) =>
              setDraft((d) => ({
                ...d,
                from_proto: p.proto,
                from_host: p.host,
                from_port: p.port,
                from_path: p.path,
                from_query: p.query,
              }))
            }
          />
        </fieldset>
        <fieldset className="space-y-2">
          <legend className="text-muted-foreground mb-1 font-mono text-[11px] tracking-wider uppercase">Map To</legend>
          <MapFields
            proto={draft.to_proto || ''}
            host={draft.to_host || ''}
            port={draft.to_port || ''}
            path={draft.to_path || ''}
            query={draft.to_query || ''}
            autoFocusHost={!!draft.from_host && !draft.to_host}
            onChange={(p) =>
              setDraft((d) => ({
                ...d,
                to_proto: p.proto,
                to_host: p.host,
                to_port: p.port,
                to_path: p.path,
                to_query: p.query,
              }))
            }
          />
        </fieldset>
      </div>
      <label className="flex items-center gap-2 text-xs">
        <input
          type="checkbox"
          checked={!!draft.preserve_host}
          onChange={(e) => setDraft((d) => ({ ...d, preserve_host: e.target.checked }))}
          className="size-3.5"
        />
        Preserve Host header（保留原 Host 头）
      </label>
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" disabled={saving} onClick={() => commitDraft(true)}>
          {saving ? '保存中…' : editingID ? '更新并生效' : '加入并生效'}
        </Button>
        <Button size="sm" variant="outline" disabled={saving} onClick={() => commitDraft(false)}>
          {editingID ? '仅更新列表' : '仅加入列表'}
        </Button>
        {editingID ? (
          <Button size="sm" variant="outline" onClick={cancelEdit}>
            取消编辑
          </Button>
        ) : null}
      </div>

      <div className="border-border overflow-hidden rounded-lg border">
        <div className="bg-muted/40 text-muted-foreground border-b px-2 py-1 font-mono text-[11px]">
          RULES · {rules.length}
        </div>
        {rules.length === 0 ? (
          <p className="text-muted-foreground p-3 text-xs">暂无规则。例：From host=api.prod.com → To host=127.0.0.1 port=8080</p>
        ) : (
          <ul className="divide-border divide-y">
            {rules.map((r) => (
              <li
                key={r.id || `${r.from_host}-${r.to_host}`}
                className={cn(
                  'flex flex-wrap items-start gap-2 px-2 py-2 text-xs',
                  editingID && editingID === r.id && 'bg-accent/40',
                )}
              >
                <label className="mt-0.5 flex items-center gap-1">
                  <input
                    type="checkbox"
                    checked={r.enabled}
                    onChange={(e) => update(r.id, { enabled: e.target.checked })}
                    className="size-3.5"
                  />
                </label>
                <div className="min-w-0 flex-1 font-mono">
                  <div className="truncate">
                    <span className="text-muted-foreground">from </span>
                    {fmtMapSide(r, 'from')}
                  </div>
                  <div className="truncate">
                    <span className="text-muted-foreground">to </span>
                    {fmtMapSide(r, 'to')}
                    {r.preserve_host ? <span className="text-muted-foreground"> · keep Host</span> : null}
                  </div>
                </div>
                <div className="flex items-center gap-1">
                  <Button size="sm" variant="outline" onClick={() => startEdit(r)}>
                    改
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => remove(r.id)}>
                    删
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </MitmDialog>
  )
}

function HostCertDialog({
  onClose,
  rules,
  setRules,
  saving,
  onSave,
  seedHost,
}: {
  onClose: () => void
  rules: MitmHostCertRule[]
  setRules: (r: MitmHostCertRule[]) => void
  saving: boolean
  onSave: () => void
  seedHost: string
}) {
  const [host, setHost] = useState(seedHost)
  const [note, setNote] = useState('')
  const [mode, setMode] = useState<'bundle' | 'split'>('split')
  const [material, setMaterial] = useState('')
  const [password, setPassword] = useState('')
  const [certText, setCertText] = useState('')
  const [keyText, setKeyText] = useState('')
  const [parsing, setParsing] = useState(false)

  const update = (id: string | undefined, patch: Partial<MitmHostCertRule>) => {
    setRules(rules.map((r) => (r.id === id ? { ...r, ...patch } : r)))
  }

  const remove = (id: string | undefined) => {
    setRules(rules.filter((r) => r.id !== id))
  }

  const resetDraft = () => {
    setMaterial('')
    setPassword('')
    setCertText('')
    setKeyText('')
    setNote('')
    setHost(seedHost)
  }

  const add = async () => {
    const h = host.trim()
    if (!h) {
      toast.error('域名必填')
      return
    }
    if (mode === 'split') {
      if (!certText.trim() || !keyText.trim()) {
        toast.error('请分别粘贴证书与私钥')
        return
      }
    } else if (!material.trim()) {
      toast.error('请粘贴证书材料（P12 Base64 或 PEM Bundle）')
      return
    }
    setParsing(true)
    try {
      let cert_pem: string
      let key_pem: string
      if (mode === 'split') {
        ;({ cert_pem, key_pem } = await parseMitmHostCert(`${certText.trim()}\n${keyText.trim()}`, ''))
      } else {
        ;({ cert_pem, key_pem } = await parseMitmHostCert(material, password))
      }
      setRules([
        {
          id: `hc_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`,
          enabled: true,
          host: h,
          cert_pem,
          key_pem,
          note: note.trim() || undefined,
        },
        ...rules,
      ])
      resetDraft()
      toast.success('已加入规则')
    } catch (e) {
      toast.error(apiErrorMessage(e, '解析证书失败'))
    } finally {
      setParsing(false)
    }
  }

  return (
    <MitmDialog
      title="域名证书"
      description={
        <>
          指定 SNI 用你的证+钥；未命中走全局 CA。<code>*.example.com</code> / 配
          <code>example.com</code> 含子域。锁定场景须正好是被锁的那张。
        </>
      }
      onClose={onClose}
      footer={dialogSaveFooter(onClose, saving, onSave)}
    >
      <div className="grid gap-2 sm:grid-cols-2">
        <div className="space-y-1">
          <Label htmlFor="hc-host">域名</Label>
          <Input
            id="hc-host"
            value={host}
            onChange={(e) => setHost(e.target.value)}
            placeholder="api.example.com 或 *.example.com"
            className="h-8 font-mono text-xs"
          />
        </div>
        <div className="space-y-1">
          <Label htmlFor="hc-note">备注（可选）</Label>
          <Input id="hc-note" value={note} onChange={(e) => setNote(e.target.value)} className="h-8 text-xs" />
        </div>
      </div>

      <div className="flex w-fit gap-1 rounded-md border p-0.5">
        <Chip active={mode === 'split'} onClick={() => setMode('split')}>
          证书 | 私钥
        </Chip>
        <Chip active={mode === 'bundle'} onClick={() => setMode('bundle')}>
          Bundle / P12
        </Chip>
      </div>

      {mode === 'split' ? (
        <div className="grid gap-2 sm:grid-cols-2">
          <div className="space-y-1">
            <Label htmlFor="hc-cert">证书 PEM</Label>
            <textarea
              id="hc-cert"
              value={certText}
              onChange={(e) => setCertText(e.target.value)}
              rows={8}
              className="border-border bg-background w-full rounded-md border px-2 py-1.5 font-mono text-xs outline-none"
              placeholder={'-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="hc-key">私钥 PEM</Label>
            <textarea
              id="hc-key"
              value={keyText}
              onChange={(e) => setKeyText(e.target.value)}
              rows={8}
              className="border-border bg-background w-full rounded-md border px-2 py-1.5 font-mono text-xs outline-none"
              placeholder={'-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----'}
            />
          </div>
        </div>
      ) : (
        <>
          <div className="space-y-1">
            <Label htmlFor="hc-mat">P12 Base64 / PEM Bundle</Label>
            <textarea
              id="hc-mat"
              value={material}
              onChange={(e) => setMaterial(e.target.value)}
              rows={5}
              className="border-border bg-background w-full rounded-md border px-2 py-1.5 font-mono text-xs outline-none"
              placeholder="粘贴含私钥的 PEM，或 P12 Base64"
            />
          </div>
          <div className="space-y-1 sm:max-w-xs">
            <Label htmlFor="hc-pwd">P12 密码</Label>
            <Input
              id="hc-pwd"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="h-8 font-mono text-xs"
            />
          </div>
        </>
      )}

      <Button size="sm" disabled={parsing} onClick={() => void add()}>
        {parsing ? '解析中…' : '加入规则'}
      </Button>

      <div className="border-border overflow-hidden rounded-lg border">
        <div className="bg-muted/40 text-muted-foreground border-b px-2 py-1 font-mono text-[11px]">
          RULES · {rules.length}
        </div>
        {rules.length === 0 ? (
          <p className="text-muted-foreground p-3 text-xs">暂无规则</p>
        ) : (
          <ul className="divide-border divide-y">
            {rules.map((r) => (
              <li key={r.id || r.host} className="flex flex-wrap items-start gap-2 px-2 py-2 text-xs">
                <label className="mt-0.5 flex items-center gap-1">
                  <input
                    type="checkbox"
                    checked={r.enabled}
                    onChange={(e) => update(r.id, { enabled: e.target.checked })}
                    className="size-3.5"
                  />
                </label>
                <div className="min-w-0 flex-1 font-mono">
                  <div className="truncate">{r.host}</div>
                      <div className="text-muted-foreground truncate">
                        {r.note || (r.has_key || r.key_pem ? 'cert+key' : '缺私钥')}
                      </div>
                </div>
                <Button size="sm" variant="outline" onClick={() => remove(r.id)}>
                  删
                </Button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </MitmDialog>
  )
}

function MapFields({
  proto,
  host,
  port,
  path,
  query,
  autoFocusHost,
  onChange,
}: {
  proto: string
  host: string
  port: string
  path: string
  query: string
  autoFocusHost?: boolean
  onChange: (v: { proto: string; host: string; port: string; path: string; query: string }) => void
}) {
  const set = (k: 'proto' | 'host' | 'port' | 'path' | 'query', v: string) =>
    onChange({ proto, host, port, path, query, [k]: v })
  return (
    <div className="grid grid-cols-[4.5rem_1fr] items-center gap-x-2 gap-y-1.5">
      <span className="text-muted-foreground text-[11px]">Protocol</span>
      <Input value={proto} placeholder="http / https / 空=任意" onChange={(e) => set('proto', e.target.value)} className="h-8 font-mono text-xs" />
      <span className="text-muted-foreground text-[11px]">Host</span>
      <Input
        value={host}
        autoFocus={autoFocusHost}
        placeholder="api.example.com"
        onChange={(e) => set('host', e.target.value)}
        className="h-8 font-mono text-xs"
      />
      <span className="text-muted-foreground text-[11px]">Port</span>
      <Input value={port} placeholder="空=任意/默认" onChange={(e) => set('port', e.target.value)} className="h-8 font-mono text-xs" />
      <span className="text-muted-foreground text-[11px]">Path</span>
      <Input value={path} placeholder="/api/* 或留空" onChange={(e) => set('path', e.target.value)} className="h-8 font-mono text-xs" />
      <span className="text-muted-foreground text-[11px]">Query</span>
      <Input value={query} placeholder="a=1 或留空" onChange={(e) => set('query', e.target.value)} className="h-8 font-mono text-xs" />
    </div>
  )
}

function emptyMapRule(seed: Partial<MitmMapRemoteRule> | null): MitmMapRemoteRule {
  return {
    id: newMapID(),
    enabled: true,
    from_proto: seed?.from_proto || '',
    from_host: seed?.from_host || '',
    from_port: seed?.from_port || '',
    from_path: seed?.from_path || '',
    from_query: seed?.from_query || '',
    to_proto: seed?.to_proto || '',
    to_host: seed?.to_host || '',
    to_port: seed?.to_port || '',
    to_path: seed?.to_path || '',
    to_query: seed?.to_query || '',
    preserve_host: false,
  }
}

function newMapID() {
  return `mr_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`
}

function fmtMapSide(r: MitmMapRemoteRule, side: 'from' | 'to') {
  const proto = side === 'from' ? r.from_proto : r.to_proto
  const host = side === 'from' ? r.from_host : r.to_host
  const port = side === 'from' ? r.from_port : r.to_port
  const path = side === 'from' ? r.from_path : r.to_path
  const query = side === 'from' ? r.from_query : r.to_query
  let s = `${proto || '*' }://${host || '*'}`
  if (port) s += `:${port}`
  if (path) s += path.startsWith('/') ? path : `/${path}`
  if (query) s += query.startsWith('?') ? query : `?${query}`
  return s
}

function headerFirst(h: Record<string, string[]> | undefined, name: string) {
  if (!h) return ''
  const hit = Object.entries(h).find(([k]) => k.toLowerCase() === name.toLowerCase())
  return hit?.[1]?.[0] || ''
}

function SettingsPanel(props: {
  profile: MitmProfile
  enabled: boolean
  setEnabled: (v: boolean) => void
  sslMode: 'exclude' | 'include'
  setSslMode: (v: 'exclude' | 'include') => void
  includeHosts: string
  setIncludeHosts: (v: string) => void
  ignoreHosts: string
  setIgnoreHosts: (v: string) => void
  mediaBypass: boolean
  onToggleMediaBypass: () => void
  sslInsecure: boolean
  setSslInsecure: (v: boolean) => void
}) {
  const {
    profile,
    enabled,
    setEnabled,
    sslMode,
    setSslMode,
    includeHosts,
    setIncludeHosts,
    ignoreHosts,
    setIgnoreHosts,
    mediaBypass,
    onToggleMediaBypass,
    sslInsecure,
    setSslInsecure,
  } = props

  return (
    <div className="space-y-5">
      <section className="space-y-3">
        <h2 className="text-sm font-medium">参数</h2>
        <label className="flex cursor-pointer items-center gap-2">
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
            className="size-4"
          />
          <span className="text-sm">启动时自动启用出口抓包</span>
        </label>
        <div className="space-y-1.5">
          <Label htmlFor="mitm-ssl-mode">SSL 解密模式</Label>
          <select
            id="mitm-ssl-mode"
            value={sslMode}
            onChange={(e) => setSslMode(e.target.value === 'include' ? 'include' : 'exclude')}
            className="border-border bg-background h-9 w-full rounded-md border px-2 text-xs"
          >
            <option value="exclude">黑名单排除（默认：除不解密列表外全部解密）</option>
            <option value="include">仅解密白名单（只解密指定 Host，彻底降噪且不伤 SSL Pinning）</option>
          </select>
        </div>
        {sslMode === 'include' ? (
          <div className="space-y-1.5">
            <Label htmlFor="mitm-include">仅解密白名单 Host（逗号或换行分隔，支持 *.domain）</Label>
            <textarea
              id="mitm-include"
              value={includeHosts}
              onChange={(e) => setIncludeHosts(e.target.value)}
              placeholder="api.example.com, *.upstream.cn"
              className="border-border bg-background min-h-16 w-full rounded-md border p-2 font-mono text-xs"
            />
          </div>
        ) : null}
        <div className="space-y-1.5">
          <Label htmlFor="mitm-ignore">不解密 Host（排除优先级最高，支持 *.domain）</Label>
          <Input id="mitm-ignore" value={ignoreHosts} onChange={(e) => setIgnoreHosts(e.target.value)} />
          <p className="text-muted-foreground text-[11px]">
            内置始终透传 Apple / iCloud 域名（apple.com、icloud.com、icloud.com.cn 等）。
          </p>
          <label className="flex cursor-pointer items-center gap-2 pt-1">
            <input
              type="checkbox"
              checked={mediaBypass}
              onChange={() => onToggleMediaBypass()}
              className="size-4"
            />
            <span className="text-sm">媒体绕行（图片/视频 CDN 不解密，隧道直通）</span>
          </label>
        </div>
        <label className="flex cursor-pointer items-center gap-2">
          <input
            type="checkbox"
            checked={sslInsecure}
            onChange={(e) => setSslInsecure(e.target.checked)}
            className="size-4"
          />
          <span className="text-sm">不校验上游 TLS</span>
        </label>
        <p className="text-muted-foreground font-mono text-xs">{profile.ca_cert_path}</p>
      </section>
    </div>
  )
}

const MEDIA_BYPASS_HOSTS = [
  'qpic.cn',
  'qlogo.cn',
  'gtimg.cn',
  'idqqimg.com',
  'v.qq.com',
  'video.qq.com',
  'tc.qq.com',
  'wxs.qq.com',
  'servicewechat.com',
  'weixin.qq.com',
  'wx.qq.com',
  'wechat.com',
]

function stripMediaHosts(current: string) {
  const skip = new Set(MEDIA_BYPASS_HOSTS)
  return current
    .split(/[,，\n]/)
    .map((s) => s.trim())
    .filter((s) => s && !skip.has(s.toLowerCase()))
    .join(', ')
}

function ToolBtn({
  active,
  count,
  onClick,
  children,
}: {
  active?: boolean
  count?: number
  onClick: () => void
  children: React.ReactNode
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        'rounded-md px-2.5 py-1 text-xs font-medium transition-colors',
        active ? 'bg-muted text-foreground' : 'text-muted-foreground hover:bg-muted hover:text-foreground',
      )}
    >
      {children}
      {count && count > 0 ? (
        <span className="text-muted-foreground ml-1 font-mono text-[10px]">{count}</span>
      ) : null}
    </button>
  )
}

function Chip({
  active,
  onClick,
  children,
  title,
}: {
  active: boolean
  onClick: () => void
  children: React.ReactNode
  title?: string
}) {
  return (
    <button
      type="button"
      title={title}
      onClick={onClick}
      className={cn(
        'rounded border px-1.5 py-0.5 font-mono text-[11px] transition-colors',
        active
          ? 'border-foreground/30 bg-accent text-accent-foreground'
          : 'border-border text-muted-foreground hover:text-foreground',
      )}
    >
      {children}
    </button>
  )
}

function MiniBtn({
  onClick,
  children,
  title,
}: {
  onClick: () => void
  children: React.ReactNode
  title?: string
}) {
  return (
    <button
      type="button"
      title={title}
      onClick={onClick}
      className="border-border hover:bg-muted rounded border px-1.5 py-0.5 font-mono text-[11px] transition-colors"
    >
      {children}
    </button>
  )
}

function HostRow({
  label,
  sub,
  active,
  pinned,
  onClick,
  onPin,
  onContextMenu,
}: {
  label: string
  sub: string
  active: boolean
  pinned?: boolean
  onClick: () => void
  onPin?: () => void
  onContextMenu?: (e: React.MouseEvent) => void
}) {
  return (
    <div
      onContextMenu={onContextMenu}
      className={cn(
        'hover:bg-muted/40 flex w-full items-start gap-1 border-b border-border/60 px-1.5 py-1.5',
        active && 'bg-accent/50',
      )}
    >
      {onPin ? (
        <button
          type="button"
          className={cn('mt-0.5 shrink-0 px-0.5 text-[11px]', pinned ? 'text-amber-600' : 'text-muted-foreground')}
          onClick={(e) => {
            e.stopPropagation()
            onPin()
          }}
          title={pinned ? '取消置顶' : '置顶'}
        >
          ★
        </button>
      ) : (
        <span className="mt-0.5 w-4 shrink-0" />
      )}
      <button type="button" className="min-w-0 flex-1 text-left" onClick={onClick}>
        <div className="truncate font-mono text-[11px] font-medium">{label}</div>
        <div className="text-muted-foreground text-[10px]">{sub}</div>
      </button>
    </div>
  )
}

function CodeBlock({ label, text, onCopy }: { label: string; text: string; onCopy?: () => void }) {
  return (
    <div>
      <div className="mb-1 flex items-center justify-between gap-2">
        <span className="text-muted-foreground font-mono text-[10px] tracking-wider uppercase">{label}</span>
        {onCopy ? (
          <button
            type="button"
            onClick={onCopy}
            className="text-muted-foreground hover:text-foreground inline-flex items-center gap-1 rounded px-1 py-0.5 font-mono text-[10px] transition-colors"
          >
            <Copy className="size-3" />
            复制
          </button>
        ) : null}
      </div>
      <pre className="bg-muted/40 max-h-[min(52vh,28rem)] overflow-auto rounded-md p-2 font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-all">
        {text}
      </pre>
    </div>
  )
}

function pathOf(url: string) {
  try {
    const u = new URL(url)
    return u.pathname + u.search
  } catch {
    return url
  }
}

function shortHost(host: string) {
  return host.replace(/^www\./, '')
}

function flowsSignature(list: MitmFlowSummary[]): string {
  let s = ''
  for (const f of list) {
    s += `${f.id}|${f.status_code ?? ''}|${f.resp_size}|${f.duration_ms ?? ''}|${f.error ?? ''}|${f.matched_rules?.join(',') ?? ''}|${f.replayed ? '1' : ''};`
  }
  return s
}

function statusClass(code?: number) {
  if (!code) return 'text-muted-foreground'
  if (code >= 500) return 'text-red-600 dark:text-red-400'
  if (code >= 400) return 'text-amber-600 dark:text-amber-400'
  if (code >= 300) return 'text-sky-600 dark:text-sky-400'
  return 'text-emerald-700 dark:text-emerald-400'
}

function fmtSize(n: number) {
  if (!n) return '0'
  if (n < 1024) return `${n}`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10 * 1024 ? 1 : 0)}k`
  return `${(n / 1024 / 1024).toFixed(1)}M`
}

function isStaticAsset(f: MitmFlowSummary) {
  return STATIC_RE.test(pathOf(f.url))
}

function looksLikeAPI(f: MitmFlowSummary) {
  if (f.method === 'OPTIONS') return false
  if (isStaticAsset(f)) return false
  const p = pathOf(f.url).toLowerCase()
  return (
    p.includes('/api') ||
    p.includes('/renter') ||
    p.includes('/graphql') ||
    p.includes('.json') ||
    f.method !== 'GET' ||
    (f.status_code != null && f.status_code !== 304)
  )
}

function loadVisited(): VisitedHost[] {
  try {
    const raw = localStorage.getItem(VISITED_KEY)
    if (!raw) return []
    const parsed = JSON.parse(raw) as VisitedHost[]
    if (!Array.isArray(parsed)) return []
    return parsed
      .filter((x) => x && typeof x.host === 'string' && x.host)
      .map((x) => ({
        host: x.host,
        hits: typeof x.hits === 'number' && x.hits > 0 ? x.hits : 1,
        lastAt: typeof x.lastAt === 'number' ? x.lastAt : Date.now(),
      }))
      .sort((a, b) => b.lastAt - a.lastAt)
      .slice(0, MAX_VISITED)
  } catch {
    return []
  }
}

function saveVisited(list: VisitedHost[]) {
  try {
    localStorage.setItem(VISITED_KEY, JSON.stringify(list.slice(0, MAX_VISITED)))
  } catch {
    /* ignore */
  }
}

function touchVisited(prev: VisitedHost[], host: string): VisitedHost[] {
  const now = Date.now()
  const rest = prev.filter((x) => x.host !== host)
  const old = prev.find((x) => x.host === host)
  return [{ host, hits: (old?.hits || 0) + 1, lastAt: now }, ...rest].slice(0, MAX_VISITED)
}

function loadPinned(): string[] {
  try {
    const raw = localStorage.getItem(PINNED_KEY)
    if (!raw) return []
    const parsed = JSON.parse(raw) as string[]
    return Array.isArray(parsed) ? parsed.filter((x) => typeof x === 'string' && x) : []
  } catch {
    return []
  }
}

function savePinned(list: string[]) {
  try {
    localStorage.setItem(PINNED_KEY, JSON.stringify(list.slice(0, 40)))
  } catch {
    /* ignore */
  }
}

function loadPrefs(): MitmPrefs {
  try {
    const raw = localStorage.getItem(PREFS_KEY)
    if (!raw) return { ...DEFAULT_PREFS }
    return { ...DEFAULT_PREFS, ...(JSON.parse(raw) as Partial<MitmPrefs>) }
  } catch {
    return { ...DEFAULT_PREFS }
  }
}

function savePrefs(p: MitmPrefs) {
  try {
    localStorage.setItem(PREFS_KEY, JSON.stringify(p))
  } catch {
    /* ignore */
  }
}
