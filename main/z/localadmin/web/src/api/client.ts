import axios from 'axios'

export interface AddressPreset {
  name: string
  url: string
}

export interface TLSConfig {
  mode: string
  ca_file?: string
  cert_file?: string
  key_file?: string
  p12_file?: string
  p12_pass?: string
  server_name?: string
  insecure?: boolean
}

export interface AgentConfig {
  mode?: 'remote' | 'local'
  local_config?: string
  presets: AddressPreset[]
  active: string
  token: string
  sign: string
  tls: TLSConfig
}

export interface ServerInstanceStatus {
  key: string
  status: string
  version: number
  healthy: boolean
  last_heartbeat?: string
  last_error?: string
}

export interface TrafficSample {
  at: number
  up_bps: number
  down_bps: number
}

export interface StatusSnapshot {
  mode?: 'remote' | 'local'
  wire_connected: boolean
  token_version: number
  server_keys: string[] | null
  server_count: number
  healthy_count: number
  servers: ServerInstanceStatus[] | null
  last_error: string
  connected_at?: string
  started_at?: string
  config_path: string
  agent_ready: boolean
  agent_pid: number
  admin_port: number
  addr?: string
  tun_enabled?: boolean
  tun_helper_installed?: boolean
  tun_if_name?: string
  tun_in_config?: boolean
  tun_local_use?: boolean
  tun_owner_key?: string
  tun_active?: boolean
  tun_degraded_reason?: string
  tun_hijack?: boolean
  tun_hijack_paused?: string
  tun_bind_interface?: string
  tun_bind_auto?: boolean
  elevated?: boolean
  autostart_installed?: boolean
  process_priority?: string
  process_priority_low?: boolean
  process_priority_target?: 'high' | 'above_normal' | 'normal' | string
  ecoqos_disabled?: boolean
  client_build?: string
  exe_path?: string
  os?: string
  features?: PlatformFeatures
  outbounds?: OutboundSnapshot[]
  inbounds?: InboundSnapshot[]
  goroutines?: number
  heap_mb?: number
  udp_flows?: number
  tcp_flows?: number
  active_conns?: number
  upload_bytes?: number
  download_bytes?: number
  upload_bps?: number
  download_bps?: number
  traffic_history?: TrafficSample[]
  direct_upload_bytes?: number
  direct_download_bytes?: number
  direct_active_conns?: number
  mitm_running?: boolean
  mitm_tapped_count?: number
  faults?: FaultItem[]
}

export interface FaultItem {
  at: number
  dest: string
  tag: string
  error: string
  n: number
}

export interface InboundSnapshot {
  server_key: string
  tag: string
  protocol: string
  listen?: string
  port?: string
  network?: string
  security?: string
  kind?: 'proxy' | 'mapping' | 'tun' | 'reverse' | 'internal' | 'other'
  target?: string
  route_outbound?: string
}

export interface OutboundSnapshot {
  server_key: string
  tag: string
  protocol: string
  address?: string
  port?: number
  network?: string
  security?: string
  remote: boolean
  upload_bytes?: number
  download_bytes?: number
  active_conns?: number
}

export interface OutboundReach {
  server_key: string
  tag: string
  tcp: ProbeLeg
  protocol_cn: ProbeLeg
  protocol_foreign: ProbeLeg
}

export interface ProbeLeg {
  ok: boolean
  latency_ms?: number
  error?: string
}

export interface PlatformFeatures {
  elevated_auth?: boolean
  login_autostart?: boolean
}

export function tunHijackPausedLabel(paused?: string): string {
  switch (paused) {
    case 'user_off':
      return '用户已关闭'
    case 'engine_off':
      return '网卡未运行'
    case 'iface_gone':
      return '默认网卡丢失，暂直出'
    case 'cn_outage':
      return '国内大面积不通，暂直出'
    default:
      return paused ? `暂直出（${paused}）` : '暂直出'
  }
}

export function tunTrafficLabel(status: StatusSnapshot): string {
  if (status.tun_hijack) return '流量经 TUN'
  return tunHijackPausedLabel(status.tun_hijack_paused)
}

export function tunRuntimeCaption(status?: StatusSnapshot | null): string {
  if (!status) return ''
  const engine = status.tun_enabled ? '网卡已拉起' : '网卡未运行'
  if (!status.tun_enabled) return engine
  if (status.tun_hijack) return `${engine} · 流量经 TUN`
  return `${engine} · ${tunHijackPausedLabel(status.tun_hijack_paused)}`
}

const api = axios.create({ baseURL: '/api', timeout: 8000 })
let csrfToken = ''
let csrfLoading: Promise<string> | null = null
api.interceptors.request.use(async config => {
  if (['post', 'put', 'patch', 'delete'].includes(String(config.method || 'get').toLowerCase())) {
    if (!csrfToken) {
      csrfLoading ||= axios.get<{csrf_token: string}>('/api/session').then(({data}) => {
        csrfToken = data.csrf_token
        return csrfToken
      }).finally(() => { csrfLoading = null })
      await csrfLoading
    }
    config.headers.set('X-Rocket-CSRF', csrfToken)
  }
  return config
})
export function apiErrorMessage(err: unknown, fallback: string): string {
  if (axios.isAxiosError(err)) {
    const body = err.response?.data
    if (body && typeof body === 'object' && 'error' in body && typeof body.error === 'string') {
      return body.error
    }
    if (err.message) return err.message
  }
  if (err instanceof Error) return err.message
  return fallback
}

export async function fetchStatus(): Promise<StatusSnapshot> {
  const { data } = await api.get<StatusSnapshot>('/status')
  return data
}

export async function probeOutboundReach(serverKey: string, tag: string): Promise<OutboundReach> {
  const { data } = await api.post<OutboundReach>(
    '/outbounds/reach',
    { server_key: serverKey, tag },
    { timeout: 15000 },
  )
  return data
}

export async function fetchConfig(): Promise<AgentConfig> {
  const { data } = await api.get<AgentConfig>('/config')
  return data
}

export interface ServerConfigItem {
  key: string
  version: number
  is_tun_owner: boolean
  raw?: string
  merged?: string
}

export interface ServerConfigDump {
  version: number
  tun_use: boolean
  tun_owner?: string
  tun_owner_candidates?: string[]
  items: ServerConfigItem[]
}

export async function fetchServerConfig(): Promise<ServerConfigDump> {
  const { data } = await api.get<{ source: string; dump: ServerConfigDump }>('/config/server')
  return data.dump
}

// 可编辑服务端：由 wire 的 v2fly.agent.server_edit.* 透传。
export interface EditableServerOwner {
  name: string
  contact?: string
  managed_by?: string
}

export interface EditableServerSummary {
  id: string
  key: string
  address: string
  version: number
  token_version: number
  client_version: number | null
  online: boolean
  healthy: boolean
  last_error: string
  synced: boolean
  shared_token_count: number
}

export interface EditableServerDocument {
  id: string
  key: string
  address: string
  version: number
  outbound_tags: string[]
  owner: EditableServerOwner
  config: Record<string, unknown>
}

export interface EditableServerSaveResult {
  server_id: string
  version: number
  token_version: number
  online: boolean
  online_client_version: number | null
  pushed?: number
  offline_tokens?: Array<{ name: string }>
}

export async function fetchMyEditableServers(): Promise<{
  owner: EditableServerOwner
  rows: EditableServerSummary[]
}> {
  const { data } = await api.get('/my-servers')
  return data
}

export async function fetchMyEditableServer(id: string): Promise<EditableServerDocument> {
  const { data } = await api.get<EditableServerDocument>(`/my-servers/${encodeURIComponent(id)}`)
  return data
}

export async function saveMyEditableServer(
  id: string,
  version: number,
  config: Record<string, unknown>,
): Promise<EditableServerSaveResult> {
  const { data } = await api.put(
    `/my-servers/${encodeURIComponent(id)}`,
    { id, version, config },
    { timeout: 45000 },
  )
  return data
}

export async function saveConfig(cfg: AgentConfig): Promise<AgentConfig> {
  const { data } = await api.put<AgentConfig>('/config', cfg)
  return data
}

export async function reconnect(): Promise<void> {
  await api.post('/reconnect')
}

export async function restartAgent(): Promise<void> {
  await api.post('/restart')
}

export async function stopAgent(): Promise<void> {
  await api.post('/stop')
}

export interface TunStatus {
  enabled: boolean
  helper_installed: boolean
  if_name?: string
  error?: string
}

export async function fetchTunStatus(): Promise<TunStatus> {
  const { data } = await api.get<TunStatus>('/tun/status')
  return data
}

// 开关和保存都会重拉整个实例，本来就要几十秒，不套全局 8s。
const tunApplyTimeout = 0

export async function enableTun(): Promise<TunStatus> {
  const { data } = await api.post<TunStatus>('/tun/enable', null, { timeout: tunApplyTimeout })
  return data
}

export async function disableTun(): Promise<TunStatus> {
  const { data } = await api.post<TunStatus>('/tun/disable', null, { timeout: tunApplyTimeout })
  return data
}

export interface TunProfile {
  use: boolean
  tun_owner_key?: string
  tun_owner_candidates?: string[]
  bind_interface?: string
  bind_interface_candidates?: string[]
  bind_interface_effective?: string
  cn_dns?: string[]
  cn_dns_default?: string[]
  remote_dns?: string
  remote_dns_default?: string
  fakedns_domains?: string[]
  bypass_rocket_server?: boolean
  bypass_lan?: boolean
  bypass_loopback?: boolean
  extra_bypass_hosts?: string[]
  services?: Record<string, unknown>
  server_has_template: boolean
  default_tun_ipv4?: string
  default_tun_prefix?: number
}

export async function fetchTunProfile(): Promise<TunProfile> {
  const { data } = await api.get<TunProfile>('/tun/profile')
  return data
}

export async function saveTunProfile(profile: TunProfile): Promise<TunProfile> {
  const { data } = await api.put<TunProfile>('/tun/profile', profile, { timeout: tunApplyTimeout })
  return data
}

export interface LogProfile {
  use: boolean
  loglevel?: string
  access?: string
  error?: string
  server_loglevel?: string
}

export async function fetchLogProfile(): Promise<LogProfile> {
  const { data } = await api.get<LogProfile>('/log/profile')
  return data
}

export async function saveLogProfile(profile: LogProfile): Promise<LogProfile> {
  const { data } = await api.put<LogProfile>('/log/profile', profile)
  return data
}

export interface MitmReportStats {
  enabled: boolean
  endpoint?: string
  sent: number
  failed: number
  dropped: number
  last_error?: string
}

export interface MitmStatus {
  running: boolean
  enabled: boolean
  outbound_tags?: string[]
  tapped_count?: number
  flow_count?: number
  ssl_insecure?: boolean
  ssl_mode?: 'exclude' | 'include'
  ca_cert_path?: string
  error?: string
  report?: MitmReportStats
}

export interface MitmMapRemoteRule {
  id?: string
  enabled: boolean
  from_proto?: string
  from_host?: string
  from_port?: string
  from_path?: string
  from_query?: string
  to_proto?: string
  to_host?: string
  to_port?: string
  to_path?: string
  to_query?: string
  preserve_host?: boolean
  note?: string
}

export type MitmRewriteAction = 'mock' | 'block' | 'modify_request' | 'modify_response'

export interface MitmRewriteRule {
  id?: string
  enabled: boolean
  note?: string
  method?: string
  host?: string
  path?: string
  action: MitmRewriteAction
  status_code?: number
  delay_ms?: number
  set_headers?: Record<string, string>
  remove_headers?: string[]
  replace_body?: string
  find_text?: string
  replace_text?: string
}

export interface MitmReportConfig {
  enabled: boolean
  endpoint?: string
  tag?: string
  secret?: string
  has_secret?: boolean
  hosts?: string[]
  include_body?: boolean
}

export interface MitmHostCertRule {
  id?: string
  enabled: boolean
  host: string
  cert_pem: string
  key_pem?: string
  has_key?: boolean
  note?: string
}

export interface MitmProfile {
  enabled: boolean
  outbound_tags?: string[]
  hosts?: string[]
  ssl_insecure?: boolean
  ssl_mode?: 'exclude' | 'include'
  include_hosts?: string[]
  ignore_hosts?: string[]
  media_bypass?: boolean
  map_remote?: MitmMapRemoteRule[]
  rewrite_rules?: MitmRewriteRule[]
  host_certs?: MitmHostCertRule[]
  report?: MitmReportConfig
  running?: boolean
  tapped_count?: number
  ca_cert_path?: string
  error?: string
  available_outbounds?: OutboundSnapshot[]
}

export async function fetchMitmProfile(): Promise<MitmProfile> {
  const { data } = await api.get<MitmProfile>('/mitm/profile')
  return data
}

export async function saveMitmProfile(profile: MitmProfile): Promise<MitmProfile> {
  const { data } = await api.put<MitmProfile>('/mitm/profile', profile)
  return data
}

export async function fetchMitmStatus(): Promise<MitmStatus> {
  const { data } = await api.get<MitmStatus>('/mitm/status')
  return data
}

export async function enableMitm(): Promise<MitmStatus> {
  const { data } = await api.post<MitmStatus>('/mitm/enable')
  return data
}

export async function disableMitm(): Promise<MitmStatus> {
  const { data } = await api.post<MitmStatus>('/mitm/disable')
  return data
}

export function mitmCADownloadURL(): string {
  // iOS 隔空投送需要 DER .cer；带 PKCS12 头的 PEM 会报「无效的描述文件」
  return '/api/mitm/ca.pem?format=cer'
}

export function mitmCAPEMDownloadURL(): string {
  return '/api/mitm/ca.pem?format=pem'
}

export function mitmCAMobileConfigURL(): string {
  return '/api/mitm/ca.mobileconfig'
}

export function mitmCAAndroidURL(): string {
  return '/api/mitm/ca.android'
}

export interface MitmCATrustStatus {
  installed: boolean
  store?: string
  subject?: string
  sha1?: string
  sha256?: string
  android_hash?: string
  not_after?: string
  pem_path?: string
  cer_path?: string
  can_auto_install: boolean
  detail?: string
}

export interface MitmRuntimeEnvGuides {
  powershell: string
  bash: string
  java: string
  android: string
}

export interface MitmCAPortalURL {
  interface: string
  ip: string
  url: string
  qr_data_url: string
}

export interface MitmCAPortalStatus {
  running: boolean
  port?: number
  expires_at?: string
  urls?: MitmCAPortalURL[]
}

export interface MitmCAInfoResponse {
  status: MitmCATrustStatus
  guides: MitmRuntimeEnvGuides
  portal: MitmCAPortalStatus
}

export async function fetchMitmCAInfo(): Promise<MitmCAInfoResponse> {
  const { data } = await api.get<MitmCAInfoResponse>('/mitm/ca/info')
  return data
}

export async function installMitmCA(): Promise<MitmCAInfoResponse> {
  const { data } = await api.post<MitmCAInfoResponse>('/mitm/ca/install')
  return data
}

export async function uninstallMitmCA(): Promise<MitmCAInfoResponse> {
  const { data } = await api.post<MitmCAInfoResponse>('/mitm/ca/uninstall')
  return data
}

export async function startMitmCAPortal(): Promise<MitmCAPortalStatus> {
  const { data } = await api.post<MitmCAPortalStatus>('/mitm/ca/portal/start')
  return data
}

export async function stopMitmCAPortal(): Promise<MitmCAPortalStatus> {
  const { data } = await api.post<MitmCAPortalStatus>('/mitm/ca/portal/stop')
  return data
}

export async function addMitmIgnoreHost(host: string): Promise<MitmProfile> {
  const { data } = await api.post<MitmProfile>('/mitm/ignore-host', { host })
  return data
}

export async function exportMitmCABase64(kind: 'cert' | 'bundle' = 'cert'): Promise<string> {
  const { data } = await api.get<{ content: string }>('/mitm/ca.base64', { params: { kind } })
  return data.content
}

export async function importMitmCA(content: string, password = ''): Promise<MitmProfile> {
  const { data } = await api.post<MitmProfile>('/mitm/ca/import', { content, password })
  return data
}

export async function resetMitmCA(): Promise<MitmProfile> {
  const { data } = await api.post<MitmProfile>('/mitm/ca/reset')
  return data
}

export async function parseMitmHostCert(
  content: string,
  password = '',
): Promise<{ cert_pem: string; key_pem: string }> {
  const { data } = await api.post<{ cert_pem: string; key_pem: string }>('/mitm/host-cert/parse', {
    content,
    password,
  })
  return data
}

export interface MitmFlowSummary {
  id: string
  method: string
  url: string
  host: string
  protocol?: string
  outbound_tag?: string
  content_type?: string
  status_code?: number
  req_size: number
  resp_size: number
  duration_ms?: number
  started_at: string
  error?: string
  tls_failed?: boolean
  matched_rules?: string[]
  replayed?: boolean
}

export interface MitmFlowDetail extends MitmFlowSummary {
  req_headers?: Record<string, string[]>
  resp_headers?: Record<string, string[]>
  req_body?: string
  resp_body?: string
  req_body_truncated?: boolean
  resp_body_truncated?: boolean
  req_content_type?: string
  resp_content_type?: string
  req_encoding?: string
  resp_encoding?: string
  req_charset?: string
  resp_charset?: string
  req_binary?: boolean
  resp_binary?: boolean
}

export interface MitmFlowFilter {
  q?: string
  host?: string
  path?: string
  method?: string
  status?: string
  outbound_tag?: string
  content_type?: string
  min_duration_ms?: number
  only_matched?: boolean
  limit?: number
  offset?: number
}

export interface MitmReplayRequest {
  flow_id?: string
  method?: string
  url: string
  headers?: Record<string, string[]>
  body?: string
  timeout_sec?: number
}

export async function listMitmFlows(
  filter: MitmFlowFilter = {},
): Promise<{ flows: MitmFlowSummary[]; total: number; filtered: number }> {
  const params: Record<string, string | number | boolean> = {}
  if (filter.q) params.q = filter.q
  if (filter.host) params.host = filter.host
  if (filter.path) params.path = filter.path
  if (filter.method) params.method = filter.method
  if (filter.status) params.status = filter.status
  if (filter.outbound_tag) params.outbound_tag = filter.outbound_tag
  if (filter.content_type) params.content_type = filter.content_type
  if (filter.min_duration_ms && filter.min_duration_ms > 0) params.min_duration_ms = filter.min_duration_ms
  if (filter.only_matched) params.only_matched = true
  if (filter.limit) params.limit = filter.limit
  if (filter.offset) params.offset = filter.offset
  const { data } = await api.get<{ flows: MitmFlowSummary[]; total: number; filtered: number }>('/mitm/flows', {
    params,
  })
  return {
    flows: data.flows ?? [],
    total: data.total ?? 0,
    filtered: data.filtered ?? (data.flows?.length ?? 0),
  }
}

export async function fetchMitmFlows(): Promise<MitmFlowSummary[]> {
  const res = await listMitmFlows({ limit: 500 })
  return res.flows
}

export async function fetchMitmFlow(id: string, full = false): Promise<MitmFlowDetail> {
  const { data } = await api.get<MitmFlowDetail>(`/mitm/flows/${encodeURIComponent(id)}`, {
    params: full ? { full: 1 } : undefined,
  })
  return data
}

export async function getMitmFlowCurl(id: string, shell: 'bash' | 'powershell' = 'bash'): Promise<string> {
  const { data } = await api.get<{ curl: string }>(`/mitm/flows/${encodeURIComponent(id)}/curl`, {
    params: { shell },
  })
  return data.curl
}

export function mitmFlowsExportHarURL(filter: MitmFlowFilter = {}): string {
  const sp = new URLSearchParams()
  if (filter.q) sp.set('q', filter.q)
  if (filter.host) sp.set('host', filter.host)
  if (filter.outbound_tag) sp.set('outbound_tag', filter.outbound_tag)
  if (filter.method) sp.set('method', filter.method)
  if (filter.status) sp.set('status', filter.status)
  if (filter.only_matched) sp.set('only_matched', '1')
  const qs = sp.toString()
  return qs ? `/api/mitm/flows/export.har?${qs}` : '/api/mitm/flows/export.har'
}

export function mitmFlowBodyDownloadURL(id: string, side: 'req' | 'resp' = 'resp'): string {
  return `/api/mitm/flows/${encodeURIComponent(id)}/body?side=${side}&download=1`
}

export async function replayMitmFlow(req: MitmReplayRequest): Promise<MitmFlowDetail> {
  const { data } = await api.post<MitmFlowDetail>('/mitm/replay', req)
  return data
}

export async function clearMitmFlows(): Promise<void> {
  await api.delete('/mitm/flows')
}

export async function clearFaults(): Promise<void> {
  await api.post('/faults/clear')
}

export async function fetchFaultCopy(i: number): Promise<string> {
  const { data } = await api.get<{ text: string }>('/faults/copy', { params: { i } })
  return data.text
}

export interface DiagnoseCheck {
  id: string
  section?: string
  title: string
  ok: boolean
  level: 'ok' | 'warn' | 'fail' | string
  detail: string
  details?: string[]
  hint?: string
  elapsed?: string
}

export interface DiagnoseReport {
  ok: boolean
  summary: string
  verdict?: string
  cause?: string
  fix?: string
  checks: DiagnoseCheck[]
}

export async function runDiagnose(): Promise<DiagnoseReport> {
  // 后端单项/整体已有超时；前端再兜一层，避免卡顿时页面一直转圈
  const { data } = await api.post<DiagnoseReport>('/diagnose', null, { timeout: 25000 })
  return data
}

export interface AutostartStatus {
  elevated: boolean
  installed: boolean
  restarting?: boolean
  message?: string
}

export async function waitForElevatedReady(timeoutMs = 15000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 600))
    try {
      const s = await fetchStatus()
      if (s.elevated) return true
    } catch {
      // 切换实例期间连接短暂中断属于正常现象
    }
  }
  return false
}

export async function fetchAutostart(): Promise<AutostartStatus> {
  const { data } = await api.get<AutostartStatus>('/autostart')
  return data
}

export async function installAutostart(): Promise<AutostartStatus> {
  const { data } = await api.post<AutostartStatus>('/autostart/install')
  return data
}

export async function uninstallAutostart(): Promise<AutostartStatus> {
  const { data } = await api.post<AutostartStatus>('/autostart/uninstall')
  return data
}

export type ProcessPriorityLevel = 'high' | 'above_normal' | 'normal'

export async function setProcessPriority(priority: ProcessPriorityLevel): Promise<{
  ok: boolean
  priority: ProcessPriorityLevel
  current: string
  ecoqos_disabled: boolean
}> {
  const { data } = await api.post('/process/priority', { priority })
  return data
}

export async function relaunchAutostart(): Promise<AutostartStatus> {
  const { data } = await api.post<AutostartStatus>('/autostart/relaunch')
  return data
}

export interface DomainRouteRequestItem {
  client_req_id: string
  request_id?: string
  domains: string[]
  remark?: string
  status: string
  reject_reason?: string
  added?: number
  skipped?: number
  route_names?: string[]
  created_at: string
  updated_at: string
  last_error?: string
}

export async function fetchDomainRouteRequests(): Promise<DomainRouteRequestItem[]> {
  const { data } = await api.get<{ items: DomainRouteRequestItem[] }>('/domain-route-requests')
  return data.items ?? []
}

export async function submitDomainRouteRequest(text: string, remark = ''): Promise<DomainRouteRequestItem> {
  const { data } = await api.post<DomainRouteRequestItem>('/domain-route-requests', { text, remark })
  return data
}

export async function flushDomainRouteRequests(): Promise<{ flushed: number; items: DomainRouteRequestItem[]; error?: string }> {
  const { data } = await api.post<{ flushed: number; items: DomainRouteRequestItem[]; error?: string }>(
    '/domain-route-requests/flush',
  )
  return data
}

export interface TunTopology {
  tun_enabled: boolean
  tun_use: boolean
  owner_key?: string
  bind_interface?: string
  tun_ipv4?: string
  routing_mode: 'whitelist' | 'blacklist' | 'inactive'
  catch_all_outbound?: string
  primary_proxy_outbound?: string
  bypass: {
    rocket_server: boolean
    rocket_hosts?: string[]
    lan: boolean
    loopback: boolean
    cn_dns_hosts?: string[]
    outbound_hosts_count: number
    extra_hosts?: string[]
    true_resolve_domains_count: number
  }
  dns: {
    query_strategy: string
    fakedns_pool: string
    cn_resolvers: string[]
    fakedns_domains_count: number
    fakedns_sample?: string[]
    remote_resolver?: string
    remote_via_proxy: boolean
  }
  rules_summary: {
    proxy_rule_count: number
    proxy_domain_tokens: number
    direct_rule_count: number
    block_quic: boolean
    outbounds_used?: string[]
  }
}

export async function fetchTunTopology(): Promise<TunTopology> {
  const { data } = await api.get<TunTopology>('/tun/topology')
  return data
}

export interface FlowEntrypoint {
  id: string
  server_key: string
  tag: string
  protocol: string
  kind: 'tun' | 'proxy' | 'mapping' | 'reverse' | 'internal' | 'other'
  listen?: string
  fixed_target?: string
  default_network?: 'tcp' | 'udp'
  is_tun_owner?: boolean
  preview?: boolean
}

export type FlowNodeTone =
  | 'inbound'
  | 'bypass'
  | 'rewrite'
  | 'dns'
  | 'route'
  | 'loopback'
  | 'mitm'
  | 'proxy'
  | 'direct'
  | 'block'
  | 'egress'

export interface FlowTraceNode {
  id: string
  stage: string
  title: string
  subtitle?: string
  badges?: string[]
  tone: FlowNodeTone
}

export interface FlowEvaluatedRule {
  index: number
  hop: number
  inbound_filter: string
  condition: string
  outbound_tag: string
  matched: boolean
  skip_reason?: string
}

export interface FlowTraceRequest {
  server_key?: string
  inbound_tag?: string
  target?: string
  network?: 'tcp' | 'udp'
  port?: number
  resolve_ip?: boolean
}

export interface FlowTraceResponse {
  server_key: string
  inbound_tag: string
  input: string
  effective_host: string
  effective_port: number
  network: 'tcp' | 'udp'
  is_ip: boolean
  resolved_ips?: string[]
  final_kind: 'bypass' | 'direct' | 'proxy' | 'block' | 'dns'
  final_outbound?: string
  summary: string
  source: 'live_router' | 'static_rules'
  elapsed_us: number
  nodes: FlowTraceNode[]
  rules?: FlowEvaluatedRule[]
}

export async function fetchFlowEntrypoints(): Promise<FlowEntrypoint[]> {
  const { data } = await api.get<{ items: FlowEntrypoint[] }>('/flow/entrypoints')
  return data.items ?? []
}

export async function traceFlow(req: FlowTraceRequest): Promise<FlowTraceResponse> {
  const { data } = await api.post<FlowTraceResponse>('/flow/trace', req)
  return data
}

export type LogCategory = 'error' | 'tun' | 'dns' | 'perf' | 'system'

export interface LogTailLine {
  raw: string
  time?: string
  message: string
  category: LogCategory
}

export interface LogTailResponse {
  file_path: string
  file_size: number
  truncated: boolean
  suppressed_total: number
  dropped_total: number
  lines: LogTailLine[]
}

export async function fetchLogTail(lines = 400): Promise<LogTailResponse> {
  const { data } = await api.get<LogTailResponse>('/logs/tail', { params: { lines } })
  return data
}
