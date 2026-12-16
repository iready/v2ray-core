// 服务端下发配置的流水线数据模型：把一份 v2fly JSON 收敛成
// 入站 → DNS → 路由 → 出站 → 穿透 五个阶段 + 高级(raw)，供编排画布使用。
// 形态对齐 rocket-service 的 config-flow-model（stageMeta + stepsFor）。

export interface V2flyInbound {
  tag?: string;
  protocol?: string;
  listen?: string;
  port?: number | string;
  settings?: Record<string, unknown>;
  streamSettings?: Record<string, unknown>;
}

export interface V2flyOutbound {
  tag?: string;
  protocol?: string;
  settings?: {
    servers?: Array<{
      address?: string;
      port?: number | string;
      password?: string;
      [k: string]: unknown;
    }>;
    vnext?: Array<{
      address?: string;
      port?: number | string;
      users?: Array<Record<string, unknown>>;
      [k: string]: unknown;
    }>;
    [k: string]: unknown;
  };
  streamSettings?: Record<string, unknown>;
  [k: string]: unknown;
}

export interface V2flyRouteRule {
  outboundTag?: string;
  inboundTag?: string[] | string;
  domain?: string[] | string;
  ip?: string[] | string;
  port?: string | number;
  network?: string;
  [k: string]: unknown;
}

export interface V2flyDnsServer {
  address?: string;
  domains?: string[];
  skipFallback?: boolean;
  tag?: string;
  [k: string]: unknown;
}

export type V2flyDnsServerEntry = string | V2flyDnsServer;

export interface V2flyConfig {
  log?: Record<string, unknown>;
  dns?: {
    queryStrategy?: string;
    servers?: V2flyDnsServerEntry[];
    fakedns?: unknown[];
  };
  inbounds?: V2flyInbound[];
  outbounds?: V2flyOutbound[];
  routing?: { domainStrategy?: string; rules?: V2flyRouteRule[] };
  reverse?: { bridges?: unknown[]; portals?: unknown[] };
  services?: Record<string, unknown>;
  [k: string]: unknown;
}

export function normalizeDnsServer(
  entry: V2flyDnsServerEntry | undefined,
): V2flyDnsServer {
  if (typeof entry === "string") return { address: entry };
  if (entry && typeof entry === "object") return entry;
  return {};
}

export type StageTone = "in" | "dns" | "route" | "out" | "rev" | "raw";
export type StepTone =
  "in" | "dns" | "route" | "out" | "rev" | "raw" | "direct" | "block" | "proxy";

export interface StageMeta {
  id: StageTone;
  title: string;
  summary: string;
  count: number;
  muted: boolean;
  tone: StageTone;
}

export interface FlowStep {
  kind: "inbound" | "dns" | "rule" | "outbound" | "reverse" | "raw";
  index: number;
  tone: StepTone;
  title: string;
  sub: string;
  label: string;
}

const LOCAL_OUT_PROTOCOLS = ["freedom", "blackhole", "dns", "loopback"];
const PROXY_INBOUND_PROTOCOLS = new Set(["http", "socks", "mixed"]);

export function asObject(v: unknown): V2flyConfig | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  return v as V2flyConfig;
}

export function parseConfigJSON(text?: string): V2flyConfig | null {
  if (!text || !text.trim()) return null;
  try {
    return asObject(JSON.parse(text));
  } catch {
    return null;
  }
}

function asArray<T>(v: T[] | string | undefined): T[] {
  if (Array.isArray(v)) return v;
  if (typeof v === "string" && v.trim()) return [v as unknown as T];
  return [];
}

export function outboundTone(tag?: string, protocol?: string): StepTone {
  const p = String(protocol || "").toLowerCase();
  if (p === "freedom") return "direct";
  if (p === "blackhole") return "block";
  if (p === "dns") return "dns";
  const t = String(tag || "").toLowerCase();
  if (t === "direct" || t === "freedom") return "direct";
  if (t === "block" || t === "blackhole") return "block";
  if (t === "dns-out" || t === "dns") return "dns";
  return "proxy";
}

function outboundEndpoint(ob: V2flyOutbound): {
  address?: string;
  port?: number | string;
} {
  const s = ob.settings || {};
  const server = (s.servers || [])[0] || (s.vnext || [])[0];
  return server || {};
}

export function inboundSub(ib: V2flyInbound): string {
  const bits: string[] = [];
  if (ib.listen) bits.push(ib.listen);
  if (ib.port != null && ib.port !== "") bits.push(`:${ib.port}`);
  const network = String(
    (ib.streamSettings as { network?: string } | undefined)?.network || "",
  ).toLowerCase();
  if (network) bits.push(network);
  return bits.join(" ") || ib.protocol || "";
}

export function ruleHint(r: V2flyRouteRule): string {
  const domains = asArray<string>(r.domain);
  const ips = asArray<string>(r.ip);
  const inbounds = asArray<string>(r.inboundTag);
  let hint = domains[0] || ips[0] || "";
  if (!hint && inbounds.length) hint = "入口 " + inbounds.join(",");
  if (!hint && r.port) hint = "端口 " + r.port;
  if (!hint) hint = "默认匹配";
  return hint.length > 36 ? hint.slice(0, 34) + "…" : hint;
}

export function stageMeta(cfg: V2flyConfig | null): StageMeta[] {
  if (!cfg) return [];
  const ib = cfg.inbounds || [];
  const rules = cfg.routing?.rules || [];
  const ob = cfg.outbounds || [];
  const dnsServers = cfg.dns?.servers || [];
  const bridges = cfg.reverse?.bridges || [];
  const portals = cfg.reverse?.portals || [];
  const ibSummary =
    ib
      .slice(0, 3)
      .map((x) =>
        x.port != null
          ? `${x.tag || x.protocol || "?"}:${x.port}`
          : x.tag || "?",
      )
      .join(" · ") || "无入站";
  const proxyOb = ob.find(
    (o) => !LOCAL_OUT_PROTOCOLS.includes((o.protocol || "").toLowerCase()),
  );
  let obSummary = `${ob.length} 个出站`;
  if (proxyOb) {
    const ep = outboundEndpoint(proxyOb);
    obSummary = `${proxyOb.tag || "proxy"}${ep.address ? ` · ${ep.address}${ep.port ? ":" + ep.port : ""}` : ""}`;
  }
  const dnsStrategy = cfg.dns?.queryStrategy || "UseIPv4";
  const dnsSummary = dnsServers.length
    ? `${dnsServers.length} 台 · ${dnsStrategy}`
    : `未配置 · ${dnsStrategy}`;
  const hasTun = !!(cfg.services && cfg.services.tun);
  return [
    {
      id: "in",
      title: "入站",
      summary: ibSummary + (hasTun ? " · TUN" : ""),
      count: ib.length,
      muted: !ib.length,
      tone: "in",
    },
    {
      id: "dns",
      title: "DNS",
      summary: dnsSummary,
      count: dnsServers.length,
      muted: !dnsServers.length,
      tone: "dns",
    },
    {
      id: "route",
      title: "路由",
      summary: `${rules.length} 条规则 · 自上而下`,
      count: rules.length,
      muted: !rules.length,
      tone: "route",
    },
    {
      id: "out",
      title: "出站",
      summary: obSummary,
      count: ob.length,
      muted: !ob.length,
      tone: "out",
    },
    {
      id: "rev",
      title: "穿透",
      summary:
        !bridges.length && !portals.length
          ? "未启用"
          : `Bridge ${bridges.length} · Portal ${portals.length}`,
      count: bridges.length + portals.length,
      muted: !bridges.length && !portals.length,
      tone: "rev",
    },
    {
      id: "raw",
      title: "高级",
      summary: "完整 JSON",
      count: 0,
      muted: false,
      tone: "raw",
    },
  ];
}

export function stepsFor(
  cfg: V2flyConfig | null,
  stageId: StageTone,
): FlowStep[] {
  if (!cfg) return [];
  if (stageId === "in") {
    return (cfg.inbounds || []).map((ib, i) => ({
      kind: "inbound",
      index: i,
      tone: "in",
      title: ib.tag || `入站 ${i + 1}`,
      sub: inboundSub(ib),
      label: `${ib.tag || "入站"} · ${ib.protocol || ""}${ib.port != null ? ` :${ib.port}` : ""}`,
    }));
  }
  if (stageId === "dns") {
    return (cfg.dns?.servers || []).map((raw, i) => {
      const s = normalizeDnsServer(raw);
      const addr = s.address || "(空地址)";
      const domains = s.domains || [];
      return {
        kind: "dns",
        index: i,
        tone: "dns",
        title: addr,
        sub: domains.length ? domains.slice(0, 2).join(", ") : "默认解析",
        label: addr,
      };
    });
  }
  if (stageId === "route") {
    return (cfg.routing?.rules || []).map((r, i) => {
      const out = r.outboundTag || "?";
      const hint = ruleHint(r);
      return {
        kind: "rule",
        index: i,
        tone: outboundTone(out),
        title: out,
        sub: hint,
        label: `${out} ← ${hint}`,
      };
    });
  }
  if (stageId === "out") {
    return (cfg.outbounds || []).map((ob, i) => {
      const protocol = (ob.protocol || "").toLowerCase();
      const isLocal = LOCAL_OUT_PROTOCOLS.includes(protocol);
      const ep = outboundEndpoint(ob);
      return {
        kind: "outbound",
        index: i,
        tone: outboundTone(ob.tag, ob.protocol),
        title: ob.tag || `出站 ${i + 1}`,
        sub: isLocal
          ? protocol || "local"
          : `${ep.address || "未填地址"}${ep.port ? ":" + ep.port : ""} · ${protocol}`,
        label: `${ob.tag || "出站"} · ${protocol}`,
      };
    });
  }
  if (stageId === "rev") {
    const bridges = cfg.reverse?.bridges || [];
    const portals = cfg.reverse?.portals || [];
    return [
      ...bridges.map((_, i) => ({
        kind: "reverse" as const,
        index: i,
        tone: "rev" as StepTone,
        title: `Bridge ${i + 1}`,
        sub: "反向桥",
        label: `Bridge ${i + 1}`,
      })),
      ...portals.map((_, i) => ({
        kind: "reverse" as const,
        index: bridges.length + i,
        tone: "rev" as StepTone,
        title: `Portal ${i + 1}`,
        sub: "反向入口",
        label: `Portal ${i + 1}`,
      })),
    ];
  }
  return [];
}

// ---------------------------------------------------------------------------
// 编辑能力：对一份 config 做不可变变更。所有函数返回新对象，不改入参，
// 便于前端做 dirty 比对与撤销。
// ---------------------------------------------------------------------------

export function cloneConfig(cfg: V2flyConfig): V2flyConfig {
  return JSON.parse(JSON.stringify(cfg)) as V2flyConfig;
}

function ensureArray<T>(v: T[] | undefined): T[] {
  return Array.isArray(v) ? v : [];
}

// 多行/逗号分隔的文本 → 去空白数组。
function lines(text: string): string[] {
  return String(text || "")
    .split(/\r?\n|,/)
    .map((s) => s.trim())
    .filter(Boolean);
}

// 按阶段新增一个空条目，返回新 config。
export function addStep(cfg: V2flyConfig, stageId: StageTone): V2flyConfig {
  const next = cloneConfig(cfg);
  if (stageId === "in") {
    next.inbounds = ensureArray(next.inbounds);
    const n = next.inbounds.length + 1;
    next.inbounds.push({
      tag: `in_${n}`,
      protocol: "socks",
      listen: "127.0.0.1",
      port: 1080 + n,
      settings: { udp: true },
    });
    return next;
  }
  if (stageId === "dns") {
    next.dns = next.dns || {};
    next.dns.servers = ensureArray(next.dns.servers);
    next.dns.servers.push({ address: "223.5.5.5" });
    return next;
  }
  if (stageId === "route") {
    next.routing = next.routing || { rules: [] };
    next.routing.rules = ensureArray(next.routing.rules);
    next.routing.rules.push({
      type: "field",
      domain: [""],
      outboundTag: "direct",
    });
    return next;
  }
  if (stageId === "out") {
    next.outbounds = ensureArray(next.outbounds);
    const n = next.outbounds.length + 1;
    next.outbounds.push({ tag: `out_${n}`, protocol: "freedom", settings: {} });
    return next;
  }
  if (stageId === "rev") {
    next.reverse = next.reverse || { bridges: [], portals: [] };
    next.reverse.bridges = ensureArray(next.reverse.bridges);
    next.reverse.bridges.push({
      tag: `bridge_${next.reverse.bridges.length + 1}`,
      domain: "",
    });
    return next;
  }
  return next;
}

// 删除某阶段的第 index 个条目。
export function removeStep(
  cfg: V2flyConfig,
  stageId: StageTone,
  index: number,
): V2flyConfig {
  const next = cloneConfig(cfg);
  const drop = <T>(list: T[] | undefined): T[] =>
    ensureArray(list).filter((_, i) => i !== index);
  if (stageId === "in") next.inbounds = drop(next.inbounds);
  else if (stageId === "dns" && next.dns)
    next.dns.servers = drop(next.dns.servers);
  else if (stageId === "route" && next.routing)
    next.routing.rules = drop(next.routing.rules);
  else if (stageId === "out") next.outbounds = drop(next.outbounds);
  else if (stageId === "rev" && next.reverse) {
    // 穿透是 bridges + portals 拼接，index 落在哪一段就删哪一段。
    const bridges = ensureArray(next.reverse.bridges);
    if (index < bridges.length)
      next.reverse.bridges = bridges.filter((_, i) => i !== index);
    else
      next.reverse.portals = ensureArray(next.reverse.portals).filter(
        (_, i) => i !== index - bridges.length,
      );
  }
  return next;
}

// 上移/下移，顺序即生效顺序（路由尤其敏感）。
export function moveStep(
  cfg: V2flyConfig,
  stageId: StageTone,
  index: number,
  delta: number,
): V2flyConfig {
  const next = cloneConfig(cfg);
  const swap = <T>(list: T[] | undefined): T[] => {
    const arr = ensureArray(list);
    const to = index + delta;
    if (to < 0 || to >= arr.length) return arr;
    const copy = [...arr];
    const tmp = copy[index];
    copy[index] = copy[to];
    copy[to] = tmp;
    return copy;
  };
  if (stageId === "in") next.inbounds = swap(next.inbounds);
  else if (stageId === "dns" && next.dns)
    next.dns.servers = swap(next.dns.servers);
  else if (stageId === "route" && next.routing)
    next.routing.rules = swap(next.routing.rules);
  else if (stageId === "out") next.outbounds = swap(next.outbounds);
  return next;
}

// 就地修改某阶段第 index 个条目：patch 接收该条目的浅拷贝。
export function patchStep(
  cfg: V2flyConfig,
  stageId: StageTone,
  index: number,
  patch: Record<string, unknown>,
): V2flyConfig {
  const next = cloneConfig(cfg);
  const apply = <T extends Record<string, unknown>>(
    list: T[] | undefined,
  ): T[] =>
    ensureArray(list).map((item, i) =>
      i === index ? ({ ...item, ...patch } as T) : item,
    );
  if (stageId === "in") next.inbounds = apply(next.inbounds as never) as never;
  else if (stageId === "dns" && next.dns) {
    next.dns.servers = apply(next.dns.servers as never) as never;
  } else if (stageId === "route" && next.routing) {
    next.routing.rules = apply(next.routing.rules as never) as never;
  } else if (stageId === "out")
    next.outbounds = apply(next.outbounds as never) as never;
  return next;
}

// ---------------------------------------------------------------------------
// 直连快捷操作：对齐 rocket-service 的「加入直连 / 加入网段」。
// 新规则插在桥接规则之后、其余规则之前，保证优先于代理规则命中。
// ---------------------------------------------------------------------------

function ensureDirectOutbound(cfg: V2flyConfig): V2flyConfig {
  const outs = ensureArray(cfg.outbounds);
  if (outs.some((o) => o && o.tag === "direct")) return cfg;
  cfg.outbounds = [
    ...outs,
    { tag: "direct", protocol: "freedom", settings: {} },
  ];
  return cfg;
}

function bridgeMatchers(cfg: V2flyConfig): {
  tags: Set<string>;
  domains: Set<string>;
} {
  const tags = new Set<string>();
  const domains = new Set<string>();
  const bridges = Array.isArray(cfg.reverse?.bridges)
    ? cfg.reverse.bridges
    : [];
  for (const b of bridges) {
    if (!b || typeof b !== "object") continue;
    const rec = b as Record<string, unknown>;
    const tag = String(rec.tag || "").trim();
    const domain = String(rec.domain || "").trim();
    if (tag) tags.add(tag);
    if (domain) domains.add(domain);
  }
  return { tags, domains };
}

// 桥接/穿透规则必须留在最前面，直连规则插在这之后。
function directInsertIndex(cfg: V2flyConfig, rules: V2flyRouteRule[]): number {
  const { tags: bridgeTags, domains: bridgeDomains } = bridgeMatchers(cfg);
  let n = 0;
  for (const r of rules) {
    if (!r || typeof r !== "object") break;
    const inbound = asArray<string>(r.inboundTag);
    const ruleDomains = asArray<string>(r.domain);
    const isBridge =
      inbound.some((t) => bridgeTags.has(String(t).trim())) ||
      ruleDomains.some((d) => {
        const raw = String(d).trim();
        const bare = raw.replace(/^(full|domain|regexp|keyword):/, "");
        return bridgeDomains.has(raw) || bridgeDomains.has(bare);
      });
    if (!isBridge) break;
    n++;
  }
  return n;
}

// 代理入站 tag：由入站列表与 services.tun.tag 动态推导，排除穿透桥接入站。
function proxyInboundTags(cfg: V2flyConfig): string[] {
  const { tags: bridgeTags } = bridgeMatchers(cfg);
  const tunTag = String(
    ((cfg.services as Record<string, unknown> | undefined)?.tun as
      | { tag?: unknown }
      | undefined)?.tag || "",
  ).trim();
  return ensureArray(cfg.inbounds)
    .map((ib) => ({
      tag: String(ib?.tag || "").trim(),
      proto: String(ib?.protocol || "").trim().toLowerCase(),
    }))
    .filter(
      ({ tag, proto }) =>
        tag !== "" &&
        !bridgeTags.has(tag) &&
        (PROXY_INBOUND_PROTOCOLS.has(proto) || (tunTag !== "" && tag === tunTag)),
    )
    .map(({ tag }) => tag);
}

// 加入直连域名。重复时返回原对象（调用方可据此提示「已存在」）。
export function addDirectDomain(
  cfg: V2flyConfig,
  host: string,
): { config: V2flyConfig; added: boolean; index: number } {
  const clean = String(host || "")
    .trim()
    .replace(/^https?:\/\//, "")
    .split("/")[0]
    .trim();
  if (!clean) return { config: cfg, added: false, index: -1 };
  const next = ensureDirectOutbound(cloneConfig(cfg));
  next.routing = next.routing || { rules: [] };
  const rules = ensureArray(next.routing.rules);
  const exists = rules.some(
    (r) =>
      r?.outboundTag === "direct" &&
      asArray<string>(r.domain).some(
        (d) => d === `full:${clean}` || d === `domain:${clean}`,
      ),
  );
  if (exists) {
    return {
      config: next,
      added: false,
      index: rules.findIndex((r) => r?.outboundTag === "direct"),
    };
  }
  const rule: V2flyRouteRule = {
    type: "field",
    domain: [`full:${clean}`, `domain:${clean}`],
    outboundTag: "direct",
  };
  const tags = proxyInboundTags(next);
  if (tags.length) rule.inboundTag = tags;
  const at = directInsertIndex(next, rules);
  next.routing.rules = [...rules.slice(0, at), rule, ...rules.slice(at)];
  return { config: next, added: true, index: at };
}

// 加入直连网段（CIDR）。合法性与是否重复都返回标记，交给调用方提示。
export function addDirectCIDR(
  cfg: V2flyConfig,
  cidr: string,
): { config: V2flyConfig; added: boolean; index: number } {
  const clean = String(cidr || "").trim();
  if (!/^[0-9a-fA-F:.]+(\/\d{1,3})?$/.test(clean))
    return { config: cfg, added: false, index: -1 };
  const next = ensureDirectOutbound(cloneConfig(cfg));
  next.routing = next.routing || { rules: [] };
  const rules = ensureArray(next.routing.rules);
  const exists = rules.some(
    (r) => r?.outboundTag === "direct" && asArray<string>(r.ip).includes(clean),
  );
  if (exists) {
    return {
      config: next,
      added: false,
      index: rules.findIndex(
        (r) =>
          r?.outboundTag === "direct" && asArray<string>(r.ip).includes(clean),
      ),
    };
  }
  const rule: V2flyRouteRule = {
    type: "field",
    ip: [clean],
    outboundTag: "direct",
  };
  const tags = proxyInboundTags(next);
  if (tags.length) rule.inboundTag = tags;
  const at = directInsertIndex(next, rules);
  next.routing.rules = [...rules.slice(0, at), rule, ...rules.slice(at)];
  return { config: next, added: true, index: at };
}

// 修改一个路由规则的某几个字段；空值即删除该字段，避免留空数组。
export function patchRule(
  cfg: V2flyConfig,
  index: number,
  patch: {
    outboundTag?: string;
    inboundTag?: string;
    domain?: string;
    ip?: string;
    port?: string;
    network?: string;
  },
): V2flyConfig {
  const next = cloneConfig(cfg);
  const rules = ensureArray(next.routing?.rules);
  const cur = rules[index];
  if (!cur) return next;
  const rule: V2flyRouteRule = { ...cur, type: "field" };
  if (patch.outboundTag != null) rule.outboundTag = patch.outboundTag.trim();
  if (patch.inboundTag != null) {
    const v = lines(patch.inboundTag);
    if (v.length) rule.inboundTag = v;
    else delete rule.inboundTag;
  }
  if (patch.domain != null) {
    const v = lines(patch.domain);
    if (v.length) rule.domain = v;
    else delete rule.domain;
  }
  if (patch.ip != null) {
    const v = lines(patch.ip);
    if (v.length) rule.ip = v;
    else delete rule.ip;
  }
  if (patch.port != null) {
    const v = patch.port.trim();
    if (v) rule.port = v;
    else delete rule.port;
  }
  if (patch.network != null) {
    if (patch.network) rule.network = patch.network;
    else delete rule.network;
  }
  next.routing = {
    ...(next.routing || {}),
    rules: rules.map((r, i) => (i === index ? rule : r)),
  };
  return next;
}

// 路由全局策略（domainStrategy）
export function setRoutingStrategy(
  cfg: V2flyConfig,
  strategy: string,
): V2flyConfig {
  const next = cloneConfig(cfg);
  next.routing = {
    ...(next.routing || { rules: [] }),
    domainStrategy: strategy || undefined,
  };
  return next;
}

// DNS 查询策略
export function setDNSStrategy(
  cfg: V2flyConfig,
  strategy: string,
): V2flyConfig {
  const next = cloneConfig(cfg);
  next.dns = { ...(next.dns || {}), queryStrategy: strategy || undefined };
  return next;
}

export interface DnsServerPatch {
  address?: string;
  domains?: string;
  skipFallback?: boolean;
}

// 修改 DNS server 字段：兼容纯字符串与对象条目，保留其余扩展字段。
export function patchDNSServerFields(
  cfg: V2flyConfig,
  index: number,
  patch: DnsServerPatch,
): V2flyConfig {
  const next = cloneConfig(cfg);
  next.dns = next.dns || {};
  const servers = ensureArray(next.dns.servers);
  const base: V2flyDnsServer = { ...normalizeDnsServer(servers[index]) };
  if (patch.address != null) {
    base.address = patch.address.trim();
  }
  if (patch.domains != null) {
    const domains = lines(patch.domains);
    if (domains.length) base.domains = domains;
    else delete base.domains;
  }
  if (patch.skipFallback != null) {
    if (patch.skipFallback) base.skipFallback = true;
    else delete base.skipFallback;
  }
  next.dns.servers = servers.map((s, i) => (i === index ? base : s));
  return next;
}

export function dnsServerLine(s: V2flyDnsServerEntry): string {
  const item = normalizeDnsServer(s);
  const domains = ensureArray(item.domains);
  return domains.length
    ? `${item.address || ""} | ${domains.join(",")}`
    : String(item.address || "");
}

function parseIPv4Octets(ip?: string): number[] | null {
  if (!ip) return null;
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map((p) => Number.parseInt(p, 10));
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return octets;
}

// TUN 模板开关与基础字段；默认地址从后端获取，不写死冲突私网段。
export function addTunTemplate(
  cfg: V2flyConfig,
  defaults?: { ipv4?: string; prefix?: number },
): V2flyConfig {
  const next = cloneConfig(cfg);
  next.services = { ...(next.services || {}) };
  const octets = parseIPv4Octets(defaults?.ipv4);
  const prefix =
    typeof defaults?.prefix === "number" &&
    defaults.prefix > 0 &&
    defaults.prefix <= 32
      ? defaults.prefix
      : undefined;
  const tun: Record<string, unknown> = {
    name: "tun0",
    tag: "tun-in",
    mtu: 1500,
    route_mode: "proxy_list",
    sniffingSettings: {
      enabled: true,
      metadataOnly: true,
      destinationOverride: ["fakedns", "http", "tls"],
    },
  };
  if (octets) {
    tun.ips = [prefix != null ? { ip: octets, prefix } : { ip: octets }];
  }
  next.services.tun = tun;
  return next;
}

export function removeTunTemplate(cfg: V2flyConfig): V2flyConfig {
  const next = cloneConfig(cfg);
  if (next.services) {
    const { tun: _drop, ...rest } = next.services as Record<string, unknown>;
    next.services = rest;
  }
  return next;
}

// 补一个 outbound 到末尾（出站阶段用，tag/protocol 用默认值便于直接改）。
export function appendProxyOutbound(cfg: V2flyConfig): {
  config: V2flyConfig;
  index: number;
} {
  const next = cloneConfig(cfg);
  const outs = ensureArray(next.outbounds);
  const created: V2flyOutbound = {
    tag: `proxy_${outs.length + 1}`,
    protocol: "trojan",
    settings: { servers: [{ address: "", port: 443, password: "" }] },
    streamSettings: {
      network: "tcp",
      security: "tls",
      tlsSettings: { allowInsecure: true },
    },
  };
  next.outbounds = [...outs, created];
  return { config: next, index: next.outbounds.length - 1 };
}
