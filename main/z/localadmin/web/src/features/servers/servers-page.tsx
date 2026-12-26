import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  ArrowDown,
  ArrowDownUp,
  ArrowRight,
  Braces,
  CircleUser,
  Globe2,
  Plus,
  RefreshCw,
  Route as RouteIcon,
  Save,
  Server,
  Share2,
  Trash2,
  Zap,
} from "lucide-react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import { syncEditableServersCount } from "@/lib/editable-servers-store";
import {
  apiErrorMessage,
  fetchMyEditableServer,
  fetchMyEditableServers,
  fetchStatus,
  saveMyEditableServer,
  type EditableServerDocument,
  type EditableServerSaveResult,
  type EditableServerSummary,
} from "@/api/client";
import {
  addDirectCIDR,
  addDirectDomain,
  addStep,
  appendProxyOutbound,
  asObject,
  moveStep,
  parseConfigJSON,
  patchDNSServerFields,
  patchRule,
  removeStep,
  removeTunTemplate,
  setDNSStrategy,
  setRoutingStrategy,
  stageMeta,
  stepsFor,
  type DnsServerPatch,
  type FlowStep,
  type StageTone,
  type V2flyConfig,
  type V2flyDnsServerEntry,
  type V2flyInbound,
  type V2flyOutbound,
  type V2flyRouteRule,
} from "./config-flow-model";
import {
  DnsForm,
  InboundForm,
  OutboundForm,
  ReverseForm,
  RuleForm,
  type InboundPatch,
  type OutboundPatch,
  type RulePatch,
} from "./step-forms";

const STAGE_ICONS: Record<StageTone, typeof Globe2> = {
  in: CircleUser,
  dns: Globe2,
  route: RouteIcon,
  out: ArrowDownUp,
  rev: Share2,
  raw: Braces,
};

const STAGE_TONE_CLASS: Record<StageTone, string> = {
  in: "border-sky-500/40 bg-sky-500/5",
  dns: "border-violet-500/40 bg-violet-500/5",
  route: "border-amber-500/40 bg-amber-500/5",
  out: "border-emerald-500/40 bg-emerald-500/5",
  rev: "border-pink-500/40 bg-pink-500/5",
  raw: "border-border bg-muted/40",
};

const STEP_TONE_CLASS: Record<string, string> = {
  in: "border-sky-500/40",
  dns: "border-violet-500/40",
  route: "border-amber-500/40",
  out: "border-emerald-500/40",
  rev: "border-pink-500/40",
  raw: "border-border",
  direct: "border-emerald-500/50",
  block: "border-red-500/50",
  proxy: "border-sky-500/50",
};

const STAGE_LABEL: Record<StageTone, string> = {
  in: "入站",
  dns: "DNS",
  route: "路由",
  out: "出站",
  rev: "穿透",
  raw: "高级",
};

// 每阶段的「添加」按钮文案，与 rocket-service 的 ADD_LABEL 对齐。
const ADD_LABEL: Record<StageTone, string> = {
  in: "添加入站",
  dns: "添加 DNS",
  route: "添加规则",
  out: "添加出站",
  rev: "添加 Bridge",
  raw: "编辑 JSON",
};

function pickStep(
  cfg: V2flyConfig | null,
  stage: StageTone,
  index: number | null,
) {
  if (!cfg || index == null) return null;
  if (stage === "in") return (cfg.inbounds?.[index] as V2flyInbound) ?? null;
  if (stage === "dns")
    return (cfg.dns?.servers?.[index] as V2flyDnsServerEntry) ?? null;
  if (stage === "route")
    return (cfg.routing?.rules?.[index] as V2flyRouteRule) ?? null;
  if (stage === "out") return (cfg.outbounds?.[index] as V2flyOutbound) ?? null;
  if (stage === "rev") {
    const bridges = cfg.reverse?.bridges || [];
    const portals = cfg.reverse?.portals || [];
    const item =
      index < bridges.length ? bridges[index] : portals[index - bridges.length];
    return (item as Record<string, unknown>) ?? null;
  }
  return null;
}

export default function ServersPage() {
  const [rows, setRows] = useState<EditableServerSummary[]>([]);
  const [owner, setOwner] = useState<{
    name: string;
    contact?: string;
    managed_by?: string;
  } | null>(null);
  const [doc, setDoc] = useState<EditableServerDocument | null>(null);
  const [draft, setDraft] = useState<V2flyConfig | null>(null);
  const [loadingRows, setLoadingRows] = useState(true);
  const [loadingDoc, setLoadingDoc] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [activeId, setActiveId] = useState("");
  const [stage, setStage] = useState<StageTone>("in");
  const [index, setIndex] = useState<number | null>(null);
  const [rawText, setRawText] = useState("");
  const [rawError, setRawError] = useState("");
  const [quickDomain, setQuickDomain] = useState("");
  const [quickCidr, setQuickCidr] = useState("");
  const [agentMode, setAgentMode] = useState<"remote" | "local" | null>(null);

  const dirty = useMemo(() => {
    if (!doc || !draft) return false;
    return JSON.stringify(draft) !== JSON.stringify(doc.config);
  }, [doc, draft]);

  const loadRows = useCallback(async () => {
    setLoadingRows(true);
    setError("");
    try {
      const status = await fetchStatus().catch(() => null);
      if (status?.mode === "local") {
        setAgentMode("local");
        setRows([]);
        setDoc(null);
        setDraft(null);
        syncEditableServersCount(0, "local");
        return;
      }
      setAgentMode("remote");
      const res = await fetchMyEditableServers();
      const nextRows = res.rows || [];
      setRows(nextRows);
      syncEditableServersCount(
        nextRows.length,
        status ? `${status.addr ?? ""}|${status.token_version ?? 0}` : undefined,
      );
      setOwner(res.owner || null);
      setActiveId((id) =>
        nextRows.some((r) => r.id === id) ? id : nextRows[0]?.id || "",
      );
    } catch (e: unknown) {
      setError(apiErrorMessage(e, "加载服务端列表失败"));
    } finally {
      setLoadingRows(false);
    }
  }, []);

  const loadDoc = useCallback(async (id: string) => {
    if (!id) {
      setDoc(null);
      setDraft(null);
      return;
    }
    setLoadingDoc(true);
    try {
      const d = await fetchMyEditableServer(id);
      const cfg = asObject(d.config) || {};
      setDoc(d);
      setDraft(cfg);
      setRawText(JSON.stringify(cfg, null, 2));
      setRawError("");
      setIndex(null);
    } catch (e: unknown) {
      toast.error(apiErrorMessage(e, "加载配置失败"));
      setDoc(null);
      setDraft(null);
    } finally {
      setLoadingDoc(false);
    }
  }, []);

  useEffect(() => {
    void loadRows();
  }, [loadRows]);

  useEffect(() => {
    void loadDoc(activeId);
  }, [activeId, loadDoc]);

  const stages = useMemo(() => stageMeta(draft), [draft]);
  const steps = useMemo(
    () => (stage === "raw" ? [] : stepsFor(draft, stage)),
    [draft, stage],
  );
  const outboundTags = useMemo(
    () => [
      ...(draft?.outbounds || [])
        .map((o) => String(o.tag || ""))
        .filter(Boolean),
      ...((draft?.reverse?.portals || []) as Array<{ tag?: string }>)
        .map((p) => String(p.tag || ""))
        .filter(Boolean),
    ],
    [draft],
  );
  const current = useMemo(
    () => pickStep(draft, stage, index),
    [draft, stage, index],
  );
  const hasTun = !!(
    draft?.services && (draft.services as Record<string, unknown>).tun
  );

  // 统一提交：写入草稿 + 同步 raw 视图。
  const commit = (next: V2flyConfig) => {
    setDraft(next);
    setRawText(JSON.stringify(next, null, 2));
    setRawError("");
  };

  const onInbound = (p: InboundPatch) => {
    if (!draft || index == null) return;
    const next = JSON.parse(JSON.stringify(draft)) as V2flyConfig;
    const list = next.inbounds || [];
    const cur = list[index];
    if (!cur) return;
    const item: V2flyInbound = { ...cur };
    if (p.tag != null) item.tag = p.tag.trim();
    if (p.protocol != null) item.protocol = p.protocol;
    if (p.listen != null) item.listen = p.listen.trim();
    if (p.port != null)
      item.port = p.port.trim() === "" ? undefined : Number(p.port) || p.port;
    list[index] = item;
    next.inbounds = list;
    commit(next);
  };

  const onDnsPatch = (patch: DnsServerPatch) => {
    if (!draft || index == null) return;
    commit(patchDNSServerFields(draft, index, patch));
  };

  const onRule = (p: RulePatch) => {
    if (!draft || index == null) return;
    commit(patchRule(draft, index, p));
  };

  const onOutbound = (p: OutboundPatch) => {
    if (!draft || index == null) return;
    const next = JSON.parse(JSON.stringify(draft)) as V2flyConfig;
    const outs = next.outbounds || [];
    const cur = outs[index];
    if (!cur) return;
    const ob: V2flyOutbound = { ...cur };
    if (p.tag != null) ob.tag = p.tag.trim();
    if (p.protocol != null) {
      ob.protocol = p.protocol;
      const local = ["freedom", "blackhole", "dns", "loopback"].includes(
        p.protocol,
      );
      if (local) ob.settings = {};
      else if (
        ["trojan", "shadowsocks"].includes(p.protocol) &&
        !ob.settings?.servers
      ) {
        ob.settings = { servers: [{ address: "", port: 443, password: "" }] };
      } else if (
        ["vmess", "vless"].includes(p.protocol) &&
        !ob.settings?.vnext
      ) {
        ob.settings = {
          vnext: [
            { address: "", port: 443, users: [{ id: "", encryption: "auto" }] },
          ],
        };
      }
    }
    const proto = String(ob.protocol || "").toLowerCase();
    const supportsEndpoint =
      proto === "trojan" ||
      proto === "shadowsocks" ||
      proto === "vmess" ||
      proto === "vless";
    if (
      supportsEndpoint &&
      (p.network != null ||
        p.security != null ||
        p.allowInsecure != null ||
        p.serverName != null)
    ) {
      const stream = { ...(ob.streamSettings || {}) } as Record<
        string,
        unknown
      >;
      if (p.network != null) stream.network = p.network;
      if (p.security != null) stream.security = p.security || undefined;
      const tls = {
        ...((stream.tlsSettings as Record<string, unknown>) || {}),
      };
      if (p.allowInsecure != null)
        tls.allowInsecure = p.allowInsecure === "true";
      if (p.serverName != null) {
        if (p.serverName.trim()) tls.serverName = p.serverName.trim();
        else delete tls.serverName;
      }
      if (Object.keys(tls).length) stream.tlsSettings = tls;
      ob.streamSettings = stream;
    }
    if (
      supportsEndpoint &&
      (p.address != null || p.port != null || p.secret != null)
    ) {
      const settings = { ...(ob.settings || {}) } as Record<string, unknown>;
      const port = p.port != null ? Number(p.port) || p.port : undefined;
      if (proto === "trojan" || proto === "shadowsocks") {
        const servers = Array.isArray(settings.servers)
          ? [...(settings.servers as Array<Record<string, unknown>>)]
          : [{}];
        const first = { ...(servers[0] || {}) };
        if (p.address != null) first.address = p.address.trim();
        if (p.port != null) first.port = port;
        if (p.secret != null) first.password = p.secret;
        servers[0] = first;
        settings.servers = servers;
      } else {
        const vnext = Array.isArray(settings.vnext)
          ? [...(settings.vnext as Array<Record<string, unknown>>)]
          : [{ users: [{}] }];
        const first = { ...(vnext[0] || {}) };
        const users = Array.isArray(first.users)
          ? [...(first.users as Array<Record<string, unknown>>)]
          : [{}];
        const user = { ...(users[0] || {}) };
        if (p.secret != null) user.id = p.secret;
        users[0] = user;
        if (p.address != null) first.address = p.address.trim();
        if (p.port != null) first.port = port;
        first.users = users;
        vnext[0] = first;
        settings.vnext = vnext;
      }
      ob.settings = settings as V2flyOutbound["settings"];
    }
    outs[index] = ob;
    next.outbounds = outs;
    commit(next);
  };

  const onReverse = (p: { tag?: string; domain?: string }) => {
    if (!draft || index == null) return;
    const next = JSON.parse(JSON.stringify(draft)) as V2flyConfig;
    const bridges = next.reverse?.bridges || [];
    const isBridge = index < bridges.length;
    const list = isBridge ? bridges : next.reverse?.portals || [];
    const at = isBridge ? index : index - bridges.length;
    const cur = (list[at] || {}) as Record<string, unknown>;
    const item = { ...cur };
    if (p.tag != null) item.tag = p.tag.trim();
    if (p.domain != null) item.domain = p.domain.trim();
    list[at] = item;
    next.reverse = next.reverse || { bridges: [], portals: [] };
    if (isBridge) next.reverse.bridges = list;
    else next.reverse.portals = list;
    commit(next);
  };

  const onAdd = () => {
    if (!draft) return;
    if (stage === "out") {
      const { config, index: idx } = appendProxyOutbound(draft);
      commit(config);
      setIndex(idx);
      toast.success("已添加出站，填写地址与密钥后推送");
      return;
    }
    if (stage === "rev") {
      const next = JSON.parse(JSON.stringify(draft)) as V2flyConfig;
      next.reverse = next.reverse || { bridges: [], portals: [] };
      const bridges = next.reverse.bridges || [];
      bridges.push({ tag: `bridge_${bridges.length + 1}`, domain: "" });
      next.reverse.bridges = bridges;
      commit(next);
      setIndex(bridges.length - 1);
      return;
    }
    const next = addStep(draft, stage);
    commit(next);
    const list = stepsFor(next, stage);
    setIndex(list.length ? list[list.length - 1].index : null);
    toast.success(`已添加${STAGE_LABEL[stage]}条目`);
  };

  const onRemove = () => {
    if (!draft || index == null) return;
    commit(removeStep(draft, stage, index));
    setIndex(null);
  };

  const onMove = (delta: number) => {
    if (!draft || index == null) return;
    commit(moveStep(draft, stage, index, delta));
    setIndex(index + delta);
  };

  const applyRaw = () => {
    const parsed = parseConfigJSON(rawText);
    if (!parsed) {
      setRawError("JSON 语法无效");
      return;
    }
    setDraft(parsed);
    setRawError("");
    toast.success("已应用到草稿");
  };

  const resetDraft = () => {
    if (!doc) return;
    const cfg = asObject(doc.config) || {};
    setDraft(cfg);
    setRawText(JSON.stringify(cfg, null, 2));
    setRawError("");
    toast.success("已还原为服务端当前版本");
  };

  const save = async () => {
    if (!doc || !draft) return;
    setSaving(true);
    try {
      const result: EditableServerSaveResult = await saveMyEditableServer(
        doc.id,
        doc.version,
        draft as never,
      );
      toast.success(
        `已保存并推送 v${result.version}${result.online ? "（在线实例已热更新）" : "（离线，上线后生效）"}`,
      );
      if (result.offline_tokens?.length) {
        toast.message(
          `离线未收到推送：${result.offline_tokens.map((t) => t.name).join(", ")}`,
        );
      }
      await loadRows();
      await loadDoc(doc.id);
    } catch (e: unknown) {
      toast.error(apiErrorMessage(e, "保存失败"));
    } finally {
      setSaving(false);
    }
  };

  // 直连快捷操作：插入后用索引定位到新规则，方便立刻微调。
  const addDirect = (kind: "domain" | "cidr") => {
    if (!draft) return;
    if (kind === "domain") {
      const host = quickDomain.trim();
      if (!host) {
        toast.error("请填写域名");
        return;
      }
      const res = addDirectDomain(draft, host);
      commit(res.config);
      if (!res.added) {
        toast.message("该域名已在直连规则中");
      } else {
        toast.success("已加入直连域名");
        setQuickDomain("");
      }
      setStage("route");
      setIndex(res.index >= 0 ? res.index : null);
      return;
    }
    const cidr = quickCidr.trim();
    if (!cidr) {
      toast.error("请填写网段");
      return;
    }
    const res = addDirectCIDR(draft, cidr);
    commit(res.config);
    if (!res.added) {
      toast.message("该网段已在直连规则中，或格式无效");
    } else {
      toast.success("已加入直连网段");
      setQuickCidr("");
    }
    setStage("route");
    setIndex(res.index >= 0 ? res.index : null);
  };

  const selectStage = (id: StageTone) => {
    setStage(id);
    if (id === "raw") {
      setIndex(null);
      return;
    }
    const first = stepsFor(draft, id)[0];
    setIndex(first ? first.index : null);
  };

  if (agentMode === "local") {
    return (
      <div className="space-y-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">
            我的服务配置
          </h1>
          <p className="text-muted-foreground mt-1 text-sm">
            本地模式不可编辑远程服务配置
          </p>
        </div>
        <Card>
          <CardContent className="space-y-3 pt-6">
            <p className="text-muted-foreground text-sm">
              请到「运行配置」修改本地 JSON。
            </p>
            <Link
              to="/settings"
              className="border-border bg-background hover:bg-muted inline-flex h-8 items-center rounded-md border px-3 text-xs font-medium transition-colors"
            >
              前往运行配置
            </Link>
          </CardContent>
        </Card>
      </div>
    );
  }

  if (error) {
    return (
      <div className="space-y-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">
            我的服务配置
          </h1>
          <p className="text-muted-foreground mt-1 text-sm">
            按流水线编辑服务端下发配置，保存后自动推送到在线实例
          </p>
        </div>
        <Card>
          <CardContent className="space-y-3 pt-6">
            <p className="text-destructive text-sm">{error}</p>
            <p className="text-muted-foreground text-xs">
              需为远程模式且已连接 Rocket
              服务端；本地模式没有可编辑的服务端实例。
            </p>
            <Button size="sm" variant="outline" onClick={() => void loadRows()}>
              <RefreshCw />
              重试
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  if (loadingRows)
    return <p className="text-muted-foreground text-sm">加载中...</p>;

  if (rows.length === 0) {
    return (
      <div className="space-y-4">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight">
              我的服务配置
            </h1>
            <p className="text-muted-foreground mt-1 text-sm">
              当前连接账号下未分配可自助管理的服务端实例
            </p>
          </div>
          <Button
            size="sm"
            variant="outline"
            onClick={() => void loadRows()}
            disabled={loadingRows}
          >
            <RefreshCw className={cn(loadingRows && "animate-spin")} />
            刷新
          </Button>
        </div>
        <Card>
          <CardContent className="space-y-3 pt-6">
            <p className="text-muted-foreground text-sm">
              当前账号暂无可编辑的远端 Server 实例。本地代理与分流开关请在「TUN 与分流」中管理，连接 Token 或本地模式切换请在「设置与排查」中操作。
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <Link
                to="/tun"
                className="border-border bg-background hover:bg-muted inline-flex h-8 items-center rounded-md border px-3 text-xs font-medium transition-colors"
              >
                前往 TUN 与分流
              </Link>
              <Link
                to="/settings"
                className="border-border bg-background hover:bg-muted inline-flex h-8 items-center rounded-md border px-3 text-xs font-medium transition-colors"
              >
                前往设置与排查
              </Link>
            </div>
          </CardContent>
        </Card>
      </div>
    );
  }

  const stageSummary = stages.find((s) => s.id === stage)?.summary || "";

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">
            我的服务配置
          </h1>
          <p className="text-muted-foreground mt-1 text-sm">
            {owner?.name ? (
              <>
                归属 <span className="text-foreground">{owner.name}</span>
                {owner.managed_by ? ` · 代理 ${owner.managed_by}` : ""}
              </>
            ) : (
              "点步骤直接改，保存后推送到在线实例"
            )}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {dirty ? <Badge variant="outline">未保存</Badge> : null}
          <Button
            size="sm"
            variant="outline"
            onClick={() => void loadRows()}
            disabled={loadingRows}
          >
            <RefreshCw className={cn(loadingRows && "animate-spin")} />
            刷新
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={resetDraft}
            disabled={!dirty || saving}
          >
            还原
          </Button>
          <Button
            size="sm"
            onClick={() => void save()}
            disabled={!dirty || saving || !doc}
          >
            <Save />
            {saving ? "推送中…" : "保存并推送"}
          </Button>
        </div>
      </div>

      {/* 直连快捷条：对齐 rocket-service 顶部 quick-bar */}
      {draft ? (
        <div className="bg-muted/40 flex flex-wrap items-center gap-2 rounded-lg border p-2">
          <Zap className="text-amber-500 size-3.5 shrink-0" />
          <div className="flex items-center gap-1">
            <Input
              className="h-8 w-52 text-xs"
              placeholder="直连域名，回车加入"
              value={quickDomain}
              onChange={(e) => setQuickDomain(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  addDirect("domain");
                }
              }}
            />
            <Button
              size="sm"
              className="h-8"
              onClick={() => addDirect("domain")}
            >
              加入直连
            </Button>
          </div>
          <div className="flex items-center gap-1">
            <Input
              className="h-8 w-44 font-mono text-xs"
              placeholder="直连网段，如 10.0.0.0/8"
              value={quickCidr}
              onChange={(e) => setQuickCidr(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  addDirect("cidr");
                }
              }}
            />
            <Button
              size="sm"
              variant="outline"
              className="h-8"
              onClick={() => addDirect("cidr")}
            >
              加入网段
            </Button>
          </div>
          <span className="text-muted-foreground text-[11px]">
            直连规则插在穿透规则之后，优先于代理命中
          </span>
        </div>
      ) : null}

      <div className="grid gap-3 xl:grid-cols-[178px_minmax(0,1fr)_320px]">
        {/* 左：实例 */}
        <Card className="h-fit">
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5">
              <Server className="size-3.5" />
              可管理实例
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-1.5">
            {rows.map((r) => (
              <button
                key={r.id}
                type="button"
                onClick={() => {
                  if (
                    dirty &&
                    !window.confirm("当前有未保存修改，切换将丢弃，继续？")
                  )
                    return;
                  setActiveId(r.id);
                }}
                className={cn(
                  "w-full rounded-lg border p-2 text-left transition-colors",
                  r.id === activeId
                    ? "border-primary/50 bg-accent"
                    : "border-border hover:bg-muted/70",
                )}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-mono text-xs font-medium">
                    {r.key}
                  </span>
                  <span
                    className={cn(
                      "size-1.5 shrink-0 rounded-full",
                      r.online
                        ? r.healthy
                          ? "bg-emerald-500"
                          : "bg-amber-500"
                        : "bg-muted-foreground/40",
                    )}
                    title={
                      r.online ? (r.healthy ? "在线健康" : "在线异常") : "离线"
                    }
                  />
                </div>
                <p className="text-muted-foreground mt-0.5 truncate text-[11px]">
                  {r.address || "—"}
                </p>
                <p className="text-muted-foreground mt-0.5 text-[11px] tabular-nums">
                  v{r.version}
                  {r.shared_token_count > 1
                    ? ` · 共 ${r.shared_token_count} Token`
                    : ""}
                </p>
              </button>
            ))}
            {rows.length === 0 && (
              <p className="text-muted-foreground text-sm">暂无可管理实例</p>
            )}
          </CardContent>
        </Card>

        {/* 中：流水线 */}
        <div className="min-w-0 space-y-3">
          {loadingDoc ? (
            <p className="text-muted-foreground text-sm">加载配置中...</p>
          ) : !draft ? (
            <Card>
              <CardContent className="pt-6">
                <p className="text-muted-foreground text-sm">请选择左侧实例</p>
              </CardContent>
            </Card>
          ) : stage === "raw" ? (
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-base">
                  完整 JSON · {doc?.key}
                </CardTitle>
                <CardDescription>
                  应用后写回各阶段，非法 JSON 不会写入
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-2">
                <Textarea
                  rows={18}
                  value={rawText}
                  spellCheck={false}
                  onChange={(e) => {
                    setRawText(e.target.value);
                    setRawError("");
                  }}
                  className="font-mono text-xs leading-relaxed"
                />
                {rawError ? (
                  <p className="text-destructive font-mono text-xs">
                    {rawError}
                  </p>
                ) : null}
                <div className="flex justify-end">
                  <Button size="sm" variant="outline" onClick={applyRaw}>
                    应用到草稿
                  </Button>
                </div>
              </CardContent>
            </Card>
          ) : (
            <div className="flex gap-2 overflow-x-auto pb-1">
              {stages.map((st, si) => {
                const Icon = STAGE_ICONS[st.id];
                const on = stage === st.id;
                const stageSteps =
                  st.id === "raw" ? [] : stepsFor(draft, st.id);
                return (
                  <div key={st.id} className="flex items-start gap-2">
                    {si > 0 && (
                      <ArrowRight className="text-muted-foreground/60 mt-10 size-3.5 shrink-0" />
                    )}
                    <div className="w-[148px] shrink-0">
                      <p className="text-muted-foreground mb-1 text-[10px] uppercase tracking-wide">
                        阶段 {si + 1}
                      </p>
                      <button
                        type="button"
                        onClick={() => selectStage(st.id)}
                        className={cn(
                          "w-full rounded-xl border p-2.5 text-left transition-all",
                          STAGE_TONE_CLASS[st.tone],
                          on ? "ring-ring/40 ring-2" : "hover:brightness-105",
                          st.muted && "opacity-60",
                        )}
                      >
                        <div className="flex items-center justify-between gap-1">
                          <span className="flex items-center gap-1.5 text-xs font-semibold">
                            <Icon className="size-3.5" />
                            {st.title}
                          </span>
                          <span className="bg-background/70 rounded-full px-1.5 text-[10px] tabular-nums">
                            {st.count}
                          </span>
                        </div>
                        <p className="text-muted-foreground mt-1 line-clamp-2 text-[10px] leading-snug">
                          {st.summary}
                        </p>
                      </button>

                      <div className="mt-1.5 space-y-1">
                        {stageSteps.map((s: FlowStep) => {
                          const sel = on && index === s.index;
                          return (
                            <button
                              key={`${s.kind}-${s.index}`}
                              type="button"
                              draggable
                              onDragStart={(e) => {
                                e.dataTransfer.effectAllowed = "move";
                                e.dataTransfer.setData(
                                  "text/plain",
                                  String(s.index),
                                );
                              }}
                              onDragOver={(e) => {
                                if (stage === st.id) {
                                  e.preventDefault();
                                  e.dataTransfer.dropEffect = "move";
                                }
                              }}
                              onDrop={(e) => {
                                e.preventDefault();
                                const from = Number(
                                  e.dataTransfer.getData("text/plain"),
                                );
                                if (
                                  !Number.isFinite(from) ||
                                  stage !== st.id ||
                                  from === s.index
                                )
                                  return;
                                const next = moveStep(
                                  draft,
                                  st.id,
                                  from,
                                  s.index - from,
                                );
                                commit(next);
                                setStage(st.id);
                                setIndex(s.index);
                              }}
                              onClick={() => {
                                setStage(st.id);
                                setIndex(s.index);
                              }}
                              className={cn(
                                "bg-card/70 hover:bg-muted w-full cursor-grab rounded-md border px-2 py-1.5 text-left transition-colors active:cursor-grabbing",
                                STEP_TONE_CLASS[s.tone],
                                sel && "ring-ring/40 ring-2",
                              )}
                            >
                              <span className="block truncate text-[11px] font-medium">
                                {s.title}
                              </span>
                              <span className="text-muted-foreground block truncate text-[10px]">
                                {s.sub}
                              </span>
                            </button>
                          );
                        })}
                      </div>

                      {st.id !== "raw" ? (
                        <Button
                          size="sm"
                          variant="ghost"
                          className="text-muted-foreground mt-1 h-7 w-full text-[11px]"
                          onClick={() => {
                            setStage(st.id);
                            onAdd();
                          }}
                        >
                          <Plus className="size-3" />
                          {ADD_LABEL[st.id]}
                        </Button>
                      ) : (
                        <Button
                          size="sm"
                          variant="ghost"
                          className="text-muted-foreground mt-1 h-7 w-full text-[11px]"
                          onClick={() => selectStage("raw")}
                        >
                          <Braces className="size-3" />
                          编辑 JSON
                        </Button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* 右：检视器 */}
        <Card className="h-fit lg:sticky lg:top-16">
          {!draft ? (
            <CardContent className="pt-6">
              <p className="text-muted-foreground text-xs">
                请先在左侧选择实例
              </p>
            </CardContent>
          ) : (
            <>
              <CardHeader className="space-y-1 pb-2">
                <CardDescription>
                  {index == null
                    ? `${STAGE_LABEL[stage]}设置`
                    : `${STAGE_LABEL[stage]} · 条目 ${index + 1}`}
                </CardDescription>
                <CardTitle className="truncate text-sm">
                  {index == null
                    ? stageSummary || "阶段设置"
                    : steps.find((s) => s.index === index)?.label || "条目"}
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                {/* 阶段级设置（未选中条目时显示） */}
                {index == null && stage === "route" ? (
                  <div className="space-y-1">
                    <span className="text-muted-foreground text-[11px]">
                      域名解析策略
                    </span>
                    <Select
                      className="h-8 text-xs"
                      value={draft.routing?.domainStrategy || "AsIs"}
                      onChange={(e) =>
                        commit(setRoutingStrategy(draft, e.target.value))
                      }
                    >
                      {["AsIs", "IPIfNonMatch", "IPOnDemand"].map((v) => (
                        <option key={v} value={v}>
                          {v}
                        </option>
                      ))}
                    </Select>
                  </div>
                ) : null}
                {index == null && stage === "dns" ? (
                  <div className="space-y-1">
                    <span className="text-muted-foreground text-[11px]">
                      查询策略 queryStrategy
                    </span>
                    <Select
                      className="h-8 text-xs"
                      value={draft.dns?.queryStrategy || "UseIPv4"}
                      onChange={(e) =>
                        commit(setDNSStrategy(draft, e.target.value))
                      }
                    >
                      {["UseIPv4", "UseIPv6", "UseIP"].map((v) => (
                        <option key={v} value={v}>
                          {v}
                        </option>
                      ))}
                    </Select>
                  </div>
                ) : null}
                {index == null && stage === "in" && hasTun ? (
                  <div className="space-y-2">
                    <p className="text-muted-foreground text-xs">
                      该远端配置含历史 TUN 字段（本地 TUN 已由「TUN 与分流」统一接管）
                    </p>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => commit(removeTunTemplate(draft))}
                    >
                      <Trash2 className="size-3" />
                      移除 TUN 字段
                    </Button>
                  </div>
                ) : null}

                {index != null && current ? (
                  <>
                    {stage === "in" ? (
                      <InboundForm
                        item={current as V2flyInbound}
                        onPatch={onInbound}
                      />
                    ) : stage === "dns" ? (
                      <DnsForm
                        item={current as V2flyDnsServerEntry}
                        onPatch={onDnsPatch}
                      />
                    ) : stage === "route" ? (
                      <RuleForm
                        item={current as V2flyRouteRule}
                        outboundTags={outboundTags}
                        onPatch={onRule}
                      />
                    ) : stage === "out" ? (
                      <OutboundForm
                        item={current as V2flyOutbound}
                        onPatch={onOutbound}
                      />
                    ) : (
                      <ReverseForm
                        item={current as Record<string, unknown>}
                        tone={stage}
                        onPatch={onReverse}
                      />
                    )}

                    <div className="flex items-center gap-1.5 border-t pt-2">
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-7"
                        onClick={() => onMove(-1)}
                        disabled={index === 0 || stage === "rev"}
                      >
                        <ArrowDown className="size-3 rotate-180" />
                        上移
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-7"
                        onClick={() => onMove(1)}
                        disabled={index >= steps.length - 1 || stage === "rev"}
                      >
                        <ArrowDown className="size-3" />
                        下移
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        className="text-destructive ml-auto h-7"
                        onClick={() => {
                          if (!window.confirm("删除该条目？")) return;
                          onRemove();
                        }}
                      >
                        <Trash2 className="size-3" />
                        删除
                      </Button>
                    </div>
                  </>
                ) : index == null && stage !== "raw" ? (
                  <p className="text-muted-foreground text-xs">
                    点中间画布里的条目进行编辑，或点「{ADD_LABEL[stage]}」新建。
                  </p>
                ) : null}

                {doc ? (
                  <p className="text-muted-foreground border-t pt-2 text-[11px]">
                    基线 v{doc.version} · 保存后推送到在线实例
                  </p>
                ) : null}
              </CardContent>
            </>
          )}
        </Card>
      </div>
    </div>
  );
}
