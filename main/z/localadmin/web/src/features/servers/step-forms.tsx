import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import {
  normalizeDnsServer,
  type DnsServerPatch,
  type StepTone,
  type V2flyDnsServerEntry,
  type V2flyInbound,
  type V2flyOutbound,
  type V2flyRouteRule,
} from "./config-flow-model";

// 编辑表单只做「字段 ↔ 回调」，业务规则全部在 config-flow-model 里。

function Field({
  label,
  children,
}: {
  label: string;
  children: React.ReactNode;
}) {
  return (
    <div className="space-y-1">
      <Label className="text-muted-foreground text-[11px] font-normal">
        {label}
      </Label>
      {children}
    </div>
  );
}

const INBOUND_PROTOCOLS = [
  "http",
  "socks",
  "dokodemo-door",
  "shadowsocks",
  "vmess",
  "vless",
  "trojan",
];
const OUTBOUND_PROTOCOLS = [
  "trojan",
  "vmess",
  "vless",
  "shadowsocks",
  "freedom",
  "blackhole",
  "dns",
  "wireguard",
];
const TRANSPORTS = ["tcp", "ws", "grpc", "h2", "httpupgrade"];
const SECURITIES = ["", "tls", "reality", "none"];
const LOCAL_PROTOCOLS = new Set(["freedom", "blackhole", "dns", "loopback"]);

export interface InboundPatch {
  tag?: string;
  protocol?: string;
  listen?: string;
  port?: string;
}

export function InboundForm({
  item,
  onPatch,
}: {
  item: V2flyInbound;
  onPatch: (p: InboundPatch) => void;
}) {
  return (
    <div className="grid gap-2 sm:grid-cols-2">
      <Field label="tag">
        <Input
          className="h-8 text-xs"
          value={String(item.tag ?? "")}
          onChange={(e) => onPatch({ tag: e.target.value })}
        />
      </Field>
      <Field label="协议 protocol">
        <Select
          className="h-8 text-xs"
          value={String(item.protocol ?? "")}
          onChange={(e) => onPatch({ protocol: e.target.value })}
        >
          {INBOUND_PROTOCOLS.map((p) => (
            <option key={p} value={p}>
              {p}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="listen">
        <Input
          className="h-8 text-xs"
          value={String(item.listen ?? "")}
          onChange={(e) => onPatch({ listen: e.target.value })}
        />
      </Field>
      <Field label="port">
        <Input
          className="h-8 text-xs"
          value={String(item.port ?? "")}
          onChange={(e) => onPatch({ port: e.target.value })}
        />
      </Field>
    </div>
  );
}

export function DnsForm({
  item,
  onPatch,
}: {
  item: V2flyDnsServerEntry;
  onPatch: (patch: DnsServerPatch) => void;
}) {
  const normalized = normalizeDnsServer(item);
  const domains = Array.isArray(normalized.domains)
    ? normalized.domains.join(",")
    : "";
  return (
    <div className="space-y-2">
      <Field label="地址">
        <Input
          className="h-8 text-xs"
          value={String(normalized.address ?? "")}
          placeholder="223.5.5.5 / https+local://223.5.5.5/dns-query / fakedns"
          onChange={(e) => onPatch({ address: e.target.value })}
        />
      </Field>
      <Field label="域名条件（逗号分隔，留空=默认解析）">
        <Input
          className="h-8 text-xs"
          value={domains}
          placeholder="geosite:cn"
          onChange={(e) => onPatch({ domains: e.target.value })}
        />
      </Field>
      <label className="text-muted-foreground flex items-center gap-2 text-xs">
        <input
          type="checkbox"
          checked={!!normalized.skipFallback}
          onChange={(e) => onPatch({ skipFallback: e.target.checked })}
        />
        仅用于匹配域名，不参与回退
      </label>
    </div>
  );
}

export interface RulePatch {
  outboundTag?: string;
  inboundTag?: string;
  domain?: string;
  ip?: string;
  port?: string;
  network?: string;
}

function list(v: string[] | string | undefined): string {
  if (Array.isArray(v)) return v.join("\n");
  return v ? String(v) : "";
}

export function RuleForm({
  item,
  outboundTags,
  onPatch,
}: {
  item: V2flyRouteRule;
  outboundTags: string[];
  onPatch: (p: RulePatch) => void;
}) {
  return (
    <div className="space-y-2">
      <div className="grid gap-2 sm:grid-cols-2">
        <Field label="出站 outboundTag">
          <Input
            className="h-8 text-xs"
            list="flow-outbound-tags"
            value={String(item.outboundTag ?? "")}
            onChange={(e) => onPatch({ outboundTag: e.target.value })}
          />
        </Field>
        <Field label="入站 inboundTag（逗号分隔）">
          <Input
            className="h-8 text-xs"
            value={
              Array.isArray(item.inboundTag)
                ? item.inboundTag.join(",")
                : String(item.inboundTag ?? "")
            }
            onChange={(e) => onPatch({ inboundTag: e.target.value })}
          />
        </Field>
      </div>
      <Field label="域名（每行一个）">
        <Textarea
          className="min-h-[56px] font-mono text-xs"
          value={list(item.domain)}
          placeholder="geosite:cn / full:example.com / domain:example.com"
          onChange={(e) => onPatch({ domain: e.target.value })}
        />
      </Field>
      <Field label="IP / 网段（每行一个）">
        <Textarea
          className="min-h-[48px] font-mono text-xs"
          value={list(item.ip)}
          placeholder="geoip:cn / 192.168.0.0/16"
          onChange={(e) => onPatch({ ip: e.target.value })}
        />
      </Field>
      <div className="grid gap-2 sm:grid-cols-2">
        <Field label="网络">
          <Select
            className="h-8 text-xs"
            value={String(item.network ?? "")}
            onChange={(e) => onPatch({ network: e.target.value })}
          >
            <option value="">不限</option>
            <option value="tcp">tcp</option>
            <option value="udp">udp</option>
            <option value="tcp,udp">tcp,udp</option>
          </Select>
        </Field>
        <Field label="端口">
          <Input
            className="h-8 text-xs"
            value={String(item.port ?? "")}
            placeholder="443 / 80,443"
            onChange={(e) => onPatch({ port: e.target.value })}
          />
        </Field>
      </div>
      <datalist id="flow-outbound-tags">
        {outboundTags.map((t) => (
          <option key={t} value={t} />
        ))}
      </datalist>
    </div>
  );
}

function endpoint(ob: V2flyOutbound): {
  address?: string;
  port?: number | string;
  secret?: string;
} {
  const s = ob.settings || {};
  if (Array.isArray(s.servers) && s.servers[0]) {
    return {
      address: s.servers[0].address,
      port: s.servers[0].port,
      secret: String(s.servers[0].password ?? ""),
    };
  }
  if (Array.isArray(s.vnext) && s.vnext[0]) {
    const users = s.vnext[0].users || [];
    return {
      address: s.vnext[0].address,
      port: s.vnext[0].port,
      secret: String(users[0]?.id ?? ""),
    };
  }
  return {};
}

export interface OutboundPatch {
  tag?: string;
  protocol?: string;
  address?: string;
  port?: string;
  secret?: string;
  network?: string;
  security?: string;
  allowInsecure?: string;
  serverName?: string;
}

export function OutboundForm({
  item,
  onPatch,
}: {
  item: V2flyOutbound;
  onPatch: (p: OutboundPatch) => void;
}) {
  const protocol = String(item.protocol ?? "").toLowerCase();
  const isLocal = LOCAL_PROTOCOLS.has(protocol);
  const supportsEndpointForm =
    protocol === "trojan" ||
    protocol === "shadowsocks" ||
    protocol === "vmess" ||
    protocol === "vless";
  const ep = endpoint(item);
  const stream = (item.streamSettings || {}) as Record<string, unknown>;
  const tls = (stream.tlsSettings || {}) as Record<string, unknown>;
  return (
    <div className="space-y-2">
      <div className="grid gap-2 sm:grid-cols-2">
        <Field label="tag">
          <Input
            className="h-8 text-xs"
            value={String(item.tag ?? "")}
            onChange={(e) => onPatch({ tag: e.target.value })}
          />
        </Field>
        <Field label="协议">
          <Select
            className="h-8 text-xs"
            value={protocol}
            onChange={(e) => onPatch({ protocol: e.target.value })}
          >
            {OUTBOUND_PROTOCOLS.map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </Select>
        </Field>
      </div>
      {isLocal ? (
        <p className="text-muted-foreground text-xs">
          本地出站（{protocol}）无需地址与密钥。
        </p>
      ) : !supportsEndpointForm ? (
        <p className="text-muted-foreground text-xs">
          请在「高级」JSON 中编辑。
        </p>
      ) : (
        <>
          <div className="grid gap-2 sm:grid-cols-2">
            <Field label="地址">
              <Input
                className="h-8 text-xs"
                value={String(ep.address ?? "")}
                onChange={(e) => onPatch({ address: e.target.value })}
              />
            </Field>
            <Field label="端口">
              <Input
                className="h-8 text-xs"
                value={String(ep.port ?? "")}
                onChange={(e) => onPatch({ port: e.target.value })}
              />
            </Field>
          </div>
          <Field
            label={
              protocol === "trojan" || protocol === "shadowsocks"
                ? "密码 password"
                : "UUID / id"
            }
          >
            <Input
              className="h-8 font-mono text-xs"
              autoComplete="off"
              value={String(ep.secret ?? "")}
              onChange={(e) => onPatch({ secret: e.target.value })}
            />
          </Field>
          <div className="grid gap-2 sm:grid-cols-2">
            <Field label="传输">
              <Select
                className="h-8 text-xs"
                value={String(stream.network ?? "tcp")}
                onChange={(e) => onPatch({ network: e.target.value })}
              >
                {TRANSPORTS.map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="安全">
              <Select
                className="h-8 text-xs"
                value={String(stream.security ?? "")}
                onChange={(e) => onPatch({ security: e.target.value })}
              >
                {SECURITIES.map((n) => (
                  <option key={n || "none"} value={n}>
                    {n || "无"}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            <Field label="允许不安全">
              <Select
                className="h-8 text-xs"
                value={tls.allowInsecure === false ? "false" : "true"}
                onChange={(e) => onPatch({ allowInsecure: e.target.value })}
              >
                <option value="true">是</option>
                <option value="false">否</option>
              </Select>
            </Field>
            <Field label="SNI">
              <Input
                className="h-8 text-xs"
                value={String(tls.serverName ?? "")}
                onChange={(e) => onPatch({ serverName: e.target.value })}
              />
            </Field>
          </div>
        </>
      )}
    </div>
  );
}

export function ReverseForm({
  item,
  onPatch,
  tone,
}: {
  item: Record<string, unknown>;
  onPatch: (p: { tag?: string; domain?: string }) => void;
  tone: StepTone;
}) {
  return (
    <div className="space-y-2">
      <div className={tone === "rev" ? "grid gap-2 sm:grid-cols-2" : ""}>
        <Field label="tag">
          <Input
            className="h-8 text-xs"
            value={String(item.tag ?? "")}
            onChange={(e) => onPatch({ tag: e.target.value })}
          />
        </Field>
        <Field label="domain">
          <Input
            className="h-8 text-xs"
            value={String(item.domain ?? "")}
            placeholder="private.cloud.com"
            onChange={(e) => onPatch({ domain: e.target.value })}
          />
        </Field>
      </div>
    </div>
  );
}
