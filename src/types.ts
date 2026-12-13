export type NavKey =
  | "dashboard"
  | "config"
  | "nodes"
  | "traffic"
  | "logs"
  | "settings";

export type DnsFinalStrategy = "local" | "domestic" | "remote";
export type DomainMatcher = "domain" | "domain_suffix" | "domain_keyword";

export type DnsAction =
  | { kind: "local" }
  | { kind: "domestic" }
  | { kind: "remote" }
  | { kind: "block" };

export interface DnsRule {
  id: string;
  enabled: boolean;
  matcher: DomainMatcher;
  payload: string;
  action: DnsAction;
}

export interface FakeIpConfig {
  enabled: boolean;
  inet4_range: string;
  inet6_enabled: boolean;
  inet6_range: string;
  bypass: string[];
}

export interface HostsEntry {
  id: string;
  enabled: boolean;
  domain: string;
  addr: string;
}

export interface HostsConfig {
  enabled: boolean;
  include_system: boolean;
  entries: HostsEntry[];
}

export type DnsRuleSetKind = "dns" | "hosts";

export interface DnsRuleSet {
  id: string;
  name: string;
  kind: DnsRuleSetKind;
  builtin: boolean;
  read_only: boolean;
  enabled: boolean;
  dns_rules: DnsRule[];
  hosts: HostsEntry[];
}

export interface DnsSettings {
  enabled: boolean;
  rules_enabled: boolean;
  rules: DnsRule[];
  fake_ip: FakeIpConfig;
  hosts: HostsConfig;
  rule_sets: DnsRuleSet[];
  unified_rules: boolean;
  hijack: boolean;
  cache: boolean;
  /** Default resolver for domains unmatched by a rule set. */
  dns_final: DnsFinalStrategy;
  /** User-configured remote DoH pool (proxy-egressed). Empty = built-in. */
  remote_dns: string[];
}

/** Derived DNS query-path strategy for one domain (config replay). */
export type DnsPathStrategy =
  | "remote"
  | "domestic"
  | "local"
  | "block"
  | "hosts"
  | "fakeip";

/** One resource record from the core's /dns/query answer. */
export interface DnsDiagAnswer {
  name: string;
  type: number;
  ttl: number;
  data: string;
}

/** Derived query path: which resolver pool the domain takes and why. */
export interface DnsDiagPath {
  strategy: DnsPathStrategy;
  /** Human-readable resolver lines (address + transport + egress). */
  servers: string[];
  via_proxy: boolean;
  /** What matched, e.g. 规则集「海外网站」（后缀 google.com）. */
  matched_by: string;
  /** Membership evaluated from a local cache — kernel data is authoritative. */
  approx: boolean;
  note?: string | null;
}

/** Live /dns/query result through the running core. */
export interface DnsDiagQuery {
  ok: boolean;
  status_code: number;
  status_text: string;
  answers: DnsDiagAnswer[];
  elapsed_ms: number;
  error?: string | null;
}

export interface DnsDiagDomainResult {
  domain: string;
  path: DnsDiagPath | null;
  query: DnsDiagQuery | null;
  /** Why no runtime query ran (core stopped / Xray / custom without API). */
  query_note?: string | null;
}

export interface DnsDiagnosisReport {
  core_type: string;
  running: boolean;
  runtime_source: string;
  results: DnsDiagDomainResult[];
  notes: string[];
}

/** From subscription-userinfo header and/or remark node names. */
export interface SubscriptionTraffic {
  upload?: number | null;
  download?: number | null;
  total?: number | null;
  /** Explicit remaining bytes (e.g. from `剩余流量：2.41 TB`). */
  quota_remaining?: number | null;
  expire?: number | null;
  /** Human-readable expire when not a unix timestamp (e.g. `长期有效`). */
  expire_text?: string | null;
}

export interface SubscriptionView {
  id: string;
  name: string;
  source_kind: "url" | "file" | "text" | "node" | "custom" | string;
  source_display: string;
  /** Kernel type of a custom profile: singbox | mihomo | xray. */
  custom_kind?: string | null;
  last_update: number;
  node_count: number;
  enabled: boolean;
  format?: string | null;
  skipped_count: number;
  /** Periodically refresh this profile. */
  auto_update?: boolean;
  /** Minutes between auto updates (default 1440). */
  auto_update_interval_min?: number;
  traffic?: SubscriptionTraffic | null;
}

/** Full subscription for edit form (raw url/path). */
export interface SubscriptionDetail {
  id: string;
  name: string;
  source_kind: "url" | "file" | "text" | "node" | "custom" | string;
  /** Kernel type of a custom profile: singbox | mihomo | xray. */
  custom_kind?: string | null;
  url?: string | null;
  path?: string | null;
  content?: string | null;
  uri?: string | null;
  node?: ManualNodeDraft | null;
  last_update: number;
  node_count: number;
  enabled: boolean;
  format?: string | null;
  skipped_count: number;
  via_proxy: boolean;
  auto_update?: boolean;
  auto_update_interval_min?: number;
  traffic?: SubscriptionTraffic | null;
  /** Custom User-Agent for URL fetches. Empty/absent = built-in default. */
  user_agent?: string | null;
}

export interface SubscriptionUrlEntry {
  id: string;
  url: string;
}

/** One node a core cannot serve, with the filter's reason. */
export interface CoreUnsupportedItem {
  name: string;
  /** Original clash `type` string when known, else the protocol key. */
  type_label: string;
  reason: string;
}

/** Per-core node-support stats for a subscription's raw body (backend
 *  `CoreSupportReport`). */
export interface CoreSupportReport {
  format: string;
  total_entries: number;
  recognized: number;
  cores: { singbox: number; mihomo: number; xray: number };
  unsupported: {
    singbox: CoreUnsupportedItem[];
    mihomo: CoreUnsupportedItem[];
    xray: CoreUnsupportedItem[];
  };
  skipped: { name?: string | null; reason: string }[];
}

export interface ImportResult {
  subscription: SubscriptionView;
  node_count: number;
  skipped_count: number;
  /** Skipped-node details (name + reason), present when any node was
   *  dropped during import/refresh. */
  skipped?: { name?: string | null; reason: string }[];
}

/** shadow-tls SIP003 plugin params carried alongside a shadowsocks node. */
export interface ShadowTlsOpts {
  host: string;
  password: string;
  version: number;
  fingerprint?: string;
}

/** Protocol-specific parameters — tagged union mirroring Rust `ProtocolConfig`
 * (serde tag "protocol", lowercase). Used by the node-detail modal only;
 * consumers elsewhere treat it opaquely. */
export type ProtocolConfig =
  | {
      protocol: "shadowsocks";
      method: string;
      password: string;
      plugin?: string;
      plugin_opts?: string;
      shadow_tls?: ShadowTlsOpts;
    }
  | { protocol: "vmess"; uuid: string; alter_id: number; security: string }
  | {
      protocol: "vless";
      uuid: string;
      flow?: string;
      packet_encoding: string;
    }
  | { protocol: "trojan"; password: string }
  | {
      protocol: "hysteria2";
      password: string;
      up_mbps?: number;
      down_mbps?: number;
      obfs?: string;
      obfs_password?: string;
    }
  | {
      protocol: "tuic";
      uuid: string;
      password: string;
      congestion_control?: string;
      udp_relay_mode?: string;
      zero_rtt_handshake: boolean;
    }
  | { protocol: "socks5"; username?: string; password?: string }
  | {
      protocol: "http";
      username?: string;
      password?: string;
      path?: string;
    }
  | {
      protocol: "hysteria";
      auth: string;
      auth_base64: boolean;
      up_mbps?: number;
      down_mbps?: number;
      obfs?: string;
    }
  | { protocol: "shadowtls"; version: number; password?: string }
  | {
      protocol: "ssh";
      user: string;
      password?: string;
      private_key?: string;
      private_key_passphrase?: string;
      host_key: string[];
    }
  | { protocol: "naive"; username: string; password: string; quic: boolean }
  | {
      protocol: "tor";
      executable_path: string;
      extra_args: string[];
      data_directory?: string;
    }
  | {
      protocol: "wireguard";
      local_address: string[];
      private_key: string;
      peer_public_key: string;
      pre_shared_key?: string;
      reserved: number[];
      mtu?: number;
    }
  | { protocol: "anytls"; password: string }
  | {
      protocol: "snell";
      psk: string;
      version: number;
      userkey?: string;
      reuse?: boolean;
      obfs_mode?: string;
      obfs_host?: string;
      mode?: string;
    }
  | {
      /** MASQUE (RFC 9484) — mihomo-only, usque-generated ECDSA keys. */
      protocol: "masque";
      private_key: string;
      public_key: string;
      ip?: string;
      ipv6?: string;
      mtu?: number;
      network?: string;
      congestion_controller?: string;
    }
  /** Raw-passthrough node (mihomo-native type the app doesn't model, e.g.
   *  ssr / mieru) — no modeled fields; emitted verbatim from `raw` in
   *  mihomo generation. */
  | { protocol: "unknown" };

/** TLS layer — mirrors Rust `TlsConfig`. REALITY fields only carry values on
 * reality nodes; the section is hidden when TLS is fully off. */
export interface TlsDetail {
  enabled: boolean;
  server_name?: string;
  insecure?: boolean;
  alpn?: string[];
  utls_fingerprint?: string;
  reality_public_key?: string;
  reality_short_id?: string;
}

/** Transport layer — tagged union mirroring Rust `Transport` (tag "type",
 * lowercase). Absent means plain TCP (the Rust default). */
export type TransportDetail =
  | { type: "tcp" }
  | {
      type: "ws";
      path?: string;
      headers?: Record<string, string>;
      max_early_data?: number;
    }
  | { type: "grpc"; service_name?: string }
  | { type: "http"; path?: string; host?: string[] }
  | { type: "httpupgrade"; path?: string; host?: string }
  | { type: "xhttp"; path?: string; host?: string; mode?: string; extra?: string };

export interface ProxyNode {
  id: string;
  name: string;
  protocol: string;
  server: string;
  port: number;
  source?: string;
  latency_ms?: number | null;
  latency_at?: number | null;
  /** How latency_ms was measured: `clash_api` (real, through-kernel) or
   * `tcp` (direct ping). Real readings take priority over pings store-side. */
  latency_method?: string | null;
  /** Present from list_all_nodes — owning subscription. */
  subscription_id?: string;
  subscription_name?: string;
  /** Present from list_all_nodes — true if the node id is in favorite_nodes. */
  favorite?: boolean;
  /** Full protocol parameters (serde-flattened from Rust; always present on
   * list_all_nodes payloads, optional so summary-shaped consumers still type). */
  config?: ProtocolConfig;
  tls?: TlsDetail;
  transport?: TransportDetail;
  udp?: boolean;
}

export type ViewMode = "list" | "grid";
export type SortMode = "default" | "name" | "latency";

export interface NodePage {
  nodes: ProxyNode[];
  total: number;
  offset: number;
}

export interface LatencyResult {
  id: string;
  name: string;
  latency_ms?: number | null;
  error?: string | null;
  tested_at: number;
  /** `tcp` | `clash_api` | `unsupported` (needs core running) */
  method?: string;
}

/** One accepted latency write pushed by the backend (`node-latency-changed`
 * event) — already filtered by the real-vs-ping priority rule, so consumers
 * can apply it as-is. */
export interface NodeLatencyChange {
  id: string;
  name: string;
  latency_ms: number | null;
  latency_at: number | null;
  /** `clash_api` (real, through-kernel) | `tcp` (direct ping) */
  method: string;
}

export interface LatencyBatchResult {
  results: LatencyResult[];
  tested: number;
  ok: number;
  failed: number;
  method?: string;
}

/** Winner of the exit-IP probe race (see `services/exit_ip.rs`). */
export interface ExitIpInfo {
  ip: string;
  countryCode?: string | null;
  /** Fetched through the core's mixed inbound; false = probed direct. */
  viaProxy: boolean;
  /** Which public IP API answered, for diagnostics. */
  source: string;
}

export type AddSourceKind = "url" | "file" | "text" | "node" | "custom";

export type ProfileKind = "subscription" | "local" | "custom";
export type LocalKind = "node" | "multi";
export type ConfigInputMode = "paste" | "file";

/** Flattened single-node form. Field names match the Rust `ManualNodeDraft`. */
export interface ManualNodeDraft {
  protocol: string;
  server: string;
  port: number;
  name?: string | null;
  password?: string | null;
  uuid?: string | null;
  method?: string | null;
  plugin?: string | null;
  pluginOpts?: string | null;
  alterId?: number | null;
  security?: string | null;
  flow?: string | null;
  packetEncoding?: string | null;
  username?: string | null;
  path?: string | null;
  upMbps?: number | null;
  downMbps?: number | null;
  obfs?: string | null;
  obfsPassword?: string | null;
  congestionControl?: string | null;
  udpRelayMode?: string | null;
  zeroRttHandshake?: boolean | null;
  psk?: string | null;
  version?: number | null;
  user?: string | null;
  privateKey?: string | null;
  privateKeyPassphrase?: string | null;
  peerPublicKey?: string | null;
  localAddress?: string | null;
  preSharedKey?: string | null;
  mtu?: number | null;
  quic?: boolean | null;
  executablePath?: string | null;
  tls?: boolean | null;
  sni?: string | null;
  insecure?: boolean | null;
  alpn?: string | null;
  fingerprint?: string | null;
  realityPublicKey?: string | null;
  realityShortId?: string | null;
  network?: string | null;
  host?: string | null;
  serviceName?: string | null;
  udp?: boolean | null;
  publicKey?: string | null;
  /** MASQUE local IPv4 (CIDR). */
  ip?: string | null;
  /** MASQUE local IPv6 (CIDR). */
  ipv6?: string | null;
}

/** Clash-style routing mode. */
export type OutboundMode = "rule" | "global" | "direct";

/** Extra sing-box inbound listener (settings-managed). */
export interface ExtraInbound {
  id: string;
  /** mixed | http */
  kind: "mixed" | "http";
  port: number;
  /** true → listen 0.0.0.0, false → 127.0.0.1 */
  allow_lan?: boolean;
}

export interface AppSettings {
  mixed_port: number;
  /** Main mixed inbound listens on 0.0.0.0 instead of 127.0.0.1. */
  allow_lan?: boolean;
  api_port: number;
  /** Additional mixed/http listeners emitted into the generated config. */
  extra_inbounds?: ExtraInbound[];
  current_node_id?: string | null;
  clash_api_secret?: string | null;
  /** Gate for clash_api_secret; off by default. */
  api_secret_enabled?: boolean;
  probe_url: string;
  /** Multi-subscription enable (Mix). */
  mix_mode?: boolean;
  /** sing-box TUN inbound (global capture). */
  tun_enabled?: boolean;
  /** Persisted traffic capture preference. */
  capture_mode?: "off" | "system" | "tun";
  /** system | gvisor | mixed */
  tun_stack?: string;
  /** Include an IPv6 address on the TUN interface. Off by default — most
   * nodes have no v6 egress and a dual-stack tun makes Chrome prefer AAAA/v6,
   * black-holing every connection. */
  tun_ipv6_enabled?: boolean;
  /** Reject sniffed QUIC (UDP/443) so browsers fall back to TCP. Off by
   * default. */
  block_quic?: boolean;
  /** Bypass localhost and LAN segments with built-in direct rules. On by
   * default; applied in Rule mode only, after the rule sets. */
  bypass_lan?: boolean;
  /** rule | global | direct */
  outbound_mode?: OutboundMode;
  /** route.final in Rule mode: proxy | direct | block */
  route_final?: "proxy" | "direct" | "block" | string;
  /** Close window → tray (keep process + core). */
  close_to_tray?: boolean;
  /** Launch at OS login. */
  launch_at_login?: boolean;
  /** Start without showing main window. */
  silent_start?: boolean;
  /** Auto-start proxy after app launch. */
  auto_start_proxy?: boolean;
  /** Close all connections when switching node. */
  close_connections_on_switch?: boolean;
  /** UI language: zh | en (sidebar stays English). */
  locale?: string;
  /** UI theme: aerospace | day */
  theme?: string;
  /** UI accent (brand/primary color) preset id, e.g. green | blue | purple ... */
  accent?: string;
  /** Background glow color: "accent" (follow) | preset id | #rrggbb */
  glow_color?: string;
  /** Overview hero visual: particle | classic | smiley */
  hero_style?: HeroStyle;
  /** Frosted-glass look for repeated glass controls (costs backdrop-filter
   * GPU layers; default off = solid fills). */
  glass_frost?: boolean;
  /** Tray mark: badge | mark | ghost | buddy */
  tray_icon?: TrayIconStyle;
  /** Destroy WebView when closing to tray (free GPU/JS; tray+core stay). */
  unload_ui_on_tray?: boolean;
  /** off | smart | kernel — node auto-select mode. */
  auto_select?: AutoSelectMode;
  /** Resolve originating process per connection (sing-box find_process_mode). */
  find_process?: boolean;
  /** @deprecated derived from auto_select === "smart" */
  smart_switch?: boolean;
  /** `generated` or `singbox:<profile_id>`. */
  runtime_source?: string;
  /** Which core runs: `singbox` (default) | `xray` | `mihomo`. */
  core_type?: CoreKind;
  /** Multi-core mode master switch (sing-box main mode only): protocols
   * pinned to a non-main core egress through a companion core process. */
  multi_core_enabled?: boolean;
  /** Per-protocol core routing rows (delegations only; missing protocols
   * follow the main core). */
  protocol_cores?: ProtocolCoreItem[];
  /** Base loopback port for the sidecar's per-node inbounds. */
  sidecar_port?: number;
  /** TLS ClientHello fragmentation on the sing-box generator (`tls.fragment`
   *  on TLS-bearing node outbounds). Effective only under the sing-box core. */
  tls_fragment_singbox?: boolean;
  /** Same for the Xray generator (freedom `fragment` outbound +
   * `sockopt.dialerProxy`). Effective only under the Xray core. */
  tls_fragment_xray?: boolean;
}

/** One protocol→core row of the multi-core settings table. */
export interface ProtocolCoreItem {
  /** `Protocol::as_str` value, e.g. "vless". */
  protocol: string;
  /** Sidecar `CoreKind` the protocol is pinned to: "xray" | "mihomo". */
  core: string;
}

/** Kernel binary kind. */
export type CoreKind = "singbox" | "xray" | "mihomo";

/** Manual / app smart switch / sing-box urltest. */
export type AutoSelectMode = "off" | "smart" | "kernel";

export type ThemeId = "aerospace" | "day";

export type HeroStyle = "particle" | "classic" | "smiley";

export type TrayIconStyle = "badge" | "mark" | "ghost" | "buddy" | "danger" | "danger2" | "ghost2" | "faceid" | "saturn" | "saturn_classic";

export interface GenerateConfigResult {
  path: string;
  selected_tag: string;
  outbound_count: number;
  mixed_port: number;
  api_port: number;
  preview: string;
}

export interface CoreInfo {
  /** `singbox` | `xray` | `mihomo`. */
  kind: CoreKind;
  /** Display name: sing-box / Xray. */
  name: string;
  installed: boolean;
  version?: string | null;
  path?: string | null;
  platform: string;
  latest_version?: string | null;
  update_available: boolean;
  /** bundled | downloaded | missing */
  source: string;
  bundled_version?: string | null;
  /** Pinned factory version (backend `fallback_version`); restore target
   *  for cores with no bundled copy — re-downloads this exact tag. */
  factory_version?: string | null;
}

export interface CoreDownloadResult {
  kind?: CoreKind | string;
  version: string;
  path: string;
  asset_name: string;
  platform: string;
  bytes: number;
}

export interface CoreDownloadProgress {
  kind?: CoreKind | string;
  /** "assets" = post-install prefetch of geodata/wintun (stage 4 of 4). */
  stage: "preparing" | "downloading" | "installing" | "assets" | "done";
  downloaded: number;
  total?: number | null;
  percent?: number | null;
  via_proxy: boolean;
  version: string;
}

export type CoreState =
  | "stopped"
  | "starting"
  | "running"
  | "stopping"
  | "error";

/** One detected network issue (detection only — the app never auto-applies a fix). */
export interface DiagnosticIssue {
  id: string;
  issue: string;
  suggestion: string;
}

export interface NetworkDiagnosticsResult {
  issues: DiagnosticIssue[];
}

export interface ProxyStatus {
  running: boolean;
  core_state: CoreState;
  system_proxy: boolean;
  tun_enabled: boolean;
  /** Persisted desired traffic capture mode. */
  capture_mode?: "off" | "system" | "tun";
  /** rule | global | direct */
  outbound_mode: string;
  mixed_port: number;
  api_port: number;
  current_node_id?: string | null;
  error?: string | null;
  core_path?: string | null;
  config_path?: string | null;
  upload_speed: number;
  download_speed: number;
  upload_total: number;
  download_total: number;
  connections: number;
  /** @deprecated use auto_select === "smart" */
  smart_switch?: boolean;
  /** off | smart | kernel */
  auto_select?: AutoSelectMode | string;
  /** Unix seconds when core last started (uptime = now - this). */
  core_started_at?: number | null;
  /** `generated` or `singbox`. */
  runtime_source?: string;
  runtime_profile_id?: string | null;
  runtime_profile_name?: string | null;
  custom_has_clash_api?: boolean;
  custom_has_tun?: boolean;
  custom_inbound_port?: number | null;
  /** Resident memory (bytes) of the core process, when known. */
  core_memory_bytes?: number | null;
  /** Which core is active: `singbox` (default) | `xray` | `mihomo`. */
  core_type?: CoreKind | string;
  /** True when the running core has elevated privileges (macOS: setuid-root;
   *  Windows: UAC). */
  core_elevated?: boolean;
  /** Companion sidecar process is running (sing-box main mode). Never true
   * under other cores. */
  sidecar_running?: boolean;
  /** Alive sidecar core kinds (e.g. ["xray","mihomo"]); empty when none. */
  sidecar_kinds?: string[];
}

export type RuleType =
  | "domain"
  | "domain_suffix"
  | "domain_keyword"
  | "ip_cidr"
  | "process"
  | "geoip";

export interface RuleSetSummary {
  id: string;
  name: string;
  builtin: boolean;
  rule_count: number;
  /** Multiple sets can be enabled and merged for routing. */
  enabled: boolean;
  ownership: "builtin" | "user" | "system";
  strategy: RuleSetStrategy;
  /** Set-level route parameters (strategy === "node" | "filter" | "chain"). */
  node_id?: string | null;
  node_name?: string | null;
  /** Explicit multi-node pool members (strategy === "node", 2+ picks). */
  node_ids?: string[];
  smart_include?: string[];
  smart_exclude?: string[];
  /** When strategy is `chain`: whole-set chain id. */
  chain_id?: string | null;
  chain_name?: string | null;
  /** When strategy is `subscription`: whole-set subscription id (+ name snapshot). */
  subscription_id?: string | null;
  subscription_name?: string | null;
  dns_strategy: RuleSetDnsStrategy;
  /** Restorable by Reset: only the bundled remote rule sets. */
  resettable: boolean;
  remote?: RemoteRuleSetConfig | null;
}

/** Whole-set route strategies. `node` (pinned node), `filter`
 *  (keyword-filtered pool), `subscription` (pool of one subscription's
 *  nodes), and `chain` (multi-hop chain) are whole-set pins whose
 *  parameters live on the set level; `smart` (Mixed) keeps per-rule
 *  decisions. A `subscription` pool may additionally carry
 *  `smart_include`/`smart_exclude` as an optional narrowing — the compound
 *  "subscription + whitelist" rule. */
export type RuleSetStrategy =
  | "proxy"
  | "direct"
  | "block"
  | "node"
  | "filter"
  | "subscription"
  | "chain"
  | "smart";
export type RuleSetDnsStrategy = "local" | "domestic" | "remote";

export interface RemoteRuleSetConfig {
  url: string;
  format: "source" | "binary" | string;
  update_interval: "disabled" | "1h" | "12h" | "24h" | string;
  /** Whole-set route; `node`/`smart` use the set-level pin / filters. */
  target: RuleTarget;
  local_path?: string | null;
  download_status?: "idle" | "downloading" | "ready" | "error" | string;
  download_error?: string | null;
  last_update?: number | null;
  last_attempt?: number | null;
  rule_count?: number | null;
}

export interface RemoteRuleItem {
  index: number;
  kind: string;
  summary: string;
  raw: string;
  raw_truncated: boolean;
  complex: boolean;
}

export interface RemoteRulePage {
  total: number;
  offset: number;
  limit: number;
  items: RemoteRuleItem[];
}

export interface RuleSet {
  id: string;
  name: string;
  builtin: boolean;
  enabled: boolean;
  ownership: "builtin" | "user" | "system";
  strategy: RuleSetStrategy;
  /** When strategy is `node`: whole-set pinned node id. */
  node_id?: string | null;
  /** Snapshot name at pin time (stale UI when id missing). */
  node_name?: string | null;
  /** When strategy is `filter` (always) or `subscription` (optional
   *  narrowing): whitelist keywords (OR). Empty = all nodes. */
  smart_include?: string[];
  /** When strategy is `filter` (always) or `subscription` (optional
   *  narrowing): blacklist keywords (OR). */
  smart_exclude?: string[];
  /** When strategy is `chain`: whole-set chain id. */
  chain_id?: string | null;
  /** Snapshot name at pin time (stale UI when id missing). */
  chain_name?: string | null;
  /** When strategy is `subscription`: the subscription whose nodes form the pool. */
  subscription_id?: string | null;
  /** Snapshot name at pin time (stale UI when the subscription is gone). */
  subscription_name?: string | null;
  dns_strategy: RuleSetDnsStrategy;
  remote?: RemoteRuleSetConfig | null;
  dns_rules: DnsRule[];
  rules: Rule[];
}

export type RuleTarget =
  | "direct"
  | "proxy"
  | "block"
  | "node"
  | "smart"
  | "subscription"
  | "chain";

export interface Rule {
  id: string;
  ord: number;
  type: RuleType;
  payload: string;
  target: RuleTarget;
  enabled: boolean;
  /** When target is `node`: pinned subscription node id. */
  node_id?: string | null;
  /** Snapshot name at save time (stale UI when id missing). */
  node_name?: string | null;
  /** Smart-mode whitelist: name must contain any keyword (OR). Empty = no
   *  whitelist. Also narrows a `subscription`-target rule when given. */
  smart_include?: string[];
  /** Smart-mode blacklist: name containing any keyword is skipped (OR).
   *  Also narrows a `subscription`-target rule when given. */
  smart_exclude?: string[];
  /** When target is `chain`: chain id to route through. */
  chain_id?: string | null;
  /** Snapshot name at save time (stale UI when id missing). */
  chain_name?: string | null;
  /** When target is `subscription`: the subscription whose nodes form the pool. */
  subscription_id?: string | null;
  /** Snapshot name at save time (stale UI when the subscription is gone). */
  subscription_name?: string | null;
}

/** How a [[NodePool]] selects its member nodes. */
export type PoolMode =
  | { mode: "explicit"; node_ids: string[] }
  | { mode: "keyword"; include: string[]; exclude: string[] };

/** Named, reusable node pool — referenced by chain hops and by
 *  Rule/RuleSet `chain` targets (via the chain's hops), so multiple
 *  chains can share one pool definition. */
export interface NodePool {
  id: string;
  name: string;
  mode: PoolMode;
}

/** One hop in a [[ProxyChain]] — either a single pinned node or a pool
 *  (resolved to that pool's selector/urltest outbound at build time). */
export type ChainHop =
  | { kind: "node"; node_id: string }
  | { kind: "pool"; pool_id: string };

/** Named, ordered chain of hops, entry point first. Built into a sing-box
 *  `detour` chain: hop[0]'s outbound detours into hop[1], hop[1] into
 *  hop[2], … the last hop exits directly. Must have at least 2 hops. */
export interface ProxyChain {
  id: string;
  name: string;
  hops: ChainHop[];
}

/** One hop's chain-diagnosis probes (see `services/chain_diag.rs`). */
export interface ChainHopDiag {
  label: string;
  kind: "node" | "pool" | string;
  stale: boolean;
  /** Latency of the hop alone (plain node tag / shared pool selector). */
  soloMs?: number | null;
  soloError?: string | null;
  /** Latency through the chain prefix ending at this hop (whole chain for
   *  the last hop — the exit rules point there). */
  chainedMs?: number | null;
  chainedError?: string | null;
}

export interface ChainDiagnosis {
  hops: ChainHopDiag[];
  /** Real-world exit verification. */
  exit: ChainExitProbe;
}

/** Geo/quality facts from api.ip.sb/geoip as seen by the chain's exit. */
export interface ChainExitGeo {
  ip: string;
  country?: string | null;
  countryCode?: string | null;
  region?: string | null;
  city?: string | null;
  asn?: string | null;
  asnOrganization?: string | null;
  organization?: string | null;
  timezone?: string | null;
}

export interface ChainExitProbe {
  geo?: ChainExitGeo | null;
  ipError?: string | null;
  /** Real HTTPS round-trip to https://api.ip.sb/ip through the whole chain. */
  ipSbMs?: number | null;
  ipSbError?: string | null;
}

/** Live connection or historical request row */
export interface ConnectionView {
  id: string;
  destination: string;
  host: string;
  network: string;
  conn_type: string;
  node_tag: string;
  node_name: string;
  /** Owning subscription name (for tooltip). */
  subscription_name?: string;
  chains: string[];
  chains_display: string;
  rule: string;
  rule_payload: string;
  process: string;
  source: string;
  upload: number;
  download: number;
  start: string;
  first_seen?: number | null;
  last_seen?: number | null;
  closed?: boolean;
  closed_at?: number | null;
}

export interface LiveConnectionBatch {
  rows: ConnectionView[];
  removed_ids: string[];
  /** Full id order. Omitted when membership is unchanged since the client's
   * last `order_revision` — then merge `rows` in place without reordering. */
  order_ids?: string[] | null;
  order_revision: number;
  revision: number;
  unchanged: boolean;
  full: boolean;
}
