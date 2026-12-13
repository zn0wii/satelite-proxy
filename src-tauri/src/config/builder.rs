//! Build sing-box JSON from normalized [`ProxyNode`]s.

use crate::config::dns_build::{build_dns_section, build_hosts_route_rules, extend_hosts_layer};
use crate::config::punycode::to_ascii_domain;
use crate::config::server_dns::{server_hostname, singbox_resolver_server, singbox_resolver_tag};
use crate::domain::{
    builtin_remote_ip_only, AutoSelectMode, DnsServerSpec, DnsSettings, ExtraInbound, OutboundMode,
    Protocol, ProtocolConfig, ProxyNode, Rule, RuleSet, RuleSetStrategy, RuleTarget, RuleType,
    ServerDns, TlsConfig, Transport,
};
use crate::error::{AppError, AppResult};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Loopback-only mixed inbound through which `diagnose_chain` fetches echo
/// services with a per-chain selector (see the "Diagnostics egress" comment
/// in `build_singbox_config`). Uncommon port; a conflict fails core startup
/// with a port-in-use error naming it.
pub const DIAG_INBOUND_PORT: u16 = 26486;
pub const DIAG_INBOUND_TAG: &str = "diag-in";
pub const DIAG_SELECTOR_TAG: &str = "chain-diag";
/// Tag of the probe lane's inbound (see [`ProbeLane`]).
pub const PROBE_INBOUND_TAG: &str = "probe-in";
/// Port of last resort for the probe lane, used only when the OS won't
/// hand out a free one (see `runtime::pick_probe_port`).
pub const PROBE_FALLBACK_PORT: u16 = 26487;

#[derive(Clone)]
pub struct BuildOptions {
    pub mixed_port: u16,
    /// Main mixed inbound listens on 0.0.0.0 (LAN) instead of 127.0.0.1.
    pub allow_lan: bool,
    pub api_port: u16,
    /// Additional mixed/http listeners (settings-managed).
    pub extra_inbounds: Vec<ExtraInbound>,
    pub api_secret: String,
    /// Preferred node id; falls back to first node.
    pub current_node_id: Option<String>,
    pub log_level: String,
    pub rules: Vec<Rule>,
    /// Enabled unified sets in match-priority order.
    pub rule_sets: Vec<RuleSet>,
    /// Node id → owning subscription id, over the nodes passed to the
    /// generator. Feeds subscription-scoped node pools
    /// (`RuleTarget::Subscription`); empty means no node belongs to any.
    pub node_subscriptions: std::collections::HashMap<String, String>,
    /// Reusable node pools, referenced by chain hops (and, in the future,
    /// directly by rules). Always passed in full — pools don't have an
    /// enabled/disabled flag, unlike rule sets.
    pub pools: Vec<crate::domain::NodePool>,
    /// Named multi-hop chains, built into sing-box `detour` chains.
    pub chains: Vec<crate::domain::ProxyChain>,
    /// Enable TUN inbound (global capture).
    pub tun_enabled: bool,
    /// system | gvisor | mixed
    pub tun_stack: String,
    /// DNS module settings (always applied).
    pub dns: DnsSettings,
    /// Rule / Global / Direct.
    pub outbound_mode: OutboundMode,
    /// `route.final` in Rule mode: proxy | direct | block.
    pub route_final: String,
    /// off/smart → selector; kernel → urltest.
    pub auto_select: AutoSelectMode,
    /// URL for kernel urltest (and shared probe default).
    pub probe_url: String,
    /// Resolve the originating process per connection (sing-box
    /// `find_process_mode`: on → always, off → off).
    pub find_process: bool,
    /// Include an IPv6 address on the TUN interface. Off by default: most
    /// budget VPS nodes have no IPv6 egress, and an IPv6-addressed tun makes
    /// the OS treat the machine as dual-stack — apps (notably Chrome) then
    /// prefer AAAA/v6 and black-hole against a node with no v6 route out.
    pub tun_ipv6: bool,
    /// Reject sniffed QUIC (UDP/443) traffic so browsers fall back to TCP.
    /// See `AppSettings::block_quic` doc for the congestion-control rationale.
    pub block_quic: bool,
    /// Bypass localhost and LAN segments with built-in direct rules appended
    /// after the rule sets (a safety net ahead of `route.final`). Rule mode
    /// only; Global proxies everything by explicit user choice.
    pub bypass_lan: bool,
    /// macOS-only, Xray-only: the `utunN` device name to bind the TUN
    /// inbound to. Xray's darwin backend rejects any name that does not
    /// parse as `utun<digits>` (unlike sing-box, which lets the OS assign
    /// one), so the caller must probe a free index before building the
    /// config. `None` on other platforms/cores, where Xray accepts an
    /// arbitrary interface name.
    pub tun_interface_name: Option<String>,
    /// Nodes routed through the companion Xray sidecar process (loopback
    /// socks outbounds). `None`/empty = fully native config (default).
    pub sidecar: Option<SidecarPlan>,
    /// Per-node probe lane for unified-delay measurement
    /// (`services::unified_delay`). `None` = not emitted.
    pub probe: Option<ProbeLane>,
    /// TLS ClientHello fragmentation: sing-box generator sets `tls.fragment`
    /// on TLS-bearing node outbounds (settings `tls_fragment_singbox`).
    pub tls_fragment_singbox: bool,
    /// Same feature, Xray generator: freedom `fragment` outbound (tlshello)
    /// + `sockopt.dialerProxy` on TLS-bearing nodes (settings
    /// `tls_fragment_xray`).
    pub tls_fragment_xray: bool,
}

impl BuildOptions {
    pub fn normalized_tun_stack(&self) -> &str {
        match self.tun_stack.to_ascii_lowercase().as_str() {
            "system" => "system",
            "gvisor" => "gvisor",
            _ => "mixed",
        }
    }

    pub fn normalized_route_final(&self) -> &str {
        match self.route_final.to_ascii_lowercase().as_str() {
            "direct" => "direct",
            "block" => "block",
            _ => "proxy",
        }
    }
}

/// The config's probe lane: a loopback-only mixed inbound carrying one
/// account per node outbound, and a route rule per account sending it out
/// through that node. The app uses it to measure a node's unified delay
/// itself — two requests over one connection, the second timed — because
/// sing-box's delay API always measures a cold request. Rules match on
/// `inbound` + `auth_user`, ahead of every user rule, so they neither
/// disturb user traffic nor get overridden by it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeLane {
    pub port: u16,
    /// Password shared by the accounts; the outbound tag is the username.
    pub secret: String,
}

/// Nodes delegated to a sidecar process (`settings.protocol_cores` pins).
///
/// Each entry maps a node id to the loopback port of its dedicated sidecar
/// inbound (`127.0.0.1:port`, one mixed inbound per node in the target
/// sidecar's config) plus the sidecar core that owns it. Delegated nodes are
/// emitted into the sing-box config as plain `socks` outbounds pointing at
/// that port — the tag stays [`outbound_tag`], so selectors, rule pins,
/// smart pools and the Clash API hot-switch keep working unchanged; only
/// the egress path detours through the sidecar. The kind is informational
/// for the sing-box emission (any loopback socks peer behaves the same);
/// the runtime uses it to route entries to the right sidecar process.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SidecarPlan {
    /// Delegated entries in delegation order.
    pub ports: Vec<SidecarPort>,
}

/// One delegated node: which sidecar core carries it and on which port.
#[derive(Debug, Clone, PartialEq)]
pub struct SidecarPort {
    pub node_id: String,
    pub port: u16,
    pub kind: crate::core::CoreKind,
}

impl SidecarPlan {
    pub fn port_for(&self, node_id: &str) -> Option<u16> {
        self.ports
            .iter()
            .find(|e| e.node_id == node_id)
            .map(|e| e.port)
    }

    /// Entries delegated to a specific sidecar core, in plan order.
    pub fn entries_for(&self, kind: crate::core::CoreKind) -> Vec<&SidecarPort> {
        self.ports.iter().filter(|e| e.kind == kind).collect()
    }

    /// Which sidecar cores the plan actually uses (stable order).
    pub fn used_kinds(&self) -> Vec<crate::core::CoreKind> {
        let mut kinds = Vec::new();
        for e in &self.ports {
            if !kinds.contains(&e.kind) {
                kinds.push(e.kind);
            }
        }
        kinds
    }
}

/// Whether the TUN sidecar loop-guard rules must be emitted (see the
/// injection site in [`build_singbox_config`]). Only meaningful with TUN:
/// under system-proxy mode the sidecar's own egress never transits
/// sing-box, and a process rule would be inert (process info is only
/// resolvable for TUN-captured connections).
fn tun_sidecar_guard_needed(opts: &BuildOptions) -> bool {
    opts.tun_enabled
        && opts
            .sidecar
            .as_ref()
            .is_some_and(|plan| !plan.ports.is_empty())
}

/// Process-name variants a sidecar core's binary matches in a sing-box
/// `process_name` rule: the match is an exact, case-sensitive map lookup on
/// `filepath.Base(executable_path)`, and the staged binary name differs per
/// platform (`xray.exe` on Windows, `xray` elsewhere — `CoreKind::binary_name`).
/// Emitting both keeps the generated config platform-agnostic; the non-native
/// variant simply never matches. Case-sensitivity is harmless here because
/// the app stages and spawns these binaries itself with lowercase names.
fn sidecar_process_names(kind: crate::core::CoreKind) -> &'static [&'static str] {
    match kind {
        crate::core::CoreKind::Xray => &["xray", "xray.exe"],
        crate::core::CoreKind::Mihomo => &["mihomo", "mihomo.exe"],
        crate::core::CoreKind::SingBox => &["sing-box", "sing-box.exe"],
    }
}

#[derive(Debug)]
pub struct BuiltConfig {
    pub value: Value,
    pub outbound_tags: Vec<String>,
    pub selected_tag: String,
}

/// Convert nodes into a complete sing-box config document.
pub fn build_singbox_config(nodes: &[ProxyNode], opts: &BuildOptions) -> AppResult<BuiltConfig> {
    if nodes.is_empty() {
        return Err(AppError::Config(
            "no nodes available; import a subscription first".into(),
        ));
    }

    // Last-line defense: stored nodes normally keep unique ids (import and
    // store-load both normalize), but any surviving collision would emit two
    // outbounds with the same `node-<id[..16]>` tag and sing-box rejects the
    // whole config. Work on a normalized copy so every tag reference inside
    // this build (selector members, route pins, smart pools) stays consistent.
    let mut owned_nodes = nodes.to_vec();
    let renamed = ProxyNode::ensure_unique_ids(owned_nodes.iter_mut());
    if renamed > 0 {
        crate::app_log::warn(
            "singbox_config",
            format!("{renamed} 个节点 id 重复，已在生成时改写 tag 以避免 sing-box 校验失败"),
        );
    }
    let nodes: &[ProxyNode] = &owned_nodes;

    let mut node_outbounds = Vec::new();
    let mut node_endpoints = Vec::new();
    let mut tags = Vec::new();
    let mut errors = Vec::new();

    for node in nodes {
        // Sidecar-delegated node: keep the same tag but emit a plain socks
        // outbound pointing at the node's dedicated sidecar inbound, so
        // selectors / rule pins / smart pools / Clash hot-switch all keep
        // working while the egress path detours through the Xray process.
        // WireGuard is endpoint-shaped and chains keep native semantics —
        // both are excluded from delegation when the plan is computed.
        if let Some(port) = opts
            .sidecar
            .as_ref()
            .and_then(|plan| plan.port_for(&node.id))
        {
            let tag = outbound_tag(node);
            tags.push(tag.clone());
            node_outbounds.push(json!({
                "type": "socks",
                "tag": tag,
                "server": "127.0.0.1",
                "server_port": port,
            }));
            continue;
        }
        match node_to_outbound(node) {
            Ok((tag, outbound, extra_outbounds)) => {
                tags.push(tag);
                // Detour outbounds (e.g. shadowtls) aren't user-selectable
                // nodes, so they're appended to the outbounds list but kept
                // out of `tags`. They must precede the outbound that
                // references them via `detour`.
                node_outbounds.extend(extra_outbounds);
                if matches!(node.protocol, Protocol::WireGuard) {
                    node_endpoints.push(outbound);
                } else {
                    node_outbounds.push(outbound);
                }
            }
            Err(e) => errors.push(format!("{}: {e}", node.name)),
        }
    }

    if node_outbounds.is_empty() && node_endpoints.is_empty() {
        return Err(AppError::Config(format!(
            "failed to map any node to outbound: {}",
            errors.join("; ")
        )));
    }
    // Nodes the running setup can't serve are filtered from this config —
    // always say so, one warn per node, so "my node disappeared" has an
    // answer in the log. They stay in the node store untouched and show up
    // again when the core setup supports them (different core, or multi-core
    // delegation covering their protocol).
    for reason in &errors {
        crate::app_log::warn("singbox_config", format!("filtered node: {reason}"));
    }

    let selected_tag = resolve_selected_tag(nodes, &tags, opts.current_node_id.as_deref());
    let effective_rules = effective_route_rules(&opts.rule_sets, &opts.rules);

    let mut outbounds = Vec::new();
    // Main group: selector (manual / app smart) vs urltest (kernel auto).
    if opts.auto_select.is_kernel() {
        let url = if opts.probe_url.trim().is_empty() {
            "https://www.gstatic.com/generate_204".to_string()
        } else {
            opts.probe_url.trim().to_string()
        };
        // urltest only lists real nodes (never "direct" — would win on latency).
        outbounds.push(json!({
            "type": "urltest",
            "tag": "proxy",
            "outbounds": tags.clone(),
            "url": url,
            "interval": "1m",
            "tolerance": 50,
            "idle_timeout": "30m",
            "interrupt_exist_connections": false,
        }));
    } else {
        let mut selector_outbounds = tags.clone();
        selector_outbounds.push("direct".into());
        outbounds.push(json!({
            "type": "selector",
            "tag": "proxy",
            "outbounds": selector_outbounds,
            "default": selected_tag,
        }));
    }
    // Per-rule pools: keyword-filtered and subscription-scoped node pools.
    outbounds.extend(build_smart_rule_selectors(
        &effective_rules,
        nodes,
        &tags,
        &opts.node_subscriptions,
    ));
    // Whole-set pools for Filter / explicit node pool / Subscription sets
    // (local + remote).
    outbounds.extend(build_filter_set_selectors(
        &opts.rule_sets,
        nodes,
        &tags,
        &opts.node_subscriptions,
    ));
    // Named node pools (Proxy Chain feature) — selectors must precede the
    // chain outbounds below, which detour into them by tag.
    outbounds.extend(build_pool_selectors(&opts.pools, nodes, &tags));
    // Named multi-hop chains: per-hop outbounds wired together via `detour`.
    let (chain_outbounds, chain_entry_tags) =
        build_chain_outbounds(&opts.chains, &opts.pools, nodes, &tags);
    outbounds.extend(chain_outbounds);
    // Diagnostics egress (Proxy Chain feature): a loopback-only mixed inbound
    // plus an app-owned selector over every chain's exit tag. `diagnose_chain`
    // switches this selector through the Clash API and fetches an echo
    // service via the inbound — real exit-IP verification with no user rule
    // and no core restart. Emitted only when at least one chain resolves.
    let diag_members: Vec<String> = opts
        .chains
        .iter()
        .filter_map(|c| chain_entry_tags.get(&c.id).cloned())
        .collect();
    let has_diag = !diag_members.is_empty();
    if has_diag {
        let mut members = diag_members.clone();
        members.push("direct".into());
        let default = members[0].clone();
        outbounds.push(json!({
            "type": "selector",
            "tag": DIAG_SELECTOR_TAG,
            "outbounds": members,
            "default": default,
        }));
    }
    outbounds.extend(node_outbounds);
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));
    outbounds.push(json!({ "type": "block", "tag": "block" }));

    // TLS ClientHello fragmentation (settings `tls_fragment_singbox`): the
    // dial field lives inside the outbound `tls` object in sing-box
    // (`tls.fragment`, verified against v1.13.18 `check`). Only TLS-bearing
    // outbounds qualify — selectors/urltest/direct/block/loopback sidecar
    // socks have no `tls` and are skipped naturally. Chain-hop clones carry
    // their node's TLS too, so the post-pass covers both.
    if opts.tls_fragment_singbox {
        for outbound in outbounds.iter_mut() {
            if let Some(tls) = outbound.get_mut("tls") {
                if tls.get("enabled") == Some(&json!(true)) {
                    tls["fragment"] = json!(true);
                }
            }
        }
    }

    // Clash-style modes:
    // - Rule: user rules + configurable final (proxy|direct|block)
    // - Global: no user rules, final proxy
    // - Direct: no user rules, final direct
    let (apply_user_rules, route_final) = match opts.outbound_mode {
        OutboundMode::Rule => (true, opts.normalized_route_final()),
        OutboundMode::Global => (false, "proxy"),
        OutboundMode::Direct => (false, "direct"),
    };

    // DNS `final` is configured independently on the DNS page (local/domestic/
    // remote) and no longer follows the routing `final`.
    let mut built_dns = build_dns_section(&opts.dns, opts.tun_enabled, &effective_rules);
    add_server_dns(
        &mut built_dns.dns,
        &built_dns.default_resolver,
        nodes,
        &[&outbounds, &node_endpoints],
    );
    let (rule_set_defs, grouped_route_rules, grouped_dns_rules) = build_grouped_rule_sets(
        &opts.rule_sets,
        nodes,
        &tags,
        &chain_entry_tags,
        &opts.node_subscriptions,
    );
    if let Some(dns_rules) = built_dns.dns.get_mut("rules").and_then(Value::as_array_mut) {
        for rule in grouped_dns_rules.into_iter().rev() {
            dns_rules.insert(0, rule);
        }
    }

    let mut route_rules = Vec::new();
    // Sniff helps domain-based route / DNS on mixed + TUN
    route_rules.push(json!({ "action": "sniff" }));
    if tun_sidecar_guard_needed(opts) {
        // Loop guard for sidecar self-egress under TUN (multi-core mode):
        // the Xray/mihomo sidecars dial their nodes' real servers with
        // ordinary sockets, which auto_route captures right back into
        // tun-in — and routing sends that traffic through the very node
        // delegated to the sidecar, looping forever. sing-box's own egress
        // escapes via route.auto_detect_interface, but that protection is
        // per-process and covers only sing-box, so connections owned by a
        // sidecar binary must be sent direct here.
        //
        // Placement matters: this must precede hijack-dns / block-quic /
        // user rules. Sidecar DNS (UDP:53 to the system resolver) routed
        // direct also avoids the circular "resolve the node domain via
        // remote DoH through the proxy that needs that domain" dependency,
        // and QUIC-based delegated protocols (hysteria2/tuic via mihomo)
        // must not trip block-quic.
        let plan = opts.sidecar.as_ref().expect("guard check passed");
        let mut process_names: Vec<&str> = Vec::new();
        for kind in plan.used_kinds() {
            for name in sidecar_process_names(kind) {
                if !process_names.contains(name) {
                    process_names.push(name);
                }
            }
        }
        route_rules.push(json!({
            "process_name": process_names,
            "action": "route",
            "outbound": "direct"
        }));
        // Fallback for process lookup being unavailable (e.g. a future
        // macOS kernel ABI change breaking sing-box's searcher): delegated
        // nodes with IP-literal servers also match by destination. sing-box
        // rules can't be scoped to "only the sidecar's connections", so
        // this also sends any other captured traffic to those IPs direct —
        // acceptable for dedicated server IPs; domain-based (CDN) servers
        // rely on the process rule alone.
        let mut server_ips: Vec<String> = Vec::new();
        for entry in &plan.ports {
            let Some(node) = nodes.iter().find(|n| n.id == entry.node_id) else {
                continue;
            };
            if let Ok(ip) = node.server.parse::<std::net::IpAddr>() {
                let cidr = match ip {
                    std::net::IpAddr::V4(_) => format!("{ip}/32"),
                    std::net::IpAddr::V6(_) => format!("{ip}/128"),
                };
                if !server_ips.contains(&cidr) {
                    server_ips.push(cidr);
                }
            }
        }
        if !server_ips.is_empty() {
            route_rules.push(json!({
                "ip_cidr": server_ips,
                "action": "route",
                "outbound": "direct"
            }));
        }
    }
    if has_diag {
        // Diagnostics traffic wins over every user rule: the diag inbound is
        // app-owned and its whole purpose is per-selector egress, regardless
        // of what the user's rules would do with the echo-service domain.
        route_rules.push(json!({
            "inbound": [DIAG_INBOUND_TAG],
            "outbound": DIAG_SELECTOR_TAG
        }));
    }
    if opts.probe.is_some() {
        // One rule per node: the lane's account for a node leaves through
        // that node, whatever the user's rules, modes or route.final say.
        for tag in &tags {
            route_rules.push(json!({
                "inbound": [PROBE_INBOUND_TAG],
                "auth_user": [tag],
                "outbound": tag
            }));
        }
    }
    if opts.block_quic {
        // QUIC relayed through XUDP-in-TCP carries two independent congestion
        // controllers (inner QUIC, outer TCP); on a mediocre link that fights
        // itself and stutters video. Rejecting sniffed QUIC makes browsers
        // fall back to TCP-based HTTP, which the proxy handles natively.
        // Must run after sniff (needs the detected protocol) and is safe
        // ahead of the DNS hijack rule below since DNS is a distinct protocol.
        route_rules.push(json!({ "protocol": "quic", "action": "reject" }));
    }
    if built_dns.want_hijack || opts.tun_enabled {
        route_rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));
    }
    // Hosts must also apply to mixed/system-proxy connections, which can pass a
    // domain directly to the outbound without performing a DNS query.
    route_rules.extend(build_hosts_route_rules(&opts.dns.effective_hosts()));
    if apply_user_rules {
        if opts.rule_sets.is_empty() {
            route_rules.extend(build_route_rules(
                &opts.rules,
                nodes,
                &tags,
                &chain_entry_tags,
                &opts.node_subscriptions,
            ));
        } else {
            route_rules.extend(grouped_route_rules);
        }
        if opts.bypass_lan {
            // localhost + LAN safety net before route.final. Emitted after the
            // rule sets so explicit user rules keep winning, and domain
            // classification (geosite sets) stays ahead of IP matching.
            // Pre-1.12 kernels resolved FQDNs for bare IP rules (breaking the
            // DNS split); 1.12+ only resolve via an explicit `resolve` action
            // (which we never emit) — IP rules now simply don't match domain
            // destinations, so domain rules must classify first or proxied
            // traffic falls through to the IP/final tier unresolved.
            // Verified empirically on 1.13.15.
            route_rules.push(json!({
                "domain_suffix": ["local", "localhost"],
                "action": "route",
                "outbound": "direct"
            }));
            // ip_is_private covers loopback, RFC1918, link-local and their
            // IPv6 counterparts in one matcher.
            route_rules.push(json!({
                "ip_is_private": true,
                "action": "route",
                "outbound": "direct"
            }));
        }
    }

    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": if opts.allow_lan { "0.0.0.0" } else { "127.0.0.1" },
        "listen_port": opts.mixed_port
    })];

    for inb in &opts.extra_inbounds {
        inbounds.push(json!({
            "type": inb.kind,
            "tag": format!("in-{}-{}", inb.kind, inb.port),
            "listen": if inb.allow_lan { "0.0.0.0" } else { "127.0.0.1" },
            "listen_port": inb.port
        }));
    }

    if has_diag {
        // Loopback-only egress for chain diagnostics (see the selector note
        // above) — never exposed to the LAN.
        inbounds.push(json!({
            "type": "mixed",
            "tag": DIAG_INBOUND_TAG,
            "listen": "127.0.0.1",
            "listen_port": DIAG_INBOUND_PORT
        }));
    }

    if let Some(probe) = &opts.probe {
        // Loopback-only and password-protected: every account is one node.
        inbounds.push(json!({
            "type": "mixed",
            "tag": PROBE_INBOUND_TAG,
            "listen": "127.0.0.1",
            "listen_port": probe.port,
            "users": tags.iter().map(|tag| json!({
                "username": tag,
                "password": probe.secret
            })).collect::<Vec<_>>()
        }));
    }

    if opts.tun_enabled {
        // strict_route drops packets that don't match auto_route's rules —
        // on macOS this used to be Windows-only over concern it could block
        // host → 127.0.0.1 (clash_api / mixed) while TUN is up. In practice
        // `route_exclude_address` below already carves out the loopback
        // range, so that conflict doesn't materialize; leaving strict_route
        // off on macOS/Linux instead lets traffic silently bypass the tunnel
        // (e.g. via a same-subnet route to the LAN gateway — see the DNS
        // pollution writeup). Enable it on every platform.
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "address": tun_addresses(opts.tun_ipv6),
            "mtu": 9000,
            "auto_route": true,
            "strict_route": true,
            "route_exclude_address": ["127.0.0.0/8", "::1/128"],
            "stack": opts.normalized_tun_stack()
        }));
    }

    let mut value = json!({
        "log": {
            "level": opts.log_level,
            "timestamp": true
        },
        "dns": built_dns.dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rule_set": rule_set_defs,
            "rules": route_rules,
            "final": route_final,
            "auto_detect_interface": true,
            "default_domain_resolver": built_dns.default_resolver,
            // Resolve the originating process for each connection so the
            // Clash API connections list (and our traffic page) shows a real
            // process name. 1.13 uses route.find_process (bool).
            "find_process": opts.find_process
        },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", opts.api_port),
                "secret": opts.api_secret,
                "default_mode": opts.outbound_mode.as_str()
            },
            // Persist the fakeip mapping table across core restarts. Without
            // this, every restart resets 198.18.x.x ⇄ domain mappings to
            // empty, and OS/app-level caches of the old fakeip briefly point
            // nowhere ("works after a moment"). `cache.db` is a relative path
            // — the core's cwd is anchored to the config directory (always
            // writable) by `CoreManager::start_with_ports`.
            "cache_file": {
                "enabled": true,
                "path": "cache.db",
                "store_fakeip": true
            }
        }
    });
    if !node_endpoints.is_empty() {
        value["endpoints"] = json!(node_endpoints);
    }

    // Post-build sanity scan: sing-box requires outbound + endpoint tags to
    // be globally unique. Collisions should be impossible after the entry
    // normalization; if one ever slips through (e.g. a non-node group tag),
    // leave a precise trace — the core's `check -c` still rejects it with
    // the authoritative error.
    if let Some(outbounds) = value.get("outbounds").and_then(Value::as_array) {
        let endpoint_tags = value
            .get("endpoints")
            .and_then(Value::as_array)
            .map(|eps| {
                eps.iter()
                    .filter_map(|e| e.get("tag").and_then(Value::as_str))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let mut seen = std::collections::HashSet::new();
        let dups: Vec<&str> = outbounds
            .iter()
            .filter_map(|o| o.get("tag").and_then(Value::as_str))
            .chain(endpoint_tags.iter().copied())
            .filter(|t| !seen.insert(t.to_string()))
            .collect();
        if !dups.is_empty() {
            crate::app_log::error(
                "singbox_config",
                format!(
                    "生成结果存在重复 tag（将由内核校验拦截）: {}",
                    dups.join(", ")
                ),
            );
        }
    }

    Ok(BuiltConfig {
        value,
        outbound_tags: tags,
        selected_tag,
    })
}

/// TUN interface addresses. IPv4 is always present; IPv6 is opt-in (see
/// `BuildOptions::tun_ipv6` doc) since most nodes have no v6 egress and an
/// IPv6-addressed tun makes the OS (and Chrome specifically) prefer AAAA/v6,
/// black-holing every connection.
fn tun_addresses(ipv6: bool) -> Vec<&'static str> {
    let mut addrs = vec!["172.19.0.1/30"];
    if ipv6 {
        addrs.push("fdfe:dcba:9876::1/126");
    }
    addrs
}

pub(crate) fn effective_route_rules(sets: &[RuleSet], fallback: &[Rule]) -> Vec<Rule> {
    if sets.is_empty() {
        return fallback.to_vec();
    }
    let mut out = Vec::new();
    let mut global_ord = 10;
    for set in sets
        .iter()
        .filter(|set| set.enabled && set.remote.is_none())
    {
        // Whole-set pools (Filter / explicit node pool / subscription pool)
        // route through one whole-set group; letting their rules through
        // here would spawn per-rule selectors that nothing references (dead
        // outbounds).
        if set.is_pool() {
            continue;
        }
        let mut rules = set.rules.clone();
        rules.sort_by_key(|rule| rule.ord);
        for mut rule in rules {
            if let Some(target) = set.strategy.route_target() {
                rule.target = target;
                rule.node_id = None;
                rule.node_name = None;
                rule.smart_include.clear();
                rule.smart_exclude.clear();
                rule.subscription_id = None;
                rule.subscription_name = None;
            } else {
                clamp_rule_pin_to_set(set, &mut rule);
            }
            rule.ord = global_ord;
            global_ord += 10;
            out.push(rule);
        }
    }
    out
}

/// Clamp a rule's node/smart pin to the whole-set strategy. Plain sets
/// (proxy/direct/block) collapse pins to the strategy target; Node sets pin
/// to the set-level node; Filter sets rewrite the keywords to the set-level
/// filters; Subscription sets take the set-level subscription and its
/// optional keyword narrowing. Smart (Mixed) sets keep per-rule decisions
/// untouched.
pub(crate) fn clamp_rule_pin_to_set(set: &RuleSet, rule: &mut Rule) {
    if set.strategy == RuleSetStrategy::Smart
        || matches!(
            rule.target,
            RuleTarget::Proxy | RuleTarget::Direct | RuleTarget::Block
        )
    {
        return;
    }
    match set.strategy {
        RuleSetStrategy::Direct => rule.target = RuleTarget::Direct,
        RuleSetStrategy::Block => rule.target = RuleTarget::Block,
        RuleSetStrategy::Node => {
            // Set-level pin is authoritative; a stale id falls back to the
            // main `proxy` group inside resolve_rule_outbound.
            rule.target = RuleTarget::Node;
            rule.node_id = set.node_id.clone();
            rule.node_name = set.node_name.clone();
        }
        RuleSetStrategy::Filter => {
            rule.target = RuleTarget::Smart;
            rule.smart_include = set.smart_include.clone();
            rule.smart_exclude = set.smart_exclude.clone();
        }
        RuleSetStrategy::Subscription => {
            rule.target = RuleTarget::Subscription;
            rule.subscription_id = set.subscription_id.clone();
            rule.subscription_name = set.subscription_name.clone();
            // Set-level narrowing is authoritative: a per-rule keyword list
            // left over from a Mixed phase must not narrow the whole-set pool.
            rule.smart_include = set.smart_include.clone();
            rule.smart_exclude = set.smart_exclude.clone();
        }
        _ => rule.target = RuleTarget::Proxy,
    }
    // Only the subscription strategy keeps a subscription reference — a
    // leftover from an earlier strategy must not resurface as one.
    if set.strategy != RuleSetStrategy::Subscription {
        rule.subscription_id = None;
        rule.subscription_name = None;
    }
}

/// Register every enabled logical set as a sing-box rule-set, then reference
/// its tag once from route and once from DNS. Smart route sets are the only
/// exception: their per-item destinations are partitioned into internal child
/// rule-sets, while DNS still references the single logical parent tag.
///
/// A DNS rule that references a rule-set containing *any* `ip_cidr` condition
/// is always skipped on the DNS side: DNS resolution never has a destination
/// IP to evaluate `ip_cidr` against, so the reference is dead weight even on
/// pre-1.14 cores that merely tolerate it — sing-box 1.14+ additionally
/// rejects it outright (FATAL at check/startup) as Legacy Address Filter
/// Fields **whenever a fakeip rule is also present**, the classic
/// "resolve-real-then-check-geoip" split the deprecation targets. This holds
/// even if the same set also has domain rows. A domain-only rule-set that
/// happens to route through proxy still needs its DNS-side reference (that's
/// how "this rule-set uses remote DNS" is expressed), so the skip is keyed
/// off content, not source: inline sets look at their own `RuleType::IpCidr`
/// rows; remote sets look at `remote.contains_ip` from the last successful
/// download (`None` — not yet downloaded — keeps the reference, treating
/// unknown content as the more common domain-only case rather than
/// pessimistically dropping it). Bundled sets short-circuit all of that with
/// static knowledge (`builtin_remote_ip_only`): their content is known at
/// compile time, and their `contains_ip` metadata may be missing on stores
/// downloaded before the field existed.
fn build_grouped_rule_sets(
    sets: &[RuleSet],
    nodes: &[ProxyNode],
    tags: &[String],
    chain_entry_tags: &std::collections::HashMap<String, String>,
    node_subscriptions: &NodeSubscriptions,
) -> (Vec<Value>, Vec<Value>, Vec<Value>) {
    let mut definitions = Vec::new();
    let mut route_rules = Vec::new();
    let mut dns_rules = Vec::new();

    for set in sets.iter().filter(|set| set.enabled) {
        let skip_dns_rule = match &set.remote {
            Some(remote) => builtin_remote_ip_only(&set.id).or(remote.contains_ip) == Some(true),
            None => set
                .rules
                .iter()
                .any(|rule| rule.rule_type == RuleType::IpCidr),
        };

        if let Some(remote) = &set.remote {
            let Some(path) = remote
                .local_path
                .as_deref()
                .map(str::trim)
                .filter(|path| !path.is_empty())
            else {
                continue;
            };
            if !std::path::Path::new(path).is_file() {
                continue;
            }
            definitions.push(json!({
                "tag": set.id,
                "type": "local",
                "format": remote.format,
                "path": path,
            }));
        } else {
            // sing-box rejects an inline rule-set whose body is empty, so an
            // enabled-but-empty set is dropped together with every route/DNS
            // rule that would reference it.
            let Some(headless) = build_headless_rules(&set.rules) else {
                continue;
            };
            definitions.push(json!({
                "type": "inline",
                "tag": set.id,
                "rules": headless,
            }));
        }

        // Local sets route per rule: each rule's own target wins. Under a
        // plain strategy the per-rule choice is proxy/direct/block only —
        // node/smart/subscription pins (e.g. left over from an earlier smart
        // phase) are clamped to the set strategy; Node/Filter/Subscription
        // sets clamp them to the set-level pin / keyword pool / subscription
        // pool. `set_rule_set_strategy` and the batch path retarget all
        // rules on flip, so a plain set stays uniform unless the user
        // deliberately mixes per-rule routes. Remote sets have no local
        // rules and keep their single set-level route.
        if set.remote.is_none() {
            route_local_set_grouped(
                set,
                nodes,
                tags,
                chain_entry_tags,
                node_subscriptions,
                &mut definitions,
                &mut route_rules,
            );
        } else {
            route_rules.push(remote_set_route_rule(
                set,
                nodes,
                tags,
                chain_entry_tags,
                node_subscriptions,
            ));
        }

        if skip_dns_rule {
            continue;
        }
        if set.strategy == RuleSetStrategy::Block {
            dns_rules.push(json!({ "rule_set": [set.id], "action": "reject" }));
        } else {
            dns_rules.push(json!({
                "rule_set": [set.id],
                "action": "route",
                "server": set.dns_strategy.server_tag(),
            }));
        }
    }

    (definitions, route_rules, dns_rules)
}

/// Whole-set route rule for a remote set. Node pins and whole-set pools
/// (keyword / explicit node / subscription) fall back to the main `proxy`
/// group when the pin is stale / the pool is empty (no selector is emitted
/// in that case either — see `build_filter_set_selectors`).
fn remote_set_route_rule(
    set: &RuleSet,
    nodes: &[ProxyNode],
    tags: &[String],
    chain_entry_tags: &std::collections::HashMap<String, String>,
    node_subscriptions: &NodeSubscriptions,
) -> Value {
    if set.strategy == RuleSetStrategy::Block {
        return json!({ "rule_set": [set.id], "action": "reject" });
    }
    let pool_outbound = |members: Vec<String>| {
        if members.is_empty() {
            "proxy".to_string()
        } else {
            set.smart_set_outbound_tag()
        }
    };
    let outbound = match set.strategy {
        RuleSetStrategy::Direct => "direct".to_string(),
        RuleSetStrategy::Node if set.is_node_pool() => {
            pool_outbound(set_pool_tags(set, nodes, tags, node_subscriptions))
        }
        RuleSetStrategy::Node => node_pin_outbound(set.node_id.as_deref(), nodes, tags),
        RuleSetStrategy::Filter | RuleSetStrategy::Subscription => {
            pool_outbound(set_pool_tags(set, nodes, tags, node_subscriptions))
        }
        RuleSetStrategy::Chain => set
            .chain_id
            .as_deref()
            .and_then(|id| chain_entry_tags.get(id))
            .cloned()
            .unwrap_or_else(|| "proxy".to_string()),
        _ => "proxy".to_string(),
    };
    json!({ "rule_set": [set.id], "action": "route", "outbound": outbound })
}

/// Outbound tag of a pinned node, or the main `proxy` group when the id is
/// missing / stale / not part of the generated outbounds.
fn node_pin_outbound(node_id: Option<&str>, nodes: &[ProxyNode], tags: &[String]) -> String {
    if let Some(id) = node_id.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(node) = nodes.iter().find(|n| n.id == id) {
            let tag = outbound_tag(node);
            if tags.iter().any(|t| t == &tag) {
                return tag;
            }
        }
    }
    "proxy".into()
}

/// Member outbound tags of a whole-set explicit node pool (`node_ids`),
/// latency-sorted like keyword pools so the selector default is the
/// best-known member. Stale ids (subscription changed / node removed) are
/// dropped silently; an empty result makes callers fall back to `proxy`.
pub fn explicit_set_pool_tags(set: &RuleSet, nodes: &[ProxyNode], tags: &[String]) -> Vec<String> {
    sort_pool_tags(
        set.node_ids
            .iter()
            .filter_map(|id| nodes.iter().find(|n| n.id == *id))
            .filter_map(|n| live_pool_member(n, tags))
            .collect(),
    )
}

/// `(latency, tag)` for a node that is part of the generated outbounds.
fn live_pool_member(node: &ProxyNode, tags: &[String]) -> Option<(u32, String)> {
    let tag = outbound_tag(node);
    tags.iter()
        .any(|t| t == &tag)
        .then(|| (node.latency_ms.unwrap_or(u32::MAX / 4), tag))
}

/// Finish a pool: best historical latency first, so the pool group's default
/// is the best-known member. Stable — equally-scored members keep node order.
fn sort_pool_tags(mut pool: Vec<(u32, String)>) -> Vec<String> {
    pool.sort_by_key(|(lat, _)| *lat);
    pool.into_iter().map(|(_, tag)| tag).collect()
}

/// Node id → owning subscription id, over the nodes a generator received.
/// Feeds subscription-scoped pools ([`subscription_pool_tags`]).
pub type NodeSubscriptions = std::collections::HashMap<String, String>;

/// Member outbound tags of a subscription pool: every node of
/// `subscription_id` that is part of the generated config, narrowed by the
/// optional keyword filters (`include` / `exclude`, same semantics as
/// keyword pools — both empty = the whole subscription), latency-sorted like
/// keyword pools. An empty result — subscription missing, disabled, none of
/// its nodes served by this core, or nothing left after the filters — makes
/// callers fall back to `proxy`.
pub fn subscription_pool_tags(
    subscription_id: Option<&str>,
    include: &[String],
    exclude: &[String],
    nodes: &[ProxyNode],
    tags: &[String],
    node_subscriptions: &NodeSubscriptions,
) -> Vec<String> {
    let Some(subscription_id) = subscription_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    sort_pool_tags(
        nodes
            .iter()
            .filter(|n| {
                node_subscriptions
                    .get(&n.id)
                    .is_some_and(|sub| sub == subscription_id)
            })
            .filter(|n| crate::domain::name_matches_keywords(&n.name, include, exclude))
            .filter_map(|n| live_pool_member(n, tags))
            .collect(),
    )
}

/// Member tags of a rule's own pool — the per-rule keyword pool (`Smart`) or
/// subscription pool (`Subscription`, optionally keyword-narrowed). Empty for
/// every other target and for an empty pool.
pub fn rule_pool_tags(
    rule: &Rule,
    nodes: &[ProxyNode],
    tags: &[String],
    node_subscriptions: &NodeSubscriptions,
) -> Vec<String> {
    match rule.target {
        RuleTarget::Smart => smart_pool_tags(rule, nodes, tags),
        RuleTarget::Subscription => subscription_pool_tags(
            rule.subscription_id.as_deref(),
            &rule.smart_include,
            &rule.smart_exclude,
            nodes,
            tags,
            node_subscriptions,
        ),
        _ => Vec::new(),
    }
}

/// Member tags of a whole-set pool (`RuleSet::is_pool`: keyword Filter,
/// explicit node pool, or subscription pool). Empty for non-pool sets and
/// for an empty pool.
pub fn set_pool_tags(
    set: &RuleSet,
    nodes: &[ProxyNode],
    tags: &[String],
    node_subscriptions: &NodeSubscriptions,
) -> Vec<String> {
    if set.is_node_pool() {
        explicit_set_pool_tags(set, nodes, tags)
    } else if set.strategy == RuleSetStrategy::Subscription {
        subscription_pool_tags(
            set.subscription_id.as_deref(),
            &set.smart_include,
            &set.smart_exclude,
            nodes,
            tags,
            node_subscriptions,
        )
    } else if set.strategy == RuleSetStrategy::Filter {
        filter_pool_tags(&set.smart_include, &set.smart_exclude, nodes, tags)
    } else {
        Vec::new()
    }
}

/// Whole-set pool selectors for Filter-strategy sets, explicit node-pool
/// sets and subscription-pool sets (local + remote): one pool group per set,
/// tagged like a per-rule smart selector (`smart-<id prefix>` — set ids never
/// collide with rule hash ids) so smart_switch can probe/switch it through a
/// stand-in rule with the same id.
fn build_filter_set_selectors(
    sets: &[RuleSet],
    nodes: &[ProxyNode],
    tags: &[String],
    node_subscriptions: &NodeSubscriptions,
) -> Vec<Value> {
    let mut out = Vec::new();
    for set in sets.iter().filter(|set| set.enabled && set.is_pool()) {
        // Sets that contribute nothing to the config never reach a route
        // rule; a selector for them would be a dead outbound.
        if rule_set_is_empty_for_config(set) {
            continue;
        }
        let pool = set_pool_tags(set, nodes, tags, node_subscriptions);
        if pool.is_empty() {
            continue;
        }
        let default = pool.first().cloned().unwrap_or_else(|| "direct".into());
        out.push(json!({
            "type": "selector",
            "tag": set.smart_set_outbound_tag(),
            "outbounds": pool,
            "default": default,
        }));
    }
    out
}

/// Per-rule routing for a local set: group effective rules by resolved
/// outbound and emit one child inline rule-set per group (the parent set
/// definition stays registered for DNS). Shared by every local strategy —
/// Smart honors node/smart targets; plain strategies clamp them; Node/Filter
/// sets clamp to the set-level pin / keyword pool.
fn route_local_set_grouped(
    set: &RuleSet,
    nodes: &[ProxyNode],
    tags: &[String],
    chain_entry_tags: &std::collections::HashMap<String, String>,
    node_subscriptions: &NodeSubscriptions,
    definitions: &mut Vec<Value>,
    route_rules: &mut Vec<Value>,
) {
    // Whole-set pools route every follow-the-set rule through one whole-set
    // selector (falling back to `proxy` on an empty pool) instead of
    // per-rule tags: keyword Filter, explicit node pool and subscription
    // pool alike.
    let pool_key = if set.is_pool() {
        let pool = set_pool_tags(set, nodes, tags, node_subscriptions);
        Some(format!(
            "route:{}",
            if pool.is_empty() {
                "proxy".to_string()
            } else {
                set.smart_set_outbound_tag()
            }
        ))
    } else {
        None
    };
    let mut groups: Vec<(String, Vec<Rule>)> = Vec::new();
    let mut sorted: Vec<Rule> = set
        .rules
        .iter()
        .filter(|rule| inline_rule_is_effective(rule))
        .cloned()
        .collect();
    sorted.sort_by_key(|rule| rule.ord);
    for mut rule in sorted {
        clamp_rule_pin_to_set(set, &mut rule);
        let key = if rule.target == RuleTarget::Block {
            "reject".to_string()
        } else if let Some(key) = pool_key.as_ref() {
            // Whole-set pool: the rule target that follows the set (Node for
            // an explicit pool, Smart for a keyword pool, Subscription for a
            // subscription pool) resolves to the set-level group; anything
            // else keeps its own per-rule route.
            let follows_pool = match set.strategy {
                RuleSetStrategy::Node => rule.target == RuleTarget::Node,
                RuleSetStrategy::Filter => rule.target == RuleTarget::Smart,
                RuleSetStrategy::Subscription => rule.target == RuleTarget::Subscription,
                _ => false,
            };
            if follows_pool {
                key.clone()
            } else {
                format!(
                    "route:{}",
                    resolve_rule_outbound(&rule, nodes, tags, chain_entry_tags, node_subscriptions,)
                )
            }
        } else {
            format!(
                "route:{}",
                resolve_rule_outbound(&rule, nodes, tags, chain_entry_tags, node_subscriptions)
            )
        };
        if let Some((_, rules)) = groups.iter_mut().find(|(group, _)| group == &key) {
            rules.push(rule);
        } else {
            groups.push((key, vec![rule]));
        }
    }
    // A uniform set keeps its classic shape: the parent definition itself is
    // referenced by route (and DNS) — no child sets. Only genuinely mixed
    // per-rule routing pays for child rule-sets.
    if groups.len() == 1 {
        let (key, _) = groups.into_iter().next().unwrap();
        if key == "reject" {
            route_rules.push(json!({ "rule_set": [set.id.clone()], "action": "reject" }));
        } else {
            route_rules.push(json!({
                "rule_set": [set.id.clone()],
                "action": "route",
                "outbound": key.trim_start_matches("route:"),
            }));
        }
        return;
    }
    for (index, (key, rules)) in groups.into_iter().enumerate() {
        let tag = format!("{}-route-{index}", set.id);
        let Some(headless) = build_headless_rules(&rules) else {
            continue;
        };
        definitions.push(json!({
            "type": "inline",
            "tag": tag,
            "rules": headless,
        }));
        if key == "reject" {
            route_rules.push(json!({ "rule_set": [tag], "action": "reject" }));
        } else {
            route_rules.push(json!({
                "rule_set": [tag],
                "action": "route",
                "outbound": key.trim_start_matches("route:"),
            }));
        }
    }
}

/// Whether a set contributes nothing to the generated sing-box config: no
/// matchable local rules, or a remote set whose cache file is missing. Must
/// stay in sync with what `build_grouped_rule_sets` registers — callers use
/// this to skip core restarts for edits that cannot change the config.
pub fn rule_set_is_empty_for_config(set: &RuleSet) -> bool {
    match &set.remote {
        Some(remote) => match remote
            .local_path
            .as_deref()
            .map(str::trim)
            .filter(|path| !path.is_empty())
        {
            Some(path) => !std::path::Path::new(path).is_file(),
            None => true,
        },
        None => build_headless_rules(&set.rules).is_none(),
    }
}

/// Whether a rule contributes at least one matchable payload to an inline
/// rule-set (enabled, non-empty payload, non-deprecated type).
fn inline_rule_is_effective(rule: &Rule) -> bool {
    rule.enabled && !rule.payload.trim().is_empty() && rule.rule_type != RuleType::Geoip
}

/// Headless rule bodies for one inline rule-set. `None` when nothing is
/// matchable — sing-box rejects an empty rule body ("missing condition"), so
/// the caller must drop the definition and everything referencing it.
fn build_headless_rules(rules: &[Rule]) -> Option<Vec<Value>> {
    let mut buckets: [Vec<String>; 5] = Default::default();
    for rule in rules.iter().filter(|rule| inline_rule_is_effective(rule)) {
        let payload = rule.payload.trim();
        let index = match rule.rule_type {
            RuleType::Domain => 0,
            RuleType::DomainSuffix => 1,
            RuleType::DomainKeyword => 2,
            RuleType::IpCidr => 3,
            RuleType::Process => 4,
            RuleType::Geoip => continue,
        };
        let normalized = match rule.rule_type {
            RuleType::Domain | RuleType::DomainSuffix => payload.trim_start_matches(['*', '.']),
            _ => payload,
        };
        let value = match rule.rule_type {
            // sing-box matches wire-format QNAME/SNI, which is always ASCII.
            // domain_keyword is a substring match — Punycode-encoding it
            // would break that semantic, so it's left as-is.
            RuleType::Domain | RuleType::DomainSuffix => to_ascii_domain(normalized),
            _ => normalized.to_string(),
        };
        // Payloads like "*" or "." normalize to nothing and would produce an
        // empty condition entry, which the kernel also rejects.
        if value.is_empty() {
            continue;
        }
        buckets[index].push(value);
    }
    let keys = [
        "domain",
        "domain_suffix",
        "domain_keyword",
        "ip_cidr",
        "process_name",
    ];
    let headless: Vec<Value> = keys
        .iter()
        .zip(buckets)
        .filter_map(|(key, values)| (!values.is_empty()).then(|| json!({ (*key): values })))
        .collect();
    (!headless.is_empty()).then_some(headless)
}

pub(crate) fn resolve_selected_tag(
    nodes: &[ProxyNode],
    tags: &[String],
    current_id: Option<&str>,
) -> String {
    if let Some(id) = current_id {
        if let Some(node) = nodes.iter().find(|n| n.id == id) {
            let tag = outbound_tag(node);
            if tags.iter().any(|t| t == &tag) {
                return tag;
            }
        }
    }
    tags.first().cloned().unwrap_or_else(|| "direct".into())
}

pub fn outbound_tag(node: &ProxyNode) -> String {
    format!("node-{}", &node.id[..node.id.len().min(16)])
}

fn build_route_rules(
    rules: &[Rule],
    nodes: &[ProxyNode],
    tags: &[String],
    chain_entry_tags: &std::collections::HashMap<String, String>,
    node_subscriptions: &NodeSubscriptions,
) -> Vec<Value> {
    let mut sorted: Vec<&Rule> = rules.iter().filter(|r| r.enabled).collect();
    sorted.sort_by_key(|r| r.ord);

    sorted
        .into_iter()
        .filter_map(|r| {
            let payload = r.payload.trim();
            if payload.is_empty() {
                return None;
            }
            // sing-box 1.8+ deprecated / 1.12+ removed inline `geoip` — skip
            if matches!(r.rule_type, RuleType::Geoip) {
                return None;
            }
            let outbound =
                resolve_rule_outbound(r, nodes, tags, chain_entry_tags, node_subscriptions);
            // sing-box matches wire-format QNAME/SNI, which is always ASCII.
            // domain_keyword is a substring match — Punycode-encoding it
            // would break that semantic, so it's left as-is.
            let mut rule = match r.rule_type {
                RuleType::Domain => json!({ "domain": [to_ascii_domain(payload)] }),
                RuleType::DomainSuffix => json!({ "domain_suffix": [to_ascii_domain(payload)] }),
                RuleType::DomainKeyword => json!({ "domain_keyword": [payload] }),
                RuleType::IpCidr => json!({ "ip_cidr": [payload] }),
                RuleType::Process => json!({ "process_name": [payload] }),
                RuleType::Geoip => return None,
            };
            if r.target == RuleTarget::Block {
                rule.as_object_mut()?
                    .insert("action".into(), json!("reject"));
            } else {
                rule.as_object_mut()?
                    .insert("action".into(), json!("route"));
                rule.as_object_mut()?
                    .insert("outbound".into(), json!(outbound));
            }
            Some(rule)
        })
        .collect()
}

/// Map a rule to an outbound tag. Pinned node missing → fall back to main `proxy` selector.
fn resolve_rule_outbound(
    r: &Rule,
    nodes: &[ProxyNode],
    tags: &[String],
    chain_entry_tags: &std::collections::HashMap<String, String>,
    node_subscriptions: &NodeSubscriptions,
) -> String {
    use crate::domain::RuleTarget;
    match r.target {
        RuleTarget::Direct | RuleTarget::Proxy | RuleTarget::Block => {
            r.target.outbound_tag().into()
        }
        // Stale pins (subscription updated / node removed / sub disabled) fall
        // back to the main `proxy` group inside node_pin_outbound.
        RuleTarget::Node => node_pin_outbound(r.node_id.as_deref(), nodes, tags),
        // Per-rule pools: keyword-filtered or subscription-scoped. An empty
        // pool (no keyword match / subscription gone or disabled) falls back
        // to the main `proxy` group.
        RuleTarget::Smart | RuleTarget::Subscription => {
            let pool = rule_pool_tags(r, nodes, tags, node_subscriptions);
            if pool.is_empty() {
                RuleTarget::Proxy.outbound_tag().into()
            } else {
                r.smart_outbound_tag()
            }
        }
        RuleTarget::Chain => r
            .chain_id
            .as_deref()
            .and_then(|id| chain_entry_tags.get(id))
            .cloned()
            .unwrap_or_else(|| RuleTarget::Proxy.outbound_tag().into()),
    }
}

/// Node outbound tags matching a smart rule's include/exclude name filters.
pub fn smart_pool_tags(r: &Rule, nodes: &[ProxyNode], tags: &[String]) -> Vec<String> {
    filter_pool_tags(&r.smart_include, &r.smart_exclude, nodes, tags)
}

/// Node outbound tags matching include/exclude keyword filters, preferring
/// historically better latency as the selector default.
pub fn filter_pool_tags(
    include: &[String],
    exclude: &[String],
    nodes: &[ProxyNode],
    tags: &[String],
) -> Vec<String> {
    sort_pool_tags(
        nodes
            .iter()
            .filter(|n| crate::domain::name_matches_keywords(&n.name, include, exclude))
            .filter_map(|n| live_pool_member(n, tags))
            .collect(),
    )
}

/// Member outbound tags for one [`NodePool`], resolved against the current
/// node list. `Explicit` keeps its configured order; `Keyword` re-filters
/// every build (same semantics as `filter_pool_tags`, latency-sorted).
fn pool_member_tags(
    pool: &crate::domain::NodePool,
    nodes: &[ProxyNode],
    tags: &[String],
) -> Vec<String> {
    use crate::domain::PoolMode;
    match &pool.mode {
        PoolMode::Explicit { node_ids } => node_ids
            .iter()
            .filter_map(|nid| nodes.iter().find(|n| &n.id == nid))
            .map(outbound_tag)
            .filter(|tag| tags.iter().any(|t| t == tag))
            .collect(),
        PoolMode::Keyword { include, exclude } => filter_pool_tags(include, exclude, nodes, tags),
    }
}

/// One `selector` outbound per [`NodePool`]. Pools with no live members are
/// skipped (a selector with an empty `outbounds` list is invalid sing-box
/// config) — chain hops referencing an empty pool fall back to `direct` at
/// resolution time, mirroring the empty-Smart-pool fallback.
fn build_pool_selectors(
    pools: &[crate::domain::NodePool],
    nodes: &[ProxyNode],
    tags: &[String],
) -> Vec<Value> {
    let mut out = Vec::new();
    for pool in pools {
        let members = pool_member_tags(pool, nodes, tags);
        if members.is_empty() {
            continue;
        }
        let default = members.first().cloned().unwrap_or_else(|| "direct".into());
        out.push(json!({
            "type": "selector",
            "tag": pool.outbound_tag(),
            "outbounds": members,
            "default": default,
        }));
    }
    out
}

/// Member nodes for one [`NodePool`] (live in `tags`), mirroring
/// [`pool_member_tags`]'s ordering — `Explicit` keeps its configured order,
/// `Keyword` is latency-sorted. Used where the chain builder needs the nodes
/// themselves (to mint per-member clones), not just their tags.
fn pool_member_nodes<'a>(
    pool: &crate::domain::NodePool,
    nodes: &'a [ProxyNode],
    tags: &[String],
) -> Vec<&'a ProxyNode> {
    use crate::domain::PoolMode;
    let live = |n: &ProxyNode| tags.iter().any(|t| t == &outbound_tag(n));
    match &pool.mode {
        PoolMode::Explicit { node_ids } => node_ids
            .iter()
            .filter_map(|nid| nodes.iter().find(|n| &n.id == nid))
            .filter(|n| live(n))
            .collect(),
        PoolMode::Keyword { include, exclude } => {
            let mut members: Vec<&ProxyNode> = nodes
                .iter()
                .filter(|n| crate::domain::name_matches_keywords(&n.name, include, exclude))
                .filter(|n| live(n))
                .collect();
            members.sort_by_key(|n| n.latency_ms.unwrap_or(u32::MAX / 4));
            members
        }
    }
}

/// Per-chain-hop-local outbound tag for a `Node` hop. Deliberately distinct
/// from `outbound_tag(node)` — the chain rewrites this clone's `detour` to
/// the next hop, and that must never leak onto the tag the node is directly
/// selectable under elsewhere in the config.
pub fn chain_hop_outbound_tag(chain: &crate::domain::ProxyChain, hop_index: usize) -> String {
    format!(
        "{}-h{hop_index}",
        &chain.id[chain.id.len().saturating_sub(20)..]
    )
}

/// Build the `detour` chain for one [`ProxyChain`]. User-facing semantics:
/// traffic flows hop[0] → hop[1] → … → hop[N-1] → internet — hop[0] is the
/// client-side entry, hop[N-1] is the exit the internet sees.
///
/// In sing-box terms `A.detour = B` means "A's server connection is dialed
/// through B, and A remains the exit" — so the route must point at the LAST
/// hop's tag, and each hop[i] (i ≥ 1) carries `detour: hop[i-1]`. hop[0] has
/// no detour (the client dials it directly). Only `Node` hops need a minted
/// outbound (their own extra_outbounds, e.g. shadowtls, ride along).
///
/// `Pool` hops split by position. A pool at hop[0] is the client-side entry:
/// the client dials the selected member directly, so the shared pool
/// selector works as-is. A pool at i ≥ 1 is dialed through hop[i-1], which
/// the shared selector's detour-less members can't express — it's expanded
/// into per-member clones (each carrying `detour` → the previous hop's tag)
/// grouped under a chain-local selector, so whichever member is picked keeps
/// chaining.
///
/// sing-box requires a `detour` target to be defined before the outbound
/// that references it, so hops are emitted in forward order (each hop's
/// target — the previous hop — already precedes it). Returns `None` if any
/// hop is unreachable (stale id / empty pool / member that can't map to an
/// outbound) — a chain with a broken link can't route traffic, so the whole
/// chain is treated as absent rather than silently truncated.
fn build_chain_outbounds_for(
    chain: &crate::domain::ProxyChain,
    pools: &[crate::domain::NodePool],
    nodes: &[ProxyNode],
    tags: &[String],
    live_pool_ids: &std::collections::HashSet<&str>,
) -> Option<(Vec<Value>, String)> {
    use crate::domain::ChainHop;

    let last = chain.hops.len().saturating_sub(1);

    // Resolve every hop's tag first, bailing out on any dead hop before
    // emitting anything.
    let mut hop_tags: Vec<String> = Vec::with_capacity(chain.hops.len());
    for (i, hop) in chain.hops.iter().enumerate() {
        match hop {
            ChainHop::Node { node_id } => {
                // Must have actually produced a usable outbound, not just
                // exist in the node list — e.g. a node whose protocol config
                // failed to map (see `node_to_outbound`'s Err path) is present
                // in `nodes` but absent from `tags`.
                let live = nodes
                    .iter()
                    .find(|n| &n.id == node_id)
                    .is_some_and(|n| tags.iter().any(|t| t == &outbound_tag(n)));
                if !live {
                    return None;
                }
                hop_tags.push(chain_hop_outbound_tag(chain, i));
            }
            ChainHop::Pool { pool_id } => {
                if !live_pool_ids.contains(pool_id.as_str()) {
                    return None;
                }
                // hop[0] pool: client-side entry, shared selector is fine;
                // pools at i ≥ 1 get a chain-local selector over clones.
                let tag = if i == 0 {
                    crate::domain::pool_outbound_tag_for_id(pool_id)
                } else {
                    chain_hop_outbound_tag(chain, i)
                };
                hop_tags.push(tag);
            }
        }
    }

    let mut outbounds = Vec::with_capacity(chain.hops.len());
    // Emit in forward order so each hop's detour target (the previous hop)
    // already precedes it.
    for i in 0..chain.hops.len() {
        let prev_tag = if i == 0 {
            None
        } else {
            Some(hop_tags[i - 1].clone())
        };
        match &chain.hops[i] {
            ChainHop::Pool { pool_id } if i != 0 => {
                let pool = pools
                    .iter()
                    .find(|p| &p.id == pool_id)
                    .expect("liveness checked in the tag pass");
                let members = pool_member_nodes(pool, nodes, tags);
                let mut clone_tags = Vec::with_capacity(members.len());
                for (j, node) in members.into_iter().enumerate() {
                    let clone_tag = format!("{}-m{j}", hop_tags[i]);
                    let (_, mut ob, extra) = match node_to_outbound_tagged(node, Some(&clone_tag)) {
                        Ok(v) => v,
                        Err(_) => return None,
                    };
                    outbounds.extend(extra);
                    if let (Some(prev), Some(obj)) = (prev_tag.as_ref(), ob.as_object_mut()) {
                        obj.insert("detour".into(), json!(prev));
                    }
                    outbounds.push(ob);
                    clone_tags.push(clone_tag);
                }
                // A pool with zero clones was filtered by `live_pool_ids`
                // already; guard anyway — an empty selector is invalid.
                if clone_tags.is_empty() {
                    return None;
                }
                let default = clone_tags[0].clone();
                outbounds.push(json!({
                    "type": "selector",
                    "tag": hop_tags[i],
                    "outbounds": clone_tags,
                    "default": default,
                }));
            }
            // hop[0] pool: the shared pool selector is emitted by
            // `build_pool_selectors` and is dialed by the client directly.
            ChainHop::Pool { .. } => {}
            ChainHop::Node { node_id } => {
                let node = nodes
                    .iter()
                    .find(|n| &n.id == node_id)
                    .expect("presence checked above");
                let own_tag = hop_tags[i].clone();
                let (_, mut ob, extra) = match node_to_outbound_tagged(node, Some(&own_tag)) {
                    Ok(v) => v,
                    Err(_) => return None,
                };
                outbounds.extend(extra);
                if let (Some(prev), Some(obj)) = (prev_tag.as_ref(), ob.as_object_mut()) {
                    obj.insert("detour".into(), json!(prev));
                }
                outbounds.push(ob);
            }
        }
    }

    // Rules route to the LAST hop — it is the exit the internet sees.
    let entry_tag = hop_tags[last].clone();
    Some((outbounds, entry_tag))
}

/// One resolved chain's outbounds + its route-facing entry tag, or `None` if
/// the chain is currently broken (stale hop). Skips chains whose id doesn't
/// resolve to anything — same as an orphaned pool/node pin elsewhere.
fn build_chain_outbounds(
    chains: &[crate::domain::ProxyChain],
    pools: &[crate::domain::NodePool],
    nodes: &[ProxyNode],
    tags: &[String],
) -> (Vec<Value>, std::collections::HashMap<String, String>) {
    let live_pool_ids: std::collections::HashSet<&str> = pools
        .iter()
        .filter(|p| !pool_member_tags(p, nodes, tags).is_empty())
        .map(|p| p.id.as_str())
        .collect();
    let mut outbounds = Vec::new();
    let mut entry_tags = std::collections::HashMap::new();
    for chain in chains {
        if let Some((chain_outbounds, entry_tag)) =
            build_chain_outbounds_for(chain, pools, nodes, tags, &live_pool_ids)
        {
            outbounds.extend(chain_outbounds);
            entry_tags.insert(chain.id.clone(), entry_tag);
        }
    }
    (outbounds, entry_tags)
}

/// Nodes matching smart filters (for probe / UI).
fn build_smart_rule_selectors(
    rules: &[Rule],
    nodes: &[ProxyNode],
    tags: &[String],
    node_subscriptions: &NodeSubscriptions,
) -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for r in rules.iter().filter(|r| {
        // Empty-payload rules never reach a route rule-set, so their selector
        // would be a dead outbound — skipping keeps "empty set ⇒ no config
        // output" true for restart-skipping decisions.
        r.enabled && !r.payload.trim().is_empty() && r.target.is_pool()
    }) {
        let group = r.smart_outbound_tag();
        if !seen.insert(group.clone()) {
            continue;
        }
        let pool = rule_pool_tags(r, nodes, tags, node_subscriptions);
        if pool.is_empty() {
            continue;
        }
        let default = pool.first().cloned().unwrap_or_else(|| "direct".into());
        out.push(json!({
            "type": "selector",
            "tag": group,
            "outbounds": pool,
            "default": default,
        }));
    }
    out
}

fn node_to_outbound(node: &ProxyNode) -> AppResult<(String, Value, Vec<Value>)> {
    node_to_outbound_tagged(node, None)
}

/// Same as [`node_to_outbound`] but lets the caller pin the outbound's own
/// tag (and, transitively, any per-node extra outbound tag such as
/// shadowtls's detour target) to something other than `outbound_tag(node)`.
/// Used to mint chain-hop-local clones of a node's outbound so a chain's
/// `detour` edits never touch the tag the node is directly selectable under.
fn node_to_outbound_tagged(
    node: &ProxyNode,
    tag_override: Option<&str>,
) -> AppResult<(String, Value, Vec<Value>)> {
    // sing-box has no xhttp transport — such nodes are filtered from the
    // generated config (with the reason logged) unless their protocol is
    // delegated to the Xray sidecar via multi-core mode, in which case the
    // sidecar config (config/xray.rs) renders the real xhttp outbound.
    if matches!(node.transport, Some(Transport::Xhttp { .. })) {
        return Err(AppError::Config(
            "xhttp 传输 sing-box 不支持：该节点已从本次生成的配置中过滤（开启多核模式并将该协议指向 Xray，或切换 Xray 内核即可使用）"
                .into(),
        ));
    }
    // Same model for MASQUE — sing-box has no masque outbound at all; the
    // mihomo sidecar (or the mihomo main core) is the only egress path.
    if matches!(node.protocol, Protocol::Masque) {
        return Err(AppError::Config(
            "masque 协议 sing-box 不支持：该节点已从本次生成的配置中过滤（开启多核模式并将该协议指向 mihomo，或切换 mihomo 内核即可使用）"
                .into(),
        ));
    }
    let tag = tag_override
        .map(str::to_string)
        .unwrap_or_else(|| outbound_tag(node));
    let mut extra_outbounds = Vec::new();
    let mut ob = match (&node.protocol, &node.config) {
        (
            Protocol::Shadowsocks,
            ProtocolConfig::Shadowsocks {
                method,
                password,
                plugin,
                plugin_opts,
                shadow_tls,
            },
        ) => {
            let mut o = json!({
                "type": "shadowsocks",
                "tag": tag.clone(),
                "server": node.server,
                "server_port": node.port,
                "method": method,
                "password": password,
            });
            if let Some(p) = plugin {
                o["plugin"] = json!(p);
            }
            if let Some(opts) = plugin_opts {
                o["plugin_opts"] = json!(opts);
            }
            if let Some(st) = shadow_tls {
                // sing-box has no SIP003 arg-string form for shadow-tls: it's
                // a separate `shadowtls` outbound the ss outbound detours
                // through (mirrors xmdhs/clash2singbox's shadowTls()). The
                // shadowtls outbound is intentionally excluded from `tags`
                // (the selector's outbound list) since it isn't a node the
                // user can pick directly.
                let detour_tag = format!("{tag}-shadowtls");
                o["server"] = json!("");
                o["server_port"] = json!(0);
                o["detour"] = json!(detour_tag.clone());
                let mut tls = json!({
                    "enabled": true,
                    "server_name": st.host,
                });
                if let Some(fp) = &st.fingerprint {
                    tls["utls"] = json!({ "enabled": true, "fingerprint": fp });
                }
                extra_outbounds.push(json!({
                    "type": "shadowtls",
                    "tag": detour_tag,
                    "server": node.server,
                    "server_port": node.port,
                    "version": st.version,
                    "password": st.password,
                    "tls": tls,
                }));
            }
            o
        }
        (
            Protocol::Vmess,
            ProtocolConfig::Vmess {
                uuid,
                alter_id,
                security,
            },
        ) => {
            json!({
                "type": "vmess",
                "tag": tag.clone(),
                "server": node.server,
                "server_port": node.port,
                "uuid": uuid,
                "security": security,
                "alter_id": alter_id,
            })
        }
        (
            Protocol::Vless,
            ProtocolConfig::Vless {
                uuid,
                flow,
                packet_encoding,
            },
        ) => {
            let mut o = json!({
                "type": "vless",
                "tag": tag.clone(),
                "server": node.server,
                "server_port": node.port,
                "uuid": uuid,
                // Last-line defense: sing-box only accepts "xudp"/"packetaddr"
                // (see `normalize_vless_packet_encoding`). Parsers already
                // normalize on import, but stored nodes from before that
                // guard existed could still carry a raw "none" or similar.
                "packet_encoding": crate::domain::normalize_vless_packet_encoding(packet_encoding),
            });
            // sing-box only accepts "xtls-rprx-vision" / "xtls-rprx-direct".
            // Some subscriptions carry Xray-core-only variants (e.g.
            // "xtls-rprx-vision-udp443"); passing those through verbatim
            // makes sing-box reject the outbound at startup, so anything
            // outside the known set is dropped rather than forwarded.
            if let Some(f) = flow {
                if matches!(f.as_str(), "xtls-rprx-vision" | "xtls-rprx-direct") {
                    o["flow"] = json!(f);
                }
            }
            o
        }
        (Protocol::Trojan, ProtocolConfig::Trojan { password }) => {
            json!({
                "type": "trojan",
                "tag": tag.clone(),
                "server": node.server,
                "server_port": node.port,
                "password": password,
            })
        }
        (
            Protocol::Hysteria2,
            ProtocolConfig::Hysteria2 {
                password,
                up_mbps,
                down_mbps,
                obfs,
                obfs_password,
            },
        ) => {
            let mut o = json!({
                "type": "hysteria2",
                "tag": tag.clone(),
                "server": node.server,
                "server_port": node.port,
                "password": password,
            });
            if let Some(u) = up_mbps {
                o["up_mbps"] = json!(u);
            }
            if let Some(d) = down_mbps {
                o["down_mbps"] = json!(d);
            }
            // sing-box requires obfs.password whenever obfs.type is set
            // (e.g. "salamander"). Malformed subscription links occasionally
            // carry obfs without a usable password (truncated/missing query
            // param); emitting `{"type": ..}` without it makes sing-box
            // reject the whole config at startup, so obfs is only emitted
            // when both fields are present.
            if let Some(t) = obfs {
                if let Some(p) = obfs_password.as_ref().filter(|p| !p.is_empty()) {
                    o["obfs"] = json!({ "type": t, "password": p });
                }
            }
            o
        }
        (
            Protocol::Tuic,
            ProtocolConfig::Tuic {
                uuid,
                password,
                congestion_control,
                udp_relay_mode,
                zero_rtt_handshake,
            },
        ) => {
            let mut o = json!({
                "type": "tuic",
                "tag": tag.clone(),
                "server": node.server,
                "server_port": node.port,
                "uuid": uuid,
                "password": password,
                "zero_rtt_handshake": zero_rtt_handshake,
            });
            if let Some(c) = congestion_control {
                o["congestion_control"] = json!(c);
            }
            if let Some(m) = udp_relay_mode {
                o["udp_relay_mode"] = json!(m);
            }
            o
        }
        (Protocol::Socks5, ProtocolConfig::Socks5 { username, password }) => {
            let mut o = json!({
                "type": "socks",
                "tag": tag.clone(),
                "server": node.server,
                "server_port": node.port,
                "version": "5",
            });
            if let Some(u) = username {
                o["username"] = json!(u);
            }
            if let Some(p) = password {
                o["password"] = json!(p);
            }
            o
        }
        (
            Protocol::Http,
            ProtocolConfig::Http {
                username,
                password,
                path,
            },
        ) => {
            let mut o = json!({ "type": "http", "tag": tag.clone(), "server": node.server, "server_port": node.port });
            if let Some(v) = username {
                o["username"] = json!(v);
            }
            if let Some(v) = password {
                o["password"] = json!(v);
            }
            if let Some(v) = path {
                o["path"] = json!(v);
            }
            o
        }
        (
            Protocol::Hysteria,
            ProtocolConfig::Hysteria {
                auth,
                auth_base64,
                up_mbps,
                down_mbps,
                obfs,
            },
        ) => {
            let mut o = json!({ "type": "hysteria", "tag": tag.clone(), "server": node.server, "server_port": node.port });
            if *auth_base64 {
                o["auth"] = json!(auth);
            } else {
                o["auth_str"] = json!(auth);
            }
            o["up_mbps"] = json!(up_mbps.unwrap_or(100));
            o["down_mbps"] = json!(down_mbps.unwrap_or(100));
            if let Some(v) = obfs {
                o["obfs"] = json!(v);
            }
            o
        }
        (Protocol::ShadowTls, ProtocolConfig::ShadowTls { version, password }) => {
            let mut o = json!({ "type": "shadowtls", "tag": tag.clone(), "server": node.server, "server_port": node.port, "version": version });
            if let Some(v) = password {
                o["password"] = json!(v);
            }
            o
        }
        (
            Protocol::Ssh,
            ProtocolConfig::Ssh {
                user,
                password,
                private_key,
                private_key_passphrase,
                host_key,
            },
        ) => {
            let mut o = json!({ "type": "ssh", "tag": tag.clone(), "server": node.server, "server_port": node.port, "user": user });
            if let Some(v) = password {
                o["password"] = json!(v);
            }
            if let Some(v) = private_key {
                o["private_key"] = json!(v);
            }
            if let Some(v) = private_key_passphrase {
                o["private_key_passphrase"] = json!(v);
            }
            if !host_key.is_empty() {
                o["host_key"] = json!(host_key);
            }
            o
        }
        (
            Protocol::Naive,
            ProtocolConfig::Naive {
                username,
                password,
                quic,
            },
        ) => {
            json!({ "type": "naive", "tag": tag.clone(), "server": node.server, "server_port": node.port, "username": username, "password": password, "quic": quic })
        }
        (
            Protocol::Tor,
            ProtocolConfig::Tor {
                executable_path,
                extra_args,
                data_directory,
            },
        ) => {
            let mut o =
                json!({ "type": "tor", "tag": tag.clone(), "executable_path": executable_path });
            if !extra_args.is_empty() {
                o["extra_args"] = json!(extra_args);
            }
            if let Some(v) = data_directory {
                o["data_directory"] = json!(v);
            }
            o
        }
        (
            Protocol::WireGuard,
            ProtocolConfig::WireGuard {
                local_address,
                private_key,
                peer_public_key,
                pre_shared_key,
                reserved,
                mtu,
            },
        ) => {
            let mut peer = json!({ "address": node.server, "port": node.port, "public_key": peer_public_key, "allowed_ips": ["0.0.0.0/0", "::/0"] });
            if let Some(v) = pre_shared_key {
                peer["pre_shared_key"] = json!(v);
            }
            if !reserved.is_empty() {
                peer["reserved"] = json!(reserved);
            }
            let mut o = json!({ "type": "wireguard", "tag": tag.clone(), "address": local_address, "private_key": private_key, "peers": [peer] });
            if let Some(v) = mtu {
                o["mtu"] = json!(v);
            }
            o
        }
        (Protocol::AnyTls, ProtocolConfig::AnyTls { password }) => {
            // sing-box ≥ 1.12; TLS is required on the outbound.
            json!({
                "type": "anytls",
                "tag": tag.clone(),
                "server": node.server,
                "server_port": node.port,
                "password": password,
            })
        }
        (
            Protocol::Snell,
            ProtocolConfig::Snell {
                psk,
                version,
                userkey,
                reuse,
                obfs_mode,
                obfs_host,
                mode,
            },
        ) => {
            // sing-box ≥ 1.14; accepts version 4 or 6 (v1–3/v5 may fail at core runtime).
            let ver = match *version {
                6 => 6,
                // v5 wire ≈ v4 per sing-box docs
                1 | 2 | 3 | 4 | 5 => 4,
                other => other,
            };
            let mut o = json!({
                "type": "snell",
                "tag": tag.clone(),
                "server": node.server,
                "server_port": node.port,
                "version": ver,
                "psk": psk,
            });
            if let Some(uk) = userkey {
                if !uk.is_empty() {
                    o["userkey"] = json!(uk);
                }
            }
            if let Some(true) = reuse {
                o["reuse"] = json!(true);
            }
            if ver == 6 {
                if let Some(m) = mode {
                    let m = m.replace('_', "-").to_ascii_lowercase();
                    if matches!(m.as_str(), "default" | "unshaped" | "unsafe-raw") {
                        o["mode"] = json!(m);
                    }
                }
            } else {
                // v4: HTTP obfs only (`none` | `http`). Clash also uses `tls` → map to none.
                if let Some(m) = obfs_mode {
                    let m = m.to_ascii_lowercase();
                    if m == "http" {
                        o["obfs_mode"] = json!("http");
                        if let Some(h) = obfs_host {
                            if !h.is_empty() {
                                o["obfs_host"] = json!(h);
                            }
                        }
                    }
                }
            }
            o
        }
        _ => {
            return Err(AppError::Config(format!(
                "protocol/config mismatch for {}",
                node.name
            )));
        }
    };

    if let Some(tls) = &node.tls {
        if let Some(tls_val) = tls_to_json(tls) {
            ob.as_object_mut()
                .ok_or_else(|| AppError::Config("outbound not object".into()))?
                .insert("tls".into(), tls_val);
        }
    }

    // AnyTLS requires a TLS block in sing-box.
    if matches!(
        node.protocol,
        Protocol::AnyTls | Protocol::ShadowTls | Protocol::Naive
    ) {
        let obj = ob
            .as_object_mut()
            .ok_or_else(|| AppError::Config("outbound not object".into()))?;
        if !obj.contains_key("tls") {
            obj.insert("tls".into(), json!({ "enabled": true }));
        }
    }

    if let Some(transport) = &node.transport {
        if let Some(t) = transport_to_json(transport) {
            ob.as_object_mut()
                .ok_or_else(|| AppError::Config("outbound not object".into()))?
                .insert("transport".into(), t);
        }
    }

    // The subscription declares a private resolver for this server (see
    // `domain::ServerDns`): the outbound resolves its own server address
    // through it instead of the app's default resolver. Per-node extras
    // (the shadowtls detour) dial the same server, so they carry it too —
    // and chain-hop clones, minted through this function, inherit it.
    if let Some(tag) = node
        .server_dns_hint()
        .filter(|dns| dns.host.is_none())
        .and_then(ServerDns::preferred_spec)
        .map(|spec| singbox_resolver_tag(&spec))
    {
        for outbound in std::iter::once(&mut ob).chain(extra_outbounds.iter_mut()) {
            outbound["domain_resolver"] = json!(tag);
        }
    }

    Ok((tag, ob, extra_outbounds))
}

/// Wire subscription-declared proxy-server resolvers (see
/// `domain::ServerDns`) into the config.
///
/// Every outbound carrying a `domain_resolver` (set in
/// [`node_to_outbound_tagged`]) points at one DNS server per resolver;
/// those servers are defined here in first-reference order. A static
/// address for the server joins the hosts layer instead. Sidecar-delegated
/// nodes are loopback socks outbounds — nothing to resolve here; the
/// sidecar config carries its own copy of the hint.
///
/// `emitted` are the final outbound / endpoint lists; `bootstrap` is the tag
/// of `route.default_domain_resolver`, which hostname-addressed resolvers
/// use to resolve their own server.
fn add_server_dns(dns: &mut Value, bootstrap: &str, nodes: &[ProxyNode], emitted: &[&[Value]]) {
    // First-reference order keeps the servers list deterministic.
    let mut referenced: Vec<String> = Vec::new();
    for value in emitted.iter().flat_map(|list| list.iter()) {
        if let Some(tag) = value.get("domain_resolver").and_then(Value::as_str) {
            if !referenced.iter().any(|seen| seen == tag) {
                referenced.push(tag.to_string());
            }
        }
    }
    if referenced.is_empty()
        && nodes
            .iter()
            .all(|node| node.server_dns_hint().is_none_or(|dns| dns.host.is_none()))
    {
        return;
    }
    // Same node list that produced `emitted`, so every referenced tag
    // resolves to a spec here.
    let resolvers: Vec<(String, DnsServerSpec)> = nodes
        .iter()
        .filter_map(|node| {
            node.server_dns_hint()
                .and_then(ServerDns::preferred_spec)
                .map(|spec| (singbox_resolver_tag(&spec), spec))
        })
        .collect();
    if let Some(servers) = dns.get_mut("servers").and_then(Value::as_array_mut) {
        for tag in &referenced {
            if let Some((_, spec)) = resolvers.iter().find(|(candidate, _)| candidate == tag) {
                servers.push(singbox_resolver_server(spec, tag, bootstrap));
            }
        }
    }
    let pinned: Vec<(String, String)> = nodes
        .iter()
        .filter_map(|node| {
            node.server_dns_hint()
                .and_then(|dns| dns.host.clone())
                .map(|address| (server_hostname(&node.server), address))
        })
        .collect();
    extend_hosts_layer(dns, pinned);
}

/// Only emit known uTLS profile names (ignore hex pins / garbage from subscriptions).
fn normalize_utls_fingerprint(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    const VALID: &[&str] = &[
        "chrome",
        "firefox",
        "safari",
        "ios",
        "android",
        "edge",
        "360",
        "qq",
        "random",
        "chrome_psk",
        "chrome_psk_shuffle",
        "chrome_padding_psk_shuffle",
        "chrome_pq",
        "chrome_pq_psk",
    ];
    if VALID.contains(&s.as_str()) {
        Some(s)
    } else {
        None
    }
}

fn tls_to_json(tls: &TlsConfig) -> Option<Value> {
    if !tls.enabled && tls.reality_public_key.is_none() {
        return None;
    }
    let mut o = json!({ "enabled": true });
    if let Some(sni) = &tls.server_name {
        o["server_name"] = json!(sni);
    }
    if let Some(true) = tls.insecure {
        o["insecure"] = json!(true);
    }
    if let Some(alpn) = &tls.alpn {
        if !alpn.is_empty() {
            o["alpn"] = json!(alpn);
        }
    }
    let normalized_fp = normalize_utls_fingerprint(tls.utls_fingerprint.as_deref());
    // Reality requires uTLS; fall back to "chrome" when the subscription didn't
    // provide a valid fingerprint, otherwise sing-box rejects the outbound with
    // "uTLS is required by reality client".
    let fp_for_utls = if tls.reality_public_key.is_some() {
        Some(
            normalized_fp
                .clone()
                .unwrap_or_else(|| "chrome".to_string()),
        )
    } else {
        normalized_fp
    };
    if let Some(fp) = fp_for_utls {
        o["utls"] = json!({
            "enabled": true,
            "fingerprint": fp
        });
    }
    if let Some(pk) = &tls.reality_public_key {
        let mut reality = json!({
            "enabled": true,
            "public_key": pk
        });
        if let Some(sid) = &tls.reality_short_id {
            reality["short_id"] = json!(sid);
        }
        o["reality"] = reality;
    }
    Some(o)
}

fn transport_to_json(t: &Transport) -> Option<Value> {
    match t {
        Transport::Tcp => None,
        Transport::Ws {
            path,
            headers,
            max_early_data,
        } => {
            let mut o = json!({ "type": "ws" });
            if let Some(p) = path {
                o["path"] = json!(p);
            }
            if let Some(h) = headers {
                if !h.is_empty() {
                    o["headers"] = json!(h);
                }
            }
            if let Some(m) = max_early_data {
                o["max_early_data"] = json!(m);
            }
            Some(o)
        }
        Transport::Grpc { service_name } => {
            let mut o = json!({ "type": "grpc" });
            if let Some(s) = service_name {
                o["service_name"] = json!(s);
            }
            Some(o)
        }
        Transport::Http { path, host } => {
            let mut o = json!({ "type": "http" });
            if let Some(p) = path {
                o["path"] = json!(p);
            }
            if let Some(h) = host {
                o["host"] = json!(h);
            }
            Some(o)
        }
        Transport::HttpUpgrade { path, host } => {
            let mut o = json!({ "type": "httpupgrade" });
            if let Some(p) = path {
                o["path"] = json!(p);
            }
            if let Some(h) = host {
                o["host"] = json!(h);
            }
            Some(o)
        }
        // Unreachable in practice: node_to_outbound_tagged rejects xhttp
        // nodes before this mapping runs (sing-box has no such transport).
        Transport::Xhttp { .. } => None,
    }
}

pub fn generate_api_secret() -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("{:?}", std::time::SystemTime::now()).as_bytes());
    hasher.update(std::process::id().to_string().as_bytes());
    hasher.update(b"satelite-proxy-clash-api");
    hex::encode(hasher.finalize())[..32].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{Protocol, ProtocolConfig, ProxyNode, TlsConfig, Transport};
    use std::collections::BTreeMap;

    fn sample_ss() -> ProxyNode {
        ProxyNode {
            id: "aabbccddeeff0011".into(),
            name: "SS-HK".into(),
            protocol: Protocol::Shadowsocks,
            server: "ss.example.com".into(),
            port: 8388,
            tls: None,
            transport: None,
            udp: Some(true),
            config: ProtocolConfig::Shadowsocks {
                method: "aes-256-gcm".into(),
                password: "secret".into(),
                plugin: None,
                plugin_opts: None,
                shadow_tls: None,
            },
            source: Some("ss".into()),
            raw: None,
            latency_ms: None,
            latency_at: None,
            server_dns: None,
        }
    }

    fn sample_ss_b() -> ProxyNode {
        ProxyNode {
            id: "1122334455667788".into(),
            name: "SS-JP".into(),
            protocol: Protocol::Shadowsocks,
            server: "ss2.example.com".into(),
            port: 8389,
            tls: None,
            transport: None,
            udp: Some(true),
            config: ProtocolConfig::Shadowsocks {
                method: "aes-256-gcm".into(),
                password: "secret2".into(),
                plugin: None,
                plugin_opts: None,
                shadow_tls: None,
            },
            source: Some("ss2".into()),
            raw: None,
            latency_ms: None,
            latency_at: None,
            server_dns: None,
        }
    }

    fn sample_wg(id: &str) -> ProxyNode {
        ProxyNode {
            id: id.into(),
            name: "WG-HK".into(),
            protocol: Protocol::WireGuard,
            server: "wg.example.com".into(),
            port: 51820,
            tls: None,
            transport: None,
            udp: None,
            config: ProtocolConfig::WireGuard {
                local_address: vec!["172.16.0.2/32".into()],
                private_key: "priv".into(),
                peer_public_key: "pub".into(),
                pre_shared_key: None,
                reserved: vec![],
                mtu: None,
            },
            source: None,
            raw: None,
            latency_ms: None,
            latency_at: None,
            server_dns: None,
        }
    }

    // Regression for `duplicate outbound/endpoint tag: node-xxx`: two nodes
    // with a colliding id (same name/server/port/protocol, different
    // credentials) must still build a valid config with distinct tags.
    #[test]
    fn colliding_node_ids_yield_unique_outbound_tags() {
        let opts = || BuildOptions {
            node_subscriptions: std::collections::HashMap::new(),
            mixed_port: 2080,
            allow_lan: false,
            api_port: 19090,
            extra_inbounds: vec![],
            api_secret: "test".into(),
            current_node_id: None,
            log_level: "info".into(),
            rules: vec![],
            rule_sets: vec![],
            pools: vec![],
            chains: vec![],
            tun_enabled: false,
            tun_stack: "mixed".into(),
            dns: DnsSettings::default(),
            outbound_mode: OutboundMode::Rule,
            route_final: "proxy".into(),
            auto_select: crate::domain::AutoSelectMode::Off,
            probe_url: "https://www.gstatic.com/generate_204".into(),
            find_process: true,
            tun_ipv6: false,
            block_quic: false,
            bypass_lan: false,
            tun_interface_name: None,
            sidecar: None,
            probe: None,
            tls_fragment_singbox: false,
            tls_fragment_xray: false,
        };

        // Both outbounds.
        let a = sample_ss();
        let mut b = sample_ss();
        if let ProtocolConfig::Shadowsocks { password, .. } = &mut b.config {
            *password = "other-secret".into();
        }
        assert_eq!(a.id, b.id, "precondition: ids collide");
        let built = build_singbox_config(&[a, b], &opts()).unwrap();
        assert_eq!(built.outbound_tags.len(), 2);
        assert_ne!(built.outbound_tags[0], built.outbound_tags[1]);
        let selector = built.value["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "proxy")
            .expect("proxy selector");
        let members = selector["outbounds"].as_array().unwrap();
        assert!(members.contains(&json!(built.outbound_tags[0])));
        assert!(members.contains(&json!(built.outbound_tags[1])));

        // WireGuard endpoint shares the tag namespace with outbounds — a
        // colliding id must be disambiguated across both lists too.
        let ss = sample_ss();
        let wg = sample_wg(&ss.id);
        let built = build_singbox_config(&[ss, wg], &opts()).unwrap();
        assert_eq!(built.outbound_tags.len(), 2);
        assert_ne!(built.outbound_tags[0], built.outbound_tags[1]);
        let endpoints = built.value["endpoints"].as_array().expect("endpoints");
        assert_eq!(endpoints.len(), 1);
        let endpoint_tag = endpoints[0]["tag"].as_str().unwrap();
        let outbound_tags: Vec<&str> = built.value["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o["tag"].as_str())
            .collect();
        assert!(
            !outbound_tags.contains(&endpoint_tag),
            "endpoint tag {endpoint_tag} duplicated in outbounds {outbound_tags:?}"
        );
    }

    #[test]
    fn shadow_tls_ss_node_produces_ss_outbound_detoured_through_shadowtls_outbound() {
        let mut node = sample_ss();
        node.config = ProtocolConfig::Shadowsocks {
            method: "aes-256-gcm".into(),
            password: "secret".into(),
            plugin: Some("shadow-tls".into()),
            plugin_opts: None,
            shadow_tls: Some(crate::domain::ShadowTlsOpts {
                host: "www.bing.com".into(),
                password: "tls-pass".into(),
                version: 3,
                fingerprint: Some("chrome".into()),
            }),
        };
        let (tag, ob, extra) = node_to_outbound(&node).unwrap();

        // The ss outbound no longer dials the real server directly; it
        // detours through the shadowtls outbound instead.
        assert_eq!(ob["type"], "shadowsocks");
        assert_eq!(ob["server"], "");
        assert_eq!(ob["server_port"], 0);
        let detour_tag = ob["detour"].as_str().unwrap().to_string();
        assert_eq!(detour_tag, format!("{tag}-shadowtls"));

        assert_eq!(extra.len(), 1);
        let sl = &extra[0];
        assert_eq!(sl["type"], "shadowtls");
        assert_eq!(sl["tag"], detour_tag);
        assert_eq!(sl["server"], node.server);
        assert_eq!(sl["server_port"], node.port);
        assert_eq!(sl["version"], 3);
        assert_eq!(sl["password"], "tls-pass");
        assert_eq!(sl["tls"]["enabled"], true);
        assert_eq!(sl["tls"]["server_name"], "www.bing.com");
        assert_eq!(sl["tls"]["utls"]["fingerprint"], "chrome");
    }

    // The shadowtls detour outbound isn't a user-selectable node, so it must
    // not appear in the selector's outbound tag list.
    #[test]
    fn shadow_tls_detour_outbound_is_excluded_from_selectable_tags() {
        let mut node = sample_ss();
        node.config = ProtocolConfig::Shadowsocks {
            method: "aes-256-gcm".into(),
            password: "secret".into(),
            plugin: Some("shadow-tls".into()),
            plugin_opts: None,
            shadow_tls: Some(crate::domain::ShadowTlsOpts {
                host: "www.bing.com".into(),
                password: "tls-pass".into(),
                version: 3,
                fingerprint: None,
            }),
        };
        let built = build_singbox_config(
            &[node],
            &BuildOptions {
                node_subscriptions: std::collections::HashMap::new(),
                mixed_port: 2080,
                allow_lan: false,
                api_port: 19090,
                extra_inbounds: vec![],
                api_secret: "test".into(),
                current_node_id: None,
                log_level: "info".into(),
                rules: vec![],
                rule_sets: vec![],
                pools: vec![],
                chains: vec![],
                tun_enabled: false,
                tun_stack: "mixed".into(),
                dns: DnsSettings::default(),
                outbound_mode: OutboundMode::Rule,
                route_final: "proxy".into(),
                auto_select: crate::domain::AutoSelectMode::Off,
                probe_url: "https://www.gstatic.com/generate_204".into(),
                find_process: true,
                tun_ipv6: false,
                block_quic: false,
                bypass_lan: false,
                tun_interface_name: None,
                sidecar: None,
                probe: None,
                tls_fragment_singbox: false,
                tls_fragment_xray: false,
            },
        )
        .unwrap();
        let outbounds = built.value["outbounds"].as_array().unwrap();
        let types: Vec<&str> = outbounds
            .iter()
            .map(|o| o["type"].as_str().unwrap_or_default())
            .collect();
        assert!(types.contains(&"shadowtls"), "types: {types:?}");
        assert!(types.contains(&"shadowsocks"), "types: {types:?}");
        assert!(
            !built
                .outbound_tags
                .iter()
                .any(|t| t.ends_with("-shadowtls")),
            "outbound_tags: {:?}",
            built.outbound_tags
        );
    }

    #[test]
    fn remote_block_rejects_route_and_dns_as_a_whole_set() {
        let set = RuleSet::new_remote(
            "AdBlock",
            "https://example.com/adblock.json",
            RuleTarget::Block,
        );
        let mut set = set;
        let local_path = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .to_string();
        set.remote.as_mut().unwrap().local_path = Some(local_path.clone());
        let tag = set.id.clone();
        let (definitions, routes, dns) = build_grouped_rule_sets(
            &[set.clone()],
            &[],
            &[],
            &Default::default(),
            &Default::default(),
        );

        assert_eq!(definitions[0]["tag"], tag);
        assert_eq!(definitions[0]["type"], "local");
        assert_eq!(definitions[0]["format"], "source");
        assert_eq!(definitions[0]["path"], local_path);
        assert!(definitions[0].get("url").is_none());
        assert_eq!(
            routes[0],
            json!({ "rule_set": [tag.clone()], "action": "reject" })
        );
        assert_eq!(dns[0], json!({ "rule_set": [tag], "action": "reject" }));

        set.remote.as_mut().unwrap().format = "binary".into();
        let (binary_definitions, _, _) =
            build_grouped_rule_sets(&[set], &[], &[], &Default::default(), &Default::default());
        assert_eq!(binary_definitions[0]["format"], "binary");
    }

    #[test]
    fn remote_proxy_and_direct_sets_generate_group_route_and_dns_rules() {
        for (target, outbound, dns_strategy, dns_server) in [
            (
                RuleTarget::Proxy,
                "proxy",
                crate::domain::RuleSetDnsStrategy::Local,
                "dns-local",
            ),
            (
                RuleTarget::Direct,
                "direct",
                crate::domain::RuleSetDnsStrategy::Domestic,
                "dns-cn",
            ),
        ] {
            let mut set = RuleSet::new_remote("Remote", "https://example.com/rules.json", target);
            set.remote.as_mut().unwrap().local_path = Some(
                std::env::current_exe()
                    .unwrap()
                    .to_string_lossy()
                    .to_string(),
            );
            set.dns_strategy = dns_strategy;
            let tag = set.id.clone();
            let (_, routes, dns) =
                build_grouped_rule_sets(&[set], &[], &[], &Default::default(), &Default::default());
            assert_eq!(
                routes[0],
                json!({ "rule_set": [tag.clone()], "action": "route", "outbound": outbound })
            );
            assert_eq!(
                dns[0],
                json!({ "rule_set": [tag], "action": "route", "server": dns_server })
            );
        }
    }

    #[test]
    fn skips_dns_rule_for_ip_only_remote_set() {
        let mut set =
            RuleSet::new_remote("GeoIP CN", "https://example.com/cn.srs", RuleTarget::Direct);
        let remote = set.remote.as_mut().unwrap();
        remote.local_path = Some(
            std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .to_string(),
        );
        remote.contains_ip = Some(true);
        let tag = set.id.clone();

        // Pure-IP content drops the DNS-side reference on every kernel: DNS
        // resolution never has a destination IP to test ip_cidr against, so
        // the reference is dead weight even where sing-box merely tolerates
        // it (pre-1.14) rather than rejecting it outright (1.14+).
        let (_, routes, dns) =
            build_grouped_rule_sets(&[set], &[], &[], &Default::default(), &Default::default());
        assert_eq!(routes.len(), 1);
        assert_eq!(dns.len(), 0, "{}", tag);
    }

    #[test]
    fn keeps_dns_rule_for_domain_remote_set() {
        let mut set = RuleSet::new_remote(
            "Geosite Proxy",
            "https://example.com/proxy.srs",
            RuleTarget::Proxy,
        );
        let remote = set.remote.as_mut().unwrap();
        remote.local_path = Some(
            std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .to_string(),
        );
        remote.contains_ip = Some(false);

        let (_, routes, dns) =
            build_grouped_rule_sets(&[set], &[], &[], &Default::default(), &Default::default());
        assert_eq!(routes.len(), 1);
        // Domain-only remote set keeps its DNS-side reference — this is how
        // "route through proxy uses remote DNS" stays expressed.
        assert_eq!(dns.len(), 1);
    }

    #[test]
    fn keeps_dns_rule_for_unscanned_remote_set() {
        // contains_ip is None until the first successful download completes.
        // Unknown content is assumed domain-only rather than dropped.
        let mut set = RuleSet::new_remote(
            "Not Yet Downloaded",
            "https://example.com/rules.json",
            RuleTarget::Proxy,
        );
        let remote = set.remote.as_mut().unwrap();
        remote.local_path = Some(
            std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .to_string(),
        );
        assert_eq!(remote.contains_ip, None);

        let (_, routes, dns) =
            build_grouped_rule_sets(&[set], &[], &[], &Default::default(), &Default::default());
        assert_eq!(routes.len(), 1);
        assert_eq!(dns.len(), 1);
    }

    #[test]
    fn builtin_geoip_dns_reference_skipped_without_download_metadata() {
        // Regression (sing-box 1.14, 2026-09): stores seeded before the
        // `contains_ip` metadata existed carry `None` for every builtin set.
        // sing-box 1.14 FATALs at startup ("Legacy Address Filter Fields")
        // on the geoip set's DNS-side reference whenever a fakeip rule
        // exists, so the bundled specs must decide statically — no download
        // metadata involved.
        let sets: Vec<RuleSet> = crate::domain::BUILTIN_REMOTE_RULE_SETS
            .iter()
            .map(crate::domain::build_builtin_remote_set)
            .map(|mut set| {
                let remote = set.remote.as_mut().unwrap();
                remote.local_path = Some(
                    std::env::current_exe()
                        .unwrap()
                        .to_string_lossy()
                        .to_string(),
                );
                remote.contains_ip = None;
                set
            })
            .collect();
        let (_, routes, dns) =
            build_grouped_rule_sets(&sets, &[], &[], &Default::default(), &Default::default());
        assert_eq!(routes.len(), 3);
        let dns_tags: Vec<&str> = dns
            .iter()
            .filter_map(|rule| rule["rule_set"][0].as_str())
            .collect();
        assert!(dns_tags.contains(&"system-geosite-cn"));
        assert!(dns_tags.contains(&"system-geolocation-not-cn"));
        assert!(
            !dns_tags.contains(&"system-geoip-cn"),
            "IP-only builtin set must never carry a DNS-side reference: {dns_tags:?}"
        );
    }

    #[test]
    fn builtin_ip_only_verdict_beats_stale_metadata() {
        // Static spec knowledge wins over `remote.contains_ip`: an entry
        // mislabeled `Some(false)` by an older build must still be skipped.
        let mut set = crate::domain::build_builtin_remote_set(
            crate::domain::builtin_remote_spec("system-geoip-cn").unwrap(),
        );
        let remote = set.remote.as_mut().unwrap();
        remote.local_path = Some(
            std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .to_string(),
        );
        remote.contains_ip = Some(false);
        let (_, _, dns) =
            build_grouped_rule_sets(&[set], &[], &[], &Default::default(), &Default::default());
        assert!(dns.is_empty());
    }

    #[test]
    fn skips_dns_rule_for_ip_only_inline_set() {
        let mut set = RuleSet::new_user(
            "IP Only",
            vec![Rule::new(
                RuleType::IpCidr,
                "10.0.0.0/8".into(),
                RuleTarget::Direct,
                0,
            )],
        );
        set.strategy = RuleSetStrategy::Direct;

        let (_, routes, dns) =
            build_grouped_rule_sets(&[set], &[], &[], &Default::default(), &Default::default());
        assert_eq!(
            dns.len(),
            0,
            "ip_cidr-only inline sets drop the DNS-side reference"
        );
        assert!(!routes.is_empty(), "route-side reference is unaffected");
    }

    #[test]
    fn skips_dns_rule_for_mixed_domain_and_ip_inline_set() {
        // sing-box treats "the referenced rule-set contains ip_cidr" as
        // Legacy Address Filter Fields regardless of what else is in the
        // set — a domain_suffix row alongside it doesn't exempt the
        // reference. So a mixed set must skip its DNS-side reference too;
        // only a set with zero ip_cidr rows keeps DNS resolution wired up.
        let mut set = RuleSet::new_user(
            "Mixed",
            vec![
                Rule::new(
                    RuleType::DomainSuffix,
                    "example.com".into(),
                    RuleTarget::Proxy,
                    0,
                ),
                Rule::new(RuleType::IpCidr, "10.0.0.0/8".into(), RuleTarget::Proxy, 1),
            ],
        );
        set.strategy = RuleSetStrategy::Proxy;

        let (_, routes, dns) =
            build_grouped_rule_sets(&[set], &[], &[], &Default::default(), &Default::default());
        assert_eq!(dns.len(), 0);
        assert!(!routes.is_empty(), "route-side reference is unaffected");
    }

    #[test]
    fn plain_set_routes_uniform_targets_through_parent_tag() {
        // Since the v6 store migration (and rewrite-on-strategy-flip), every
        // non-smart local set is uniform unless the user mixes per-rule
        // routes on purpose. A uniform set keeps the classic single-group
        // shape: the parent definition is referenced by both route and DNS.
        let mut set = RuleSet::new_user(
            "整组代理",
            vec![
                Rule::new(
                    RuleType::DomainSuffix,
                    "example.com".into(),
                    RuleTarget::Proxy,
                    10,
                ),
                Rule::new(
                    RuleType::DomainSuffix,
                    "example.org".into(),
                    RuleTarget::Proxy,
                    20,
                ),
            ],
        );
        set.strategy = RuleSetStrategy::Proxy;
        set.dns_strategy = crate::domain::RuleSetDnsStrategy::Local;

        let effective = effective_route_rules(&[set.clone()], &[]);
        assert_eq!(effective[0].target, RuleTarget::Proxy);
        assert!(effective
            .iter()
            .all(|rule| rule.target == RuleTarget::Proxy));

        let tag = set.id.clone();
        let (definitions, routes, dns) =
            build_grouped_rule_sets(&[set], &[], &[], &Default::default(), &Default::default());
        assert_eq!(definitions.len(), 1);
        assert_eq!(definitions[0]["type"], "inline");
        assert_eq!(
            definitions[0]["rules"][0]["domain_suffix"],
            json!(["example.com", "example.org"])
        );
        assert_eq!(
            routes,
            vec![json!({ "rule_set": [tag.clone()], "action": "route", "outbound": "proxy" })]
        );
        assert_eq!(
            dns,
            vec![json!({ "rule_set": [tag], "action": "route", "server": "dns-local" })]
        );
    }

    #[test]
    fn empty_local_rule_sets_are_dropped_entirely() {
        let mut no_rules = RuleSet::new_user("空集", vec![]);
        no_rules.strategy = RuleSetStrategy::Proxy;

        let mut disabled_only = RuleSet::new_user(
            "全停用",
            vec![Rule::new(
                RuleType::DomainSuffix,
                "example.com".into(),
                RuleTarget::Proxy,
                10,
            )],
        );
        disabled_only.rules[0].enabled = false;

        // Rule::new trims payloads, so both variants below store "".
        let blank_payload = RuleSet::new_user(
            "空载荷",
            vec![Rule::new(
                RuleType::DomainSuffix,
                "  ".into(),
                RuleTarget::Proxy,
                10,
            )],
        );

        let wildcard_only = RuleSet::new_user(
            "仅通配符",
            vec![Rule::new(
                RuleType::DomainSuffix,
                "*".into(),
                RuleTarget::Block,
                10,
            )],
        );

        for set in [no_rules, disabled_only, blank_payload, wildcard_only] {
            let (definitions, routes, dns) =
                build_grouped_rule_sets(&[set], &[], &[], &Default::default(), &Default::default());
            assert!(definitions.is_empty(), "empty set must not be registered");
            assert!(routes.is_empty(), "empty set must not be routed");
            assert!(dns.is_empty(), "empty set must not get DNS rules");
        }
    }

    #[test]
    fn empty_smart_rule_sets_emit_no_child_definitions_or_dns_rules() {
        let mut set = RuleSet::new_user(
            "空智能集",
            vec![
                Rule::new(RuleType::DomainSuffix, "  ".into(), RuleTarget::Smart, 10),
                Rule::new(
                    RuleType::DomainKeyword,
                    "chrome".into(),
                    RuleTarget::Block,
                    20,
                ),
            ],
        );
        set.strategy = RuleSetStrategy::Smart;
        // Both rules are uneffective → the whole set must vanish.
        set.rules[1].enabled = false;

        let (definitions, routes, dns) =
            build_grouped_rule_sets(&[set], &[], &[], &Default::default(), &Default::default());
        assert!(definitions.is_empty());
        assert!(routes.is_empty());
        assert!(dns.is_empty());
    }

    #[test]
    fn plain_strategy_set_honors_per_rule_routes() {
        let mut set = RuleSet::new_user(
            "混合路由",
            vec![
                Rule::new(
                    RuleType::DomainSuffix,
                    "a.com".into(),
                    RuleTarget::Proxy,
                    10,
                ),
                Rule::new(
                    RuleType::DomainSuffix,
                    "b.com".into(),
                    RuleTarget::Direct,
                    20,
                ),
                Rule::new(
                    RuleType::DomainSuffix,
                    "c.com".into(),
                    RuleTarget::Block,
                    30,
                ),
            ],
        );
        set.strategy = RuleSetStrategy::Proxy;

        let (definitions, routes, _dns) =
            build_grouped_rule_sets(&[set], &[], &[], &Default::default(), &Default::default());
        // Parent (DNS) + one child per distinct outbound: proxy, direct, reject.
        assert_eq!(definitions.len(), 4);
        let outbounds: Vec<(String, String)> = routes
            .iter()
            .map(|r| {
                (
                    r["action"].as_str().unwrap_or("").to_string(),
                    r["outbound"].as_str().unwrap_or("").to_string(),
                )
            })
            .collect();
        assert!(outbounds.contains(&("route".into(), "proxy".into())));
        assert!(outbounds.contains(&("route".into(), "direct".into())));
        assert!(outbounds.contains(&("reject".into(), String::new())));
        assert_eq!(routes.len(), 3);
    }

    #[test]
    fn plain_strategy_set_clamps_node_and_smart_pins() {
        let mut set = RuleSet::new_user(
            "钳制",
            vec![
                Rule::new(
                    RuleType::DomainSuffix,
                    "node.com".into(),
                    RuleTarget::Node,
                    10,
                ),
                Rule::new(
                    RuleType::DomainSuffix,
                    "smart.com".into(),
                    RuleTarget::Smart,
                    20,
                ),
            ],
        );
        set.strategy = RuleSetStrategy::Direct;

        let (_definitions, routes, _dns) =
            build_grouped_rule_sets(&[set], &[], &[], &Default::default(), &Default::default());
        // Both pins clamp to the set strategy: a single direct route group.
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0]["action"], "route");
        assert_eq!(routes[0]["outbound"], "direct");
    }

    fn node_tags(nodes: &[ProxyNode]) -> Vec<String> {
        nodes.iter().map(outbound_tag).collect()
    }

    #[test]
    fn remote_node_set_routes_whole_set_to_pinned_node() {
        let nodes = vec![sample_ss()];
        let tags = node_tags(&nodes);
        let mut set = RuleSet::new_remote(
            "指定节点集",
            "https://example.com/pin.json",
            RuleTarget::Node,
        );
        set.node_id = Some(nodes[0].id.clone());
        set.node_name = Some(nodes[0].name.clone());
        set.remote.as_mut().unwrap().local_path = Some(
            std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .to_string(),
        );

        let (_, routes, _) = build_grouped_rule_sets(
            &[set.clone()],
            &nodes,
            &tags,
            &Default::default(),
            &Default::default(),
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0]["outbound"], tags[0]);

        // Stale pin (node removed from the subscription) → main proxy group.
        let mut stale = set;
        stale.node_id = Some("gone".into());
        let (_, routes, _) = build_grouped_rule_sets(
            &[stale],
            &nodes,
            &tags,
            &Default::default(),
            &Default::default(),
        );
        assert_eq!(routes[0]["outbound"], "proxy");
    }

    #[test]
    fn remote_filter_set_routes_whole_set_through_keyword_pool_selector() {
        let nodes = vec![sample_ss()];
        let tags = node_tags(&nodes);
        let mut set = RuleSet::new_remote(
            "过滤集",
            "https://example.com/filter.json",
            RuleTarget::Smart,
        );
        set.strategy = RuleSetStrategy::Filter;
        set.smart_include = vec!["HK".into()];
        set.remote.as_mut().unwrap().local_path = Some(
            std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .to_string(),
        );

        let group = set.smart_set_outbound_tag();
        let tag = set.id.clone();
        let (_, routes, _) = build_grouped_rule_sets(
            &[set.clone()],
            &nodes,
            &tags,
            &Default::default(),
            &Default::default(),
        );
        assert_eq!(
            routes[0],
            json!({ "rule_set": [tag], "action": "route", "outbound": group })
        );

        let selectors =
            build_filter_set_selectors(&[set.clone()], &nodes, &tags, &Default::default());
        assert_eq!(selectors.len(), 1);
        assert_eq!(selectors[0]["tag"], group);
        assert_eq!(selectors[0]["outbounds"], json!(tags));
        assert_eq!(selectors[0]["default"], tags[0]);

        // Empty keyword pool (nothing matches) → fall back to the proxy group
        // and emit no dead selector.
        let mut empty = set;
        empty.smart_include = vec![" nonexistent ".into()];
        let (_, routes, _) = build_grouped_rule_sets(
            &[empty.clone()],
            &nodes,
            &tags,
            &Default::default(),
            &Default::default(),
        );
        assert_eq!(routes[0]["outbound"], "proxy");
        assert!(
            build_filter_set_selectors(&[empty], &nodes, &tags, &Default::default()).is_empty()
        );
    }

    #[test]
    fn remote_node_pool_set_routes_whole_set_through_explicit_selector() {
        let nodes = vec![sample_ss(), sample_ss_b()];
        let tags = node_tags(&nodes);
        let mut set = RuleSet::new_remote(
            "多选池集",
            "https://example.com/pool.json",
            RuleTarget::Node,
        );
        set.node_ids = nodes.iter().map(|n| n.id.clone()).collect();
        set.node_id = Some(nodes[0].id.clone());
        set.node_name = Some(nodes[0].name.clone());
        set.remote.as_mut().unwrap().local_path = Some(
            std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .to_string(),
        );
        assert!(set.is_node_pool());

        let group = set.smart_set_outbound_tag();
        let tag = set.id.clone();
        let (_, routes, _) = build_grouped_rule_sets(
            &[set.clone()],
            &nodes,
            &tags,
            &Default::default(),
            &Default::default(),
        );
        assert_eq!(
            routes[0],
            json!({ "rule_set": [tag], "action": "route", "outbound": group })
        );

        let selectors =
            build_filter_set_selectors(&[set.clone()], &nodes, &tags, &Default::default());
        assert_eq!(selectors.len(), 1);
        assert_eq!(selectors[0]["tag"], group);
        assert_eq!(selectors[0]["outbounds"], json!(tags));

        // Stale members (subscription swapped them out) → proxy fallback and
        // no dead selector.
        let mut stale = set;
        stale.node_ids = vec!["gone-1".into(), "gone-2".into()];
        let (_, routes, _) = build_grouped_rule_sets(
            &[stale.clone()],
            &nodes,
            &tags,
            &Default::default(),
            &Default::default(),
        );
        assert_eq!(routes[0]["outbound"], "proxy");
        assert!(
            build_filter_set_selectors(&[stale], &nodes, &tags, &Default::default()).is_empty()
        );
    }

    #[test]
    fn local_node_set_clamps_every_rule_to_set_level_pin() {
        let nodes = vec![sample_ss()];
        let tags = node_tags(&nodes);
        let mut set = RuleSet::new_user(
            "本地指定",
            vec![
                Rule::new(
                    RuleType::DomainSuffix,
                    "node.com".into(),
                    RuleTarget::Node,
                    10,
                ),
                Rule::new(
                    RuleType::DomainSuffix,
                    "smart.com".into(),
                    RuleTarget::Smart,
                    20,
                ),
            ],
        );
        set.strategy = RuleSetStrategy::Node;
        set.node_id = Some(nodes[0].id.clone());
        set.node_name = Some(nodes[0].name.clone());

        // Uniform group keeps the classic parent-tag shape, routed to the pin.
        let tag = set.id.clone();
        let (_, routes, _) = build_grouped_rule_sets(
            &[set.clone()],
            &nodes,
            &tags,
            &Default::default(),
            &Default::default(),
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0]["rule_set"], json!([tag]));
        assert_eq!(routes[0]["outbound"], tags[0]);

        // Stale pin → whole set falls back to the proxy group.
        let mut stale = set;
        stale.node_id = Some("gone".into());
        let (_, routes, _) = build_grouped_rule_sets(
            &[stale],
            &nodes,
            &tags,
            &Default::default(),
            &Default::default(),
        );
        assert_eq!(routes[0]["outbound"], "proxy");
    }

    #[test]
    fn local_filter_set_routes_through_one_whole_set_selector() {
        let nodes = vec![sample_ss()];
        let tags = node_tags(&nodes);
        let mut set = RuleSet::new_user(
            "本地过滤",
            vec![
                Rule::new(
                    RuleType::DomainSuffix,
                    "a.com".into(),
                    RuleTarget::Smart,
                    10,
                ),
                Rule::new(RuleType::DomainSuffix, "b.com".into(), RuleTarget::Node, 20),
            ],
        );
        set.strategy = RuleSetStrategy::Filter;
        set.smart_include = vec!["HK".into()];

        // One group for every pool rule (node pins clamp into the pool too):
        // the parent tag carries the route, referencing the whole-set selector.
        let group = set.smart_set_outbound_tag();
        let tag = set.id.clone();
        let (definitions, routes, _) = build_grouped_rule_sets(
            &[set.clone()],
            &nodes,
            &tags,
            &Default::default(),
            &Default::default(),
        );
        assert_eq!(definitions.len(), 1, "no child rule-sets for uniform pool");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0]["rule_set"], json!([tag]));
        assert_eq!(routes[0]["outbound"], group);

        // Selector is emitted exactly once, and per-rule smart selectors stay
        // out (effective_route_rules skips Filter sets entirely).
        assert_eq!(
            build_filter_set_selectors(&[set], &nodes, &tags, &Default::default()).len(),
            1
        );
        let effective = effective_route_rules(&[RuleSet::new_user("本地过滤", vec![])], &[]);
        assert!(effective.is_empty());
    }

    // ---- Subscription pools ------------------------------------------------

    /// Three nodes over two profiles: `a1`/`a2` belong to `sub-a`, `b1` to
    /// `sub-b`. Returns the nodes, their tags and the node → subscription map
    /// (what `AppStore::enabled_node_subscriptions` hands the generator).
    fn subscription_fixture() -> (Vec<ProxyNode>, Vec<String>, NodeSubscriptions) {
        let mut a1 = sample_node("a1", "A-1");
        a1.latency_ms = Some(120);
        let mut a2 = sample_node("a2", "A-2");
        a2.latency_ms = Some(80);
        let mut b1 = sample_node("b1", "B-1");
        b1.latency_ms = Some(10);
        let nodes = vec![a1, a2, b1];
        let tags = node_tags(&nodes);
        let subs: NodeSubscriptions = [("a1", "sub-a"), ("a2", "sub-a"), ("b1", "sub-b")]
            .into_iter()
            .map(|(node, sub)| (node.to_string(), sub.to_string()))
            .collect();
        (nodes, tags, subs)
    }

    /// A whole-set subscription pool over `sub-a`, shaped the way the store
    /// writes one (`batch_set_rule_targets`): every rule carries the
    /// subscription ref and the subscription target.
    fn subscription_set(name: &str, payloads: &[&str]) -> RuleSet {
        let rules = payloads
            .iter()
            .enumerate()
            .map(|(index, payload)| {
                let mut rule = Rule::new(
                    RuleType::DomainSuffix,
                    payload.to_string(),
                    RuleTarget::Subscription,
                    10 + index as i32 * 10,
                );
                rule.subscription_id = Some("sub-a".into());
                rule.subscription_name = Some("机场 A".into());
                rule
            })
            .collect();
        let mut set = RuleSet::new_user(name, rules);
        set.strategy = RuleSetStrategy::Subscription;
        set.subscription_id = Some("sub-a".into());
        set.subscription_name = Some("机场 A".into());
        set
    }

    #[test]
    fn subscription_pool_holds_only_that_subscriptions_nodes_latency_sorted() {
        let (nodes, tags, subs) = subscription_fixture();
        let none: Vec<String> = Vec::new();
        // Only sub-a's nodes, best historical latency first — b1 is faster
        // but belongs to another subscription.
        let expected = vec![tags[1].clone(), tags[0].clone()];
        assert_eq!(
            subscription_pool_tags(Some("sub-a"), &none, &none, &nodes, &tags, &subs),
            expected
        );
        assert_eq!(
            subscription_pool_tags(Some(" sub-a "), &none, &none, &nodes, &tags, &subs),
            expected,
            "the id is trimmed like every other pin"
        );
        assert_eq!(
            subscription_pool_tags(Some("sub-b"), &none, &none, &nodes, &tags, &subs),
            vec![tags[2].clone()]
        );

        let set = subscription_set("机场 A", &["a.com"]);
        assert!(set.is_pool());
        assert_eq!(set_pool_tags(&set, &nodes, &tags, &subs), expected);
        assert_eq!(
            rule_pool_tags(&set.rules[0], &nodes, &tags, &subs),
            expected
        );

        // Unknown subscription, a blank id, or none at all → empty pool, and
        // callers fall back to the main proxy group.
        assert!(
            subscription_pool_tags(Some("sub-gone"), &none, &none, &nodes, &tags, &subs).is_empty()
        );
        assert!(subscription_pool_tags(Some("  "), &none, &none, &nodes, &tags, &subs).is_empty());
        assert!(subscription_pool_tags(None, &none, &none, &nodes, &tags, &subs).is_empty());
        // A disabled subscription contributes no nodes — the store map only
        // lists enabled ones — so the very same lookup yields an empty pool.
        let sub_b_enabled: NodeSubscriptions = [("b1", "sub-b")]
            .into_iter()
            .map(|(n, s)| (n.into(), s.into()))
            .collect();
        assert!(
            subscription_pool_tags(Some("sub-a"), &none, &none, &nodes, &tags, &sub_b_enabled)
                .is_empty()
        );
        assert_eq!(
            subscription_pool_tags(Some("sub-b"), &none, &none, &nodes, &tags, &sub_b_enabled),
            vec![tags[2].clone()]
        );
    }

    /// The subscription fixture with names a keyword can actually tell
    /// apart: both profiles carry an HK node, sub-a also a JP one.
    fn keyword_subscription_fixture() -> (Vec<ProxyNode>, Vec<String>, NodeSubscriptions) {
        let (mut nodes, tags, subs) = subscription_fixture();
        nodes[0].name = "HK · A".into();
        nodes[1].name = "JP · A".into();
        nodes[2].name = "HK · B".into();
        (nodes, tags, subs)
    }

    fn keywords(list: &[&str]) -> Vec<String> {
        list.iter().map(|k| k.to_string()).collect()
    }

    #[test]
    fn subscription_pool_narrows_by_keywords_within_the_subscription() {
        let (nodes, tags, subs) = keyword_subscription_fixture();
        let none: Vec<String> = Vec::new();
        // Whitelist narrows inside the subscription, case-insensitively.
        assert_eq!(
            subscription_pool_tags(
                Some("sub-a"),
                &keywords(&["hk"]),
                &none,
                &nodes,
                &tags,
                &subs
            ),
            vec![tags[0].clone()]
        );
        // Blacklist alone (empty whitelist = everything, minus the hits).
        assert_eq!(
            subscription_pool_tags(
                Some("sub-a"),
                &none,
                &keywords(&["jp"]),
                &nodes,
                &tags,
                &subs
            ),
            vec![tags[0].clone()]
        );
        // Whitelist keywords are OR-ed: both of sub-a's nodes come back,
        // latency-sorted — and still without sub-b's matching node.
        assert_eq!(
            subscription_pool_tags(
                Some("sub-a"),
                &keywords(&["hk", "jp"]),
                &none,
                &nodes,
                &tags,
                &subs
            ),
            vec![tags[1].clone(), tags[0].clone()]
        );
        // Nothing left → empty pool → the caller falls back to `proxy`.
        assert!(subscription_pool_tags(
            Some("sub-a"),
            &keywords(&["sg"]),
            &none,
            &nodes,
            &tags,
            &subs
        )
        .is_empty());
        // A blacklist hit always wins over the whitelist.
        assert!(subscription_pool_tags(
            Some("sub-a"),
            &keywords(&["hk"]),
            &keywords(&["a"]),
            &nodes,
            &tags,
            &subs
        )
        .is_empty());
        // No keywords = the whole subscription, exactly as before.
        assert_eq!(
            subscription_pool_tags(Some("sub-a"), &none, &none, &nodes, &tags, &subs),
            vec![tags[1].clone(), tags[0].clone()]
        );
    }

    #[test]
    fn compound_subscription_set_routes_whole_set_through_the_narrowed_selector() {
        let (nodes, tags, subs) = keyword_subscription_fixture();
        let mut set = subscription_set("机场 A", &["a.com", "b.com"]);
        set.smart_include = keywords(&["HK"]);
        // A per-rule keyword list left over from a Mixed phase must not
        // narrow (or widen) the whole-set pool — the set-level list wins.
        set.rules[0].smart_include = keywords(&["ZZZ"]);

        let group = set.smart_set_outbound_tag();
        let tag = set.id.clone();
        let (definitions, routes, _) =
            build_grouped_rule_sets(&[set.clone()], &nodes, &tags, &Default::default(), &subs);
        assert_eq!(definitions.len(), 1, "a uniform compound set stays one set");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0]["rule_set"], json!([tag]));
        assert_eq!(routes[0]["outbound"], group);

        let selectors = build_filter_set_selectors(&[set.clone()], &nodes, &tags, &subs);
        assert_eq!(selectors.len(), 1);
        assert_eq!(selectors[0]["tag"], group);
        assert_eq!(selectors[0]["outbounds"], json!([tags[0].clone()]));

        let mut clamped = set.rules[0].clone();
        clamp_rule_pin_to_set(&set, &mut clamped);
        assert_eq!(clamped.target, RuleTarget::Subscription);
        assert_eq!(clamped.smart_include, keywords(&["HK"]));
        assert_eq!(clamped.subscription_id.as_deref(), Some("sub-a"));

        // Nothing in the subscription matches → no selector, `proxy` route.
        set.smart_include = keywords(&["SG"]);
        let (_, routes, _) =
            build_grouped_rule_sets(&[set.clone()], &nodes, &tags, &Default::default(), &subs);
        assert_eq!(routes[0]["outbound"], "proxy");
        assert!(build_filter_set_selectors(&[set], &nodes, &tags, &subs).is_empty());
    }

    #[test]
    fn per_rule_compound_pool_in_mixed_set_gets_its_own_selector() {
        let (nodes, tags, subs) = keyword_subscription_fixture();
        let mut narrowed = Rule::new(
            RuleType::DomainSuffix,
            "tv.com".into(),
            RuleTarget::Subscription,
            10,
        );
        narrowed.subscription_id = Some("sub-a".into());
        narrowed.smart_include = keywords(&["HK"]);
        narrowed.id = Rule::compute_id(
            RuleType::DomainSuffix,
            "tv.com",
            RuleTarget::Subscription,
            None,
            &narrowed.smart_include,
            &[],
            None,
            Some("sub-a"),
        );
        // Same payload and subscription, no narrowing: a different rule id,
        // hence a different pool group.
        let mut whole = Rule::new(
            RuleType::DomainSuffix,
            "tv.com".into(),
            RuleTarget::Subscription,
            20,
        );
        whole.subscription_id = Some("sub-a".into());
        whole.id = Rule::compute_id(
            RuleType::DomainSuffix,
            "tv.com",
            RuleTarget::Subscription,
            None,
            &[],
            &[],
            None,
            Some("sub-a"),
        );
        assert_ne!(narrowed.id, whole.id);

        let mut set = RuleSet::new_user("混合", vec![narrowed.clone(), whole.clone()]);
        set.strategy = RuleSetStrategy::Smart;
        let effective = effective_route_rules(&[set], &[]);
        let selectors = build_smart_rule_selectors(&effective, &nodes, &tags, &subs);
        assert_eq!(selectors.len(), 2);
        assert_eq!(selectors[0]["tag"], json!(narrowed.smart_outbound_tag()));
        assert_eq!(selectors[0]["outbounds"], json!([tags[0].clone()]));
        assert_eq!(selectors[1]["tag"], json!(whole.smart_outbound_tag()));
        assert_eq!(
            selectors[1]["outbounds"],
            json!([tags[1].clone(), tags[0].clone()])
        );
    }

    #[test]
    fn remote_subscription_set_routes_whole_set_through_subscription_selector() {
        let (nodes, tags, subs) = subscription_fixture();
        let mut set = RuleSet::new_remote(
            "海外订阅池",
            "https://example.com/pool.json",
            RuleTarget::Subscription,
        );
        // `new_remote` derives the strategy from the target.
        assert_eq!(set.strategy, RuleSetStrategy::Subscription);
        assert_eq!(set.dns_strategy, crate::domain::RuleSetDnsStrategy::Remote);
        set.subscription_id = Some("sub-a".into());
        set.remote.as_mut().unwrap().local_path = Some(
            std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .to_string(),
        );

        let group = set.smart_set_outbound_tag();
        let tag = set.id.clone();
        let (_, routes, _) =
            build_grouped_rule_sets(&[set.clone()], &nodes, &tags, &Default::default(), &subs);
        assert_eq!(
            routes[0],
            json!({ "rule_set": [tag], "action": "route", "outbound": group })
        );
        let selectors = build_filter_set_selectors(&[set.clone()], &nodes, &tags, &subs);
        assert_eq!(selectors.len(), 1);
        assert_eq!(selectors[0]["tag"], group);
        assert_eq!(
            selectors[0]["outbounds"],
            json!([tags[1].clone(), tags[0].clone()])
        );
        assert_eq!(selectors[0]["default"], tags[1]);

        // Subscription disabled → absent from the node → subscription map →
        // proxy fallback and no dead selector.
        let none = NodeSubscriptions::new();
        let (_, routes, _) =
            build_grouped_rule_sets(&[set.clone()], &nodes, &tags, &Default::default(), &none);
        assert_eq!(routes[0]["outbound"], "proxy");
        assert!(build_filter_set_selectors(&[set], &nodes, &tags, &none).is_empty());
    }

    #[test]
    fn local_subscription_set_routes_through_one_whole_set_selector() {
        let (nodes, tags, subs) = subscription_fixture();
        let mut set = subscription_set("本地订阅", &["a.com", "b.com"]);
        // Stale per-rule pins from an earlier strategy clamp into the pool.
        set.rules[0].target = RuleTarget::Node;
        set.rules[0].node_id = Some("gone".into());

        // One group for the whole set: the parent tag carries the route,
        // referencing the whole-set selector.
        let group = set.smart_set_outbound_tag();
        let tag = set.id.clone();
        let (definitions, routes, _) =
            build_grouped_rule_sets(&[set.clone()], &nodes, &tags, &Default::default(), &subs);
        assert_eq!(
            definitions.len(),
            1,
            "no child rule-sets for a uniform pool"
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0]["rule_set"], json!([tag]));
        assert_eq!(routes[0]["outbound"], group);
        assert_eq!(
            build_filter_set_selectors(&[set.clone()], &nodes, &tags, &subs).len(),
            1
        );
        // Pool sets contribute no per-rule selectors.
        let effective = effective_route_rules(&[set.clone()], &[]);
        assert!(effective.is_empty());
        assert!(build_smart_rule_selectors(&effective, &nodes, &tags, &subs).is_empty());

        // A deliberately mixed set keeps the non-pool rule on its own route.
        let mut mixed = subscription_set("混合订阅", &["a.com", "b.com"]);
        mixed.rules[0].target = RuleTarget::Direct;
        // The mixed set is another set — its pool group carries its own id.
        let mixed_group = mixed.smart_set_outbound_tag();
        let (_, routes, _) =
            build_grouped_rule_sets(&[mixed], &nodes, &tags, &Default::default(), &subs);
        let outs: Vec<&str> = routes
            .iter()
            .map(|r| r["outbound"].as_str().unwrap())
            .collect();
        assert_eq!(outs.len(), 2);
        assert!(outs.contains(&"direct"));
        assert!(outs.contains(&mixed_group.as_str()));
    }

    #[test]
    fn per_rule_subscription_pool_in_mixed_set_gets_its_own_selector() {
        let (nodes, tags, subs) = subscription_fixture();
        let mut a = Rule::new(
            RuleType::DomainSuffix,
            "tv.com".into(),
            RuleTarget::Subscription,
            10,
        );
        a.subscription_id = Some("sub-a".into());
        a.id = Rule::compute_id(
            RuleType::DomainSuffix,
            "tv.com",
            RuleTarget::Subscription,
            None,
            &[],
            &[],
            None,
            Some("sub-a"),
        );
        let mut b = Rule::new(
            RuleType::DomainSuffix,
            "tv.com".into(),
            RuleTarget::Subscription,
            20,
        );
        b.subscription_id = Some("sub-b".into());
        b.id = Rule::compute_id(
            RuleType::DomainSuffix,
            "tv.com",
            RuleTarget::Subscription,
            None,
            &[],
            &[],
            None,
            Some("sub-b"),
        );
        // Same payload, different subscription → distinct rule ids, hence
        // distinct pool groups.
        assert_ne!(a.id, b.id);

        let mut set = RuleSet::new_user("混合", vec![a.clone(), b.clone()]);
        set.strategy = RuleSetStrategy::Smart;
        let effective = effective_route_rules(&[set.clone()], &[]);
        let selectors = build_smart_rule_selectors(&effective, &nodes, &tags, &subs);
        assert_eq!(selectors.len(), 2);
        assert_eq!(selectors[0]["tag"], json!(a.smart_outbound_tag()));
        assert_eq!(
            selectors[0]["outbounds"],
            json!([tags[1].clone(), tags[0].clone()])
        );
        assert_eq!(selectors[1]["tag"], json!(b.smart_outbound_tag()));
        assert_eq!(selectors[1]["outbounds"], json!([tags[2].clone()]));

        // Each rule routes through its own pool group.
        let (_, routes, _) =
            build_grouped_rule_sets(&[set], &nodes, &tags, &Default::default(), &subs);
        let outs: Vec<String> = routes
            .iter()
            .map(|r| r["outbound"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(outs.len(), 2);
        assert!(outs.contains(&a.smart_outbound_tag()));
        assert!(outs.contains(&b.smart_outbound_tag()));

        // Subscription deleted → empty pool → main proxy group, no selector.
        let none = NodeSubscriptions::new();
        assert_eq!(
            resolve_rule_outbound(&a, &nodes, &tags, &Default::default(), &none),
            "proxy"
        );
        assert!(build_smart_rule_selectors(&effective, &nodes, &tags, &none).is_empty());
    }

    #[test]
    fn plain_set_strategy_drops_subscription_pins() {
        let set = subscription_set("普通", &["x.com"]);
        let mut plain = set;
        plain.strategy = RuleSetStrategy::Proxy;
        let effective = effective_route_rules(&[plain], &[]);
        assert_eq!(effective[0].target, RuleTarget::Proxy);
        assert_eq!(effective[0].subscription_id, None);
        assert_eq!(effective[0].subscription_name, None);

        // Clamping a pool-set rule into another pool kind drops the
        // subscription ref rather than letting it resurface later.
        let mut other = subscription_set("过滤", &["x.com"]);
        other.strategy = RuleSetStrategy::Filter;
        other.smart_include = vec!["HK".into()];
        let mut rule = other.rules[0].clone();
        rule.target = RuleTarget::Node;
        clamp_rule_pin_to_set(&other, &mut rule);
        assert_eq!(rule.target, RuleTarget::Smart);
        assert_eq!(rule.subscription_id, None);
        assert_eq!(rule.subscription_name, None);
    }

    #[test]
    fn subscription_pool_config_is_emitted_end_to_end() {
        let (nodes, tags, subs) = subscription_fixture();
        let mut set = subscription_set("流媒体", &["netflix.com"]);
        set.subscription_id = Some("sub-b".into());
        set.rules[0].subscription_id = Some("sub-b".into());
        let mut opts = base_build_options();
        opts.rule_sets = vec![set.clone()];
        opts.node_subscriptions = subs;

        let built = build_singbox_config(&nodes, &opts).expect("build");
        let group = set.smart_set_outbound_tag();
        let outbounds = built.value["outbounds"].as_array().unwrap();
        let selector = outbounds
            .iter()
            .find(|o| o["tag"] == json!(group))
            .expect("subscription pool selector");
        assert_eq!(selector["type"], "selector");
        assert_eq!(selector["outbounds"], json!([tags[2].clone()]));
        assert_eq!(selector["default"], tags[2]);
        // Exactly one pool group — no per-rule selectors for a pool set.
        let pool_groups = outbounds
            .iter()
            .filter(|o| {
                o["tag"]
                    .as_str()
                    .is_some_and(|tag| tag.starts_with("smart-"))
            })
            .count();
        assert_eq!(pool_groups, 1);
        // The set's route rule points at it.
        assert!(built.value["route"].to_string().contains(&group));
        // Every node stays in the main group: the pool narrows one rule
        // set's egress, it does not remove nodes from the config.
        let main = outbounds
            .iter()
            .find(|o| o["tag"] == "proxy")
            .expect("main group");
        assert_eq!(main["outbounds"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn smart_set_partitions_only_effective_rules() {
        let mut set = RuleSet::new_user(
            "智能集",
            vec![
                Rule::new(
                    RuleType::DomainSuffix,
                    "openai.com".into(),
                    RuleTarget::Smart,
                    10,
                ),
                Rule::new(RuleType::DomainSuffix, "  ".into(), RuleTarget::Smart, 20),
            ],
        );
        set.strategy = RuleSetStrategy::Smart;

        let (definitions, routes, dns) =
            build_grouped_rule_sets(&[set], &[], &[], &Default::default(), &Default::default());
        // Single outbound group: the parent definition itself carries the
        // route (classic shape) — no child rule-set needed.
        assert_eq!(definitions.len(), 1);
        assert!(!definitions[0]["rules"].as_array().unwrap().is_empty());
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0]["rule_set"], json!([definitions[0]["tag"]]));
        assert_eq!(dns.len(), 1);
    }

    #[test]
    fn empty_rule_set_keeps_generated_config_valid() {
        let nodes = vec![sample_ss()];
        let empty_set = RuleSet::new_user("空集", vec![]);
        let built = build_singbox_config(
            &nodes,
            &BuildOptions {
                node_subscriptions: std::collections::HashMap::new(),
                mixed_port: 2080,
                allow_lan: false,
                api_port: 19090,
                extra_inbounds: vec![],
                api_secret: "test".into(),
                current_node_id: None,
                log_level: "info".into(),
                rules: vec![],
                rule_sets: vec![empty_set],
                pools: vec![],
                chains: vec![],
                tun_enabled: false,
                tun_stack: "mixed".into(),
                dns: DnsSettings::default(),
                outbound_mode: OutboundMode::Rule,
                route_final: "proxy".into(),
                auto_select: crate::domain::AutoSelectMode::Off,
                probe_url: "https://www.gstatic.com/generate_204".into(),
                find_process: true,
                tun_ipv6: false,
                block_quic: false,
                bypass_lan: false,
                tun_interface_name: None,
                sidecar: None,
                probe: None,
                tls_fragment_singbox: false,
                tls_fragment_xray: false,
            },
        )
        .unwrap();

        let rule_sets = built.value["route"]["rule_set"].as_array().unwrap();
        assert!(
            rule_sets.is_empty(),
            "empty set must not reach the kernel config"
        );
        let route_rules = built.value["route"]["rules"].as_array().unwrap();
        assert!(route_rules
            .iter()
            .all(|rule| rule.get("rule_set").is_none()));
    }

    #[test]
    fn rule_set_is_empty_for_config_matches_builder_registration() {
        // Local sets: emptiness follows the inline headless body.
        let empty = RuleSet::new_user("空", vec![]);
        assert!(rule_set_is_empty_for_config(&empty));

        let mut disabled_only = RuleSet::new_user(
            "全停用",
            vec![Rule::new(
                RuleType::DomainSuffix,
                "example.com".into(),
                RuleTarget::Proxy,
                10,
            )],
        );
        disabled_only.rules[0].enabled = false;
        assert!(rule_set_is_empty_for_config(&disabled_only));

        let contributing = RuleSet::new_user(
            "有规则",
            vec![Rule::new(
                RuleType::DomainSuffix,
                "example.com".into(),
                RuleTarget::Proxy,
                10,
            )],
        );
        assert!(!rule_set_is_empty_for_config(&contributing));

        // Remote sets: emptiness follows the downloaded cache file.
        let mut undownloaded =
            RuleSet::new_remote("Remote", "https://example.com/r.json", RuleTarget::Proxy);
        assert!(rule_set_is_empty_for_config(&undownloaded));
        undownloaded.remote.as_mut().unwrap().local_path =
            Some("Z:/definitely/missing/file.srs".into());
        assert!(rule_set_is_empty_for_config(&undownloaded));
        undownloaded.remote.as_mut().unwrap().local_path = Some(
            std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .to_string(),
        );
        assert!(!rule_set_is_empty_for_config(&undownloaded));

        // The predicate must agree with what the builder actually registers.
        for set in [&empty, &disabled_only, &contributing] {
            let (definitions, routes, dns) = build_grouped_rule_sets(
                &[set.clone()],
                &[],
                &[],
                &Default::default(),
                &Default::default(),
            );
            let registered = !definitions.is_empty() && !routes.is_empty() && !dns.is_empty();
            assert_eq!(
                registered,
                !rule_set_is_empty_for_config(set),
                "predicate and builder disagree for {}",
                set.name
            );
        }
    }

    #[test]
    fn builds_extra_inbounds_after_mixed_before_tun() {
        let nodes = vec![sample_ss()];
        let built = build_singbox_config(
            &nodes,
            &BuildOptions {
                node_subscriptions: std::collections::HashMap::new(),
                mixed_port: 2080,
                allow_lan: false,
                api_port: 19090,
                extra_inbounds: vec![
                    crate::domain::ExtraInbound {
                        id: "i1".into(),
                        kind: "http".into(),
                        port: 2081,
                        allow_lan: false,
                    },
                    crate::domain::ExtraInbound {
                        id: "i2".into(),
                        kind: "mixed".into(),
                        port: 2082,
                        allow_lan: true,
                    },
                ],
                api_secret: "test".into(),
                current_node_id: None,
                log_level: "info".into(),
                rules: vec![],
                rule_sets: vec![],
                pools: vec![],
                chains: vec![],
                tun_enabled: true,
                tun_stack: "mixed".into(),
                dns: DnsSettings::default(),
                outbound_mode: OutboundMode::Rule,
                route_final: "proxy".into(),
                auto_select: crate::domain::AutoSelectMode::Off,
                probe_url: "https://www.gstatic.com/generate_204".into(),
                find_process: true,
                tun_ipv6: false,
                block_quic: false,
                bypass_lan: false,
                tun_interface_name: None,
                sidecar: None,
                probe: None,
                tls_fragment_singbox: false,
                tls_fragment_xray: false,
            },
        )
        .unwrap();
        let inbounds = built.value["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 4);
        assert_eq!(inbounds[0]["tag"], "mixed-in");
        assert_eq!(inbounds[1]["type"], "http");
        assert_eq!(inbounds[1]["tag"], "in-http-2081");
        assert_eq!(inbounds[1]["listen"], "127.0.0.1");
        assert_eq!(inbounds[1]["listen_port"], 2081);
        assert_eq!(inbounds[2]["type"], "mixed");
        assert_eq!(inbounds[2]["tag"], "in-mixed-2082");
        assert_eq!(inbounds[2]["listen"], "0.0.0.0");
        assert_eq!(inbounds[2]["listen_port"], 2082);
        // TUN stays last even with extras present.
        assert_eq!(inbounds[3]["type"], "tun");
    }

    #[test]
    fn allow_lan_switches_main_mixed_listen_host() {
        let nodes = vec![sample_ss()];
        let base = || BuildOptions {
            node_subscriptions: std::collections::HashMap::new(),
            mixed_port: 2080,
            allow_lan: false,
            api_port: 19090,
            extra_inbounds: vec![],
            api_secret: "test".into(),
            current_node_id: None,
            log_level: "info".into(),
            rules: vec![],
            rule_sets: vec![],
            pools: vec![],
            chains: vec![],
            tun_enabled: false,
            tun_stack: "mixed".into(),
            dns: DnsSettings::default(),
            outbound_mode: OutboundMode::Rule,
            route_final: "proxy".into(),
            auto_select: crate::domain::AutoSelectMode::Off,
            probe_url: "https://www.gstatic.com/generate_204".into(),
            find_process: true,
            tun_ipv6: false,
            block_quic: false,
            bypass_lan: false,
            tun_interface_name: None,
            sidecar: None,
            probe: None,
            tls_fragment_singbox: false,
            tls_fragment_xray: false,
        };

        let localhost = build_singbox_config(&nodes, &base()).unwrap();
        assert_eq!(
            localhost.value["inbounds"][0]["listen"], "127.0.0.1",
            "main mixed inbound defaults to loopback"
        );

        let lan = build_singbox_config(
            &nodes,
            &BuildOptions {
                node_subscriptions: std::collections::HashMap::new(),
                allow_lan: true,
                ..base()
            },
        )
        .unwrap();
        assert_eq!(
            lan.value["inbounds"][0]["listen"], "0.0.0.0",
            "allow_lan opens the main mixed inbound to the LAN"
        );
    }

    #[test]
    fn builds_selector() {
        let nodes = vec![sample_ss()];
        let built = build_singbox_config(
            &nodes,
            &BuildOptions {
                node_subscriptions: std::collections::HashMap::new(),
                mixed_port: 2080,
                allow_lan: false,
                api_port: 19090,
                extra_inbounds: vec![],
                api_secret: "test".into(),
                current_node_id: None,
                log_level: "info".into(),
                rules: vec![],
                rule_sets: vec![],
                pools: vec![],
                chains: vec![],
                tun_enabled: false,
                tun_stack: "mixed".into(),
                dns: DnsSettings::default(),
                outbound_mode: OutboundMode::Rule,
                route_final: "proxy".into(),
                auto_select: crate::domain::AutoSelectMode::Off,
                probe_url: "https://www.gstatic.com/generate_204".into(),
                find_process: true,
                tun_ipv6: false,
                block_quic: false,
                bypass_lan: false,
                tun_interface_name: None,
                sidecar: None,
                probe: None,
                tls_fragment_singbox: false,
                tls_fragment_xray: false,
            },
        )
        .unwrap();
        assert_eq!(built.outbound_tags.len(), 1);
        assert_eq!(built.selected_tag, "node-aabbccddeeff0011");
        let inbounds = built.value["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 1);
        assert_eq!(inbounds[0]["type"], "mixed");
        assert!(built.value.get("dns").is_some());
        // Without TUN the system resolver stays the fastest choice.
        assert_eq!(built.value["route"]["default_domain_resolver"], "dns-local");
        assert_eq!(built.value["route"]["final"], "proxy");
        let proxy = built.value["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "proxy")
            .unwrap();
        assert_eq!(proxy["type"], "selector");
    }

    #[test]
    fn hosts_override_is_injected_before_user_route_rules() {
        use crate::domain::{HostsConfig, HostsEntry};

        let nodes = vec![sample_ss()];
        let dns = DnsSettings {
            hosts: HostsConfig {
                enabled: true,
                include_system: false,
                entries: vec![HostsEntry {
                    id: "baidu".into(),
                    enabled: true,
                    domain: "baidu.com".into(),
                    addr: "192.168.1.1".into(),
                }],
            },
            ..DnsSettings::default()
        };
        let built = build_singbox_config(
            &nodes,
            &BuildOptions {
                node_subscriptions: std::collections::HashMap::new(),
                mixed_port: 2080,
                allow_lan: false,
                api_port: 19090,
                extra_inbounds: vec![],
                api_secret: "test".into(),
                current_node_id: None,
                log_level: "info".into(),
                rules: vec![],
                rule_sets: vec![],
                pools: vec![],
                chains: vec![],
                tun_enabled: false,
                tun_stack: "mixed".into(),
                dns,
                outbound_mode: OutboundMode::Rule,
                route_final: "proxy".into(),
                auto_select: crate::domain::AutoSelectMode::Off,
                probe_url: "https://www.gstatic.com/generate_204".into(),
                find_process: true,
                tun_ipv6: false,
                block_quic: false,
                bypass_lan: false,
                tun_interface_name: None,
                sidecar: None,
                probe: None,
                tls_fragment_singbox: false,
                tls_fragment_xray: false,
            },
        )
        .unwrap();

        let rules = built.value["route"]["rules"].as_array().unwrap();
        let host_rule = rules
            .iter()
            .find(|rule| rule["override_address"] == "192.168.1.1")
            .expect("hosts route override");
        assert_eq!(host_rule["domain"], json!(["baidu.com"]));
        assert_eq!(host_rule["action"], "route-options");
    }

    #[test]
    fn builds_urltest_when_kernel_auto_select() {
        let nodes = vec![sample_ss()];
        let built = build_singbox_config(
            &nodes,
            &BuildOptions {
                node_subscriptions: std::collections::HashMap::new(),
                mixed_port: 2080,
                allow_lan: false,
                api_port: 19090,
                extra_inbounds: vec![],
                api_secret: "test".into(),
                current_node_id: None,
                log_level: "info".into(),
                rules: vec![],
                rule_sets: vec![],
                pools: vec![],
                chains: vec![],
                tun_enabled: false,
                tun_stack: "mixed".into(),
                dns: DnsSettings::default(),
                outbound_mode: OutboundMode::Rule,
                route_final: "proxy".into(),
                auto_select: crate::domain::AutoSelectMode::Kernel,
                probe_url: "https://www.gstatic.com/generate_204".into(),
                find_process: true,
                tun_ipv6: false,
                block_quic: false,
                bypass_lan: false,
                tun_interface_name: None,
                sidecar: None,
                probe: None,
                tls_fragment_singbox: false,
                tls_fragment_xray: false,
            },
        )
        .unwrap();
        let proxy = built.value["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "proxy")
            .unwrap();
        assert_eq!(proxy["type"], "urltest");
        assert_eq!(proxy["url"], "https://www.gstatic.com/generate_204");
        assert!(proxy["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t != "direct"));
    }

    #[test]
    fn builds_with_tun_inbound() {
        let nodes = vec![sample_ss()];
        let built = build_singbox_config(
            &nodes,
            &BuildOptions {
                node_subscriptions: std::collections::HashMap::new(),
                mixed_port: 2080,
                allow_lan: false,
                api_port: 19090,
                extra_inbounds: vec![],
                api_secret: "test".into(),
                current_node_id: None,
                log_level: "info".into(),
                rules: vec![],
                rule_sets: vec![],
                pools: vec![],
                chains: vec![],
                tun_enabled: true,
                tun_stack: "mixed".into(),
                dns: DnsSettings::default(),
                outbound_mode: OutboundMode::Rule,
                route_final: "proxy".into(),
                auto_select: crate::domain::AutoSelectMode::Off,
                probe_url: "https://www.gstatic.com/generate_204".into(),
                find_process: true,
                tun_ipv6: false,
                block_quic: false,
                bypass_lan: false,
                tun_interface_name: None,
                sidecar: None,
                probe: None,
                tls_fragment_singbox: false,
                tls_fragment_xray: false,
            },
        )
        .unwrap();
        let inbounds = built.value["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 2);
        assert_eq!(inbounds[1]["type"], "tun");
        assert_eq!(inbounds[1]["auto_route"], true);
        assert_eq!(inbounds[1]["stack"], "mixed");
        // strict_route must be on on every platform now (problem 5): the
        // Windows-only carve-out is gone, and route_exclude_address below
        // already protects host → 127.0.0.1 (clash_api / mixed) on macOS.
        assert_eq!(inbounds[1]["strict_route"], true);
        // IPv6 off by default (problem 1): a dual-stack tun makes Chrome
        // prefer AAAA/v6 even when the node has no v6 egress.
        assert_eq!(inbounds[1]["address"], json!(["172.19.0.1/30"]));
        assert!(inbounds[1]["route_exclude_address"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == "127.0.0.0/8")));
        assert!(built.value.get("dns").is_some());
        // TUN must not resolve outbound domains via the system resolver:
        // those queries get hijacked into the tunnel (loop), so the direct
        // UDP server is used instead.
        assert_eq!(built.value["route"]["default_domain_resolver"], "dns-cn");
        let rules = built.value["route"]["rules"].as_array().unwrap();
        assert!(rules
            .iter()
            .any(|r| r.get("action") == Some(&json!("sniff"))));
        assert!(rules
            .iter()
            .any(|r| r.get("action") == Some(&json!("hijack-dns"))));

        // fakeip persistence (problem 2): cache_file must be on with
        // store_fakeip so restarting the core doesn't reset the 198.18.x.x
        // mapping table (the "brief disconnect after restart" bug).
        let experimental = &built.value["experimental"];
        assert_eq!(experimental["cache_file"]["enabled"], true);
        assert_eq!(experimental["cache_file"]["store_fakeip"], true);
    }

    #[test]
    fn tun_ipv6_flag_adds_the_v6_tun_address() {
        let nodes = vec![sample_ss()];
        let base = |ipv6: bool| BuildOptions {
            node_subscriptions: std::collections::HashMap::new(),
            mixed_port: 2080,
            allow_lan: false,
            api_port: 19090,
            extra_inbounds: vec![],
            api_secret: "test".into(),
            current_node_id: None,
            log_level: "info".into(),
            rules: vec![],
            rule_sets: vec![],
            pools: vec![],
            chains: vec![],
            tun_enabled: true,
            tun_stack: "mixed".into(),
            dns: DnsSettings::default(),
            outbound_mode: OutboundMode::Rule,
            route_final: "proxy".into(),
            auto_select: crate::domain::AutoSelectMode::Off,
            probe_url: "https://www.gstatic.com/generate_204".into(),
            find_process: true,
            tun_ipv6: ipv6,
            block_quic: false,
            bypass_lan: false,
            tun_interface_name: None,
            sidecar: None,
            probe: None,
            tls_fragment_singbox: false,
            tls_fragment_xray: false,
        };

        let v4_only = build_singbox_config(&nodes, &base(false)).unwrap();
        let addrs = v4_only.value["inbounds"][1]["address"].as_array().unwrap();
        assert_eq!(addrs.len(), 1, "default must be IPv4-only: {addrs:?}");
        assert_eq!(addrs[0], "172.19.0.1/30");

        let dual_stack = build_singbox_config(&nodes, &base(true)).unwrap();
        let addrs = dual_stack.value["inbounds"][1]["address"]
            .as_array()
            .unwrap();
        assert_eq!(addrs.len(), 2, "opt-in must add the v6 address: {addrs:?}");
        assert!(addrs.iter().any(|a| a == "fdfe:dcba:9876::1/126"));
    }

    #[test]
    fn cache_file_persists_fakeip_even_without_tun() {
        // The fix targets sing-box restarts in general, not just TUN — a
        // non-TUN (system proxy / mixed-only) run also loses its fakeip table
        // on restart without cache_file.
        let nodes = vec![sample_ss()];
        let built = build_singbox_config(
            &nodes,
            &BuildOptions {
                node_subscriptions: std::collections::HashMap::new(),
                mixed_port: 2080,
                allow_lan: false,
                api_port: 19090,
                extra_inbounds: vec![],
                api_secret: "test".into(),
                current_node_id: None,
                log_level: "info".into(),
                rules: vec![],
                rule_sets: vec![],
                pools: vec![],
                chains: vec![],
                tun_enabled: false,
                tun_stack: "mixed".into(),
                dns: DnsSettings::default(),
                outbound_mode: OutboundMode::Rule,
                route_final: "proxy".into(),
                auto_select: crate::domain::AutoSelectMode::Off,
                probe_url: "https://www.gstatic.com/generate_204".into(),
                find_process: true,
                tun_ipv6: false,
                block_quic: false,
                bypass_lan: false,
                tun_interface_name: None,
                sidecar: None,
                probe: None,
                tls_fragment_singbox: false,
                tls_fragment_xray: false,
            },
        )
        .unwrap();
        assert_eq!(built.value["experimental"]["cache_file"]["enabled"], true);
        assert_eq!(
            built.value["experimental"]["cache_file"]["store_fakeip"],
            true
        );
    }

    #[test]
    fn block_quic_injects_a_protocol_reject_rule_after_sniff() {
        let nodes = vec![sample_ss()];
        let base = |block_quic: bool| BuildOptions {
            node_subscriptions: std::collections::HashMap::new(),
            mixed_port: 2080,
            allow_lan: false,
            api_port: 19090,
            extra_inbounds: vec![],
            api_secret: "test".into(),
            current_node_id: None,
            log_level: "info".into(),
            rules: vec![],
            rule_sets: vec![],
            pools: vec![],
            chains: vec![],
            tun_enabled: false,
            tun_stack: "mixed".into(),
            dns: DnsSettings::default(),
            outbound_mode: OutboundMode::Rule,
            route_final: "proxy".into(),
            auto_select: crate::domain::AutoSelectMode::Off,
            probe_url: "https://www.gstatic.com/generate_204".into(),
            find_process: true,
            tun_ipv6: false,
            block_quic,
            bypass_lan: false,
            tun_interface_name: None,
            sidecar: None,
            probe: None,
            tls_fragment_singbox: false,
            tls_fragment_xray: false,
        };

        let off = build_singbox_config(&nodes, &base(false)).unwrap();
        let rules = off.value["route"]["rules"].as_array().unwrap();
        assert!(
            !rules
                .iter()
                .any(|r| r.get("protocol") == Some(&json!("quic"))),
            "block_quic off must not add a quic rule"
        );

        let on = build_singbox_config(&nodes, &base(true)).unwrap();
        let rules = on.value["route"]["rules"].as_array().unwrap();
        let sniff_idx = rules
            .iter()
            .position(|r| r.get("action") == Some(&json!("sniff")))
            .expect("sniff rule present");
        let quic_idx = rules
            .iter()
            .position(|r| {
                r.get("protocol") == Some(&json!("quic"))
                    && r.get("action") == Some(&json!("reject"))
            })
            .expect("quic reject rule present when block_quic is on");
        assert!(
            quic_idx > sniff_idx,
            "quic reject must come after sniff (needs the detected protocol)"
        );
    }

    #[test]
    fn bypass_lan_appends_direct_rules_after_rule_sets() {
        let nodes = vec![sample_ss()];
        let mut set = RuleSet::new_user(
            "直连集",
            vec![Rule::new(
                RuleType::DomainSuffix,
                "example.com".into(),
                RuleTarget::Direct,
                10,
            )],
        );
        set.strategy = RuleSetStrategy::Direct;
        let base = |bypass_lan: bool| BuildOptions {
            node_subscriptions: std::collections::HashMap::new(),
            mixed_port: 2080,
            allow_lan: false,
            api_port: 19090,
            extra_inbounds: vec![],
            api_secret: "test".into(),
            current_node_id: None,
            log_level: "info".into(),
            rules: vec![],
            rule_sets: vec![set.clone()],
            pools: vec![],
            chains: vec![],
            tun_enabled: false,
            tun_stack: "mixed".into(),
            dns: DnsSettings::default(),
            outbound_mode: OutboundMode::Rule,
            route_final: "proxy".into(),
            auto_select: crate::domain::AutoSelectMode::Off,
            probe_url: "https://www.gstatic.com/generate_204".into(),
            find_process: true,
            tun_ipv6: false,
            block_quic: false,
            bypass_lan,
            tun_interface_name: None,
            sidecar: None,
            probe: None,
            tls_fragment_singbox: false,
            tls_fragment_xray: false,
        };

        let off = build_singbox_config(&nodes, &base(false)).unwrap();
        let rules = off.value["route"]["rules"].as_array().unwrap();
        assert!(
            !rules
                .iter()
                .any(|r| r.get("ip_is_private") == Some(&json!(true))),
            "bypass_lan off must not add LAN rules"
        );

        let on = build_singbox_config(&nodes, &base(true)).unwrap();
        let rules = on.value["route"]["rules"].as_array().unwrap();
        let set_idx = rules
            .iter()
            .position(|r| r.get("rule_set").is_some())
            .expect("rule set route present");
        let domain_idx = rules
            .iter()
            .position(|r| {
                r.get("domain_suffix")
                    .is_some_and(|v| v == &json!(["local", "localhost"]))
            })
            .expect("localhost bypass rule present");
        let private_idx = rules
            .iter()
            .position(|r| r.get("ip_is_private") == Some(&json!(true)))
            .expect("private CIDR bypass rule present");
        assert!(
            domain_idx > set_idx && private_idx > set_idx,
            "bypass rules append after the rule sets (DNS split + user rules win)"
        );
        for idx in [domain_idx, private_idx] {
            assert_eq!(rules[idx]["action"], json!("route"));
            assert_eq!(rules[idx]["outbound"], json!("direct"));
        }
        // Global mode proxies everything by choice: no bypass there.
        let mut global = base(true);
        global.outbound_mode = OutboundMode::Global;
        let built = build_singbox_config(&nodes, &global).unwrap();
        let rules = built.value["route"]["rules"].as_array().unwrap();
        assert!(!rules
            .iter()
            .any(|r| r.get("ip_is_private") == Some(&json!(true))));
    }

    #[test]
    fn maps_vmess_ws() {
        let mut headers = BTreeMap::new();
        headers.insert("Host".into(), "cdn.example.com".into());
        let node = ProxyNode {
            id: "vmessid000000001".into(),
            name: "VM".into(),
            protocol: Protocol::Vmess,
            server: "vm.example.com".into(),
            port: 443,
            tls: Some(TlsConfig {
                enabled: true,
                server_name: Some("cdn.example.com".into()),
                insecure: Some(true),
                alpn: None,
                utls_fingerprint: None,
                reality_public_key: None,
                reality_short_id: None,
            }),
            transport: Some(Transport::Ws {
                path: Some("/ray".into()),
                headers: Some(headers),
                max_early_data: None,
            }),
            udp: None,
            config: ProtocolConfig::Vmess {
                uuid: "11111111-1111-1111-1111-111111111111".into(),
                alter_id: 0,
                security: "auto".into(),
            },
            source: None,
            raw: None,
            latency_ms: None,
            latency_at: None,
            server_dns: None,
        };
        let (_, ob, _) = node_to_outbound(&node).unwrap();
        assert_eq!(ob["type"], "vmess");
        assert_eq!(ob["transport"]["type"], "ws");
    }

    #[test]
    fn empty_nodes_err() {
        let err = build_singbox_config(
            &[],
            &BuildOptions {
                node_subscriptions: std::collections::HashMap::new(),
                mixed_port: 2080,
                allow_lan: false,
                api_port: 19090,
                extra_inbounds: vec![],
                api_secret: "x".into(),
                current_node_id: None,
                log_level: "info".into(),
                rules: vec![],
                rule_sets: vec![],
                pools: vec![],
                chains: vec![],
                tun_enabled: false,
                tun_stack: "mixed".into(),
                dns: DnsSettings::default(),
                outbound_mode: OutboundMode::Rule,
                route_final: "proxy".into(),
                auto_select: crate::domain::AutoSelectMode::Off,
                probe_url: "https://www.gstatic.com/generate_204".into(),
                find_process: true,
                tun_ipv6: false,
                block_quic: false,
                bypass_lan: false,
                tun_interface_name: None,
                sidecar: None,
                probe: None,
                tls_fragment_singbox: false,
                tls_fragment_xray: false,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("no nodes"));
    }

    #[test]
    fn outbound_mode_direct_final() {
        let nodes = vec![sample_ss()];
        let built = build_singbox_config(
            &nodes,
            &BuildOptions {
                node_subscriptions: std::collections::HashMap::new(),
                mixed_port: 2080,
                allow_lan: false,
                api_port: 19090,
                extra_inbounds: vec![],
                api_secret: "test".into(),
                current_node_id: None,
                log_level: "info".into(),
                rules: vec![],
                rule_sets: vec![],
                pools: vec![],
                chains: vec![],
                tun_enabled: false,
                tun_stack: "mixed".into(),
                dns: DnsSettings::default(),
                outbound_mode: OutboundMode::Direct,
                route_final: "proxy".into(),
                auto_select: crate::domain::AutoSelectMode::Off,
                probe_url: "https://www.gstatic.com/generate_204".into(),
                find_process: true,
                tun_ipv6: false,
                block_quic: false,
                bypass_lan: false,
                tun_interface_name: None,
                sidecar: None,
                probe: None,
                tls_fragment_singbox: false,
                tls_fragment_xray: false,
            },
        )
        .unwrap();
        assert_eq!(built.value["route"]["final"], "direct");
    }

    #[test]
    fn rule_mode_honors_route_final() {
        let nodes = vec![sample_ss()];
        for (rf, expect) in [("direct", "direct"), ("block", "block"), ("proxy", "proxy")] {
            let built = build_singbox_config(
                &nodes,
                &BuildOptions {
                    node_subscriptions: std::collections::HashMap::new(),
                    mixed_port: 2080,
                    allow_lan: false,
                    api_port: 19090,
                    extra_inbounds: vec![],
                    api_secret: "test".into(),
                    current_node_id: None,
                    log_level: "info".into(),
                    rules: vec![],
                    rule_sets: vec![],
                    pools: vec![],
                    chains: vec![],
                    tun_enabled: false,
                    tun_stack: "mixed".into(),
                    dns: DnsSettings::default(),
                    outbound_mode: OutboundMode::Rule,
                    route_final: rf.into(),
                    auto_select: crate::domain::AutoSelectMode::Off,
                    probe_url: "https://www.gstatic.com/generate_204".into(),
                    find_process: true,
                    tun_ipv6: false,
                    block_quic: false,
                    bypass_lan: false,
                    tun_interface_name: None,
                    sidecar: None,
                    probe: None,
                    tls_fragment_singbox: false,
                    tls_fragment_xray: false,
                },
            )
            .unwrap();
            assert_eq!(built.value["route"]["final"], expect, "rf={rf}");
        }
    }

    #[test]
    fn outbound_mode_global_skips_user_rules() {
        use crate::domain::{Rule, RuleTarget, RuleType};
        let nodes = vec![sample_ss()];
        let built = build_singbox_config(
            &nodes,
            &BuildOptions {
                node_subscriptions: std::collections::HashMap::new(),
                mixed_port: 2080,
                allow_lan: false,
                api_port: 19090,
                extra_inbounds: vec![],
                api_secret: "test".into(),
                current_node_id: None,
                log_level: "info".into(),
                rules: vec![Rule::new(
                    RuleType::DomainSuffix,
                    "example.com".into(),
                    RuleTarget::Direct,
                    10,
                )],
                rule_sets: vec![],
                pools: vec![],
                chains: vec![],
                tun_enabled: false,
                tun_stack: "mixed".into(),
                dns: DnsSettings::default(),
                outbound_mode: OutboundMode::Global,
                route_final: "proxy".into(),
                auto_select: crate::domain::AutoSelectMode::Off,
                probe_url: "https://www.gstatic.com/generate_204".into(),
                find_process: true,
                tun_ipv6: false,
                block_quic: false,
                bypass_lan: false,
                tun_interface_name: None,
                sidecar: None,
                probe: None,
                tls_fragment_singbox: false,
                tls_fragment_xray: false,
            },
        )
        .unwrap();
        assert_eq!(built.value["route"]["final"], "proxy");
        let rules = built.value["route"]["rules"].as_array().unwrap();
        // only sniff (+ maybe dns hijack from dns settings)
        assert!(!rules.iter().any(|r| r.get("domain_suffix").is_some()));
    }

    #[test]
    fn rule_pin_node_routes_to_node_tag() {
        use crate::domain::{Rule, RuleTarget, RuleType};
        let node = sample_ss();
        let tag = outbound_tag(&node);
        let mut rule = Rule::new(
            RuleType::DomainSuffix,
            "chatgpt.com".into(),
            RuleTarget::Node,
            10,
        );
        rule.node_id = Some(node.id.clone());
        rule.node_name = Some(node.name.clone());
        let built = build_singbox_config(
            &[node],
            &BuildOptions {
                node_subscriptions: std::collections::HashMap::new(),
                mixed_port: 2080,
                allow_lan: false,
                api_port: 19090,
                extra_inbounds: vec![],
                api_secret: "test".into(),
                current_node_id: None,
                log_level: "info".into(),
                rules: vec![rule],
                rule_sets: vec![],
                pools: vec![],
                chains: vec![],
                tun_enabled: false,
                tun_stack: "mixed".into(),
                dns: DnsSettings::default(),
                outbound_mode: OutboundMode::Rule,
                route_final: "proxy".into(),
                auto_select: crate::domain::AutoSelectMode::Off,
                probe_url: "https://www.gstatic.com/generate_204".into(),
                find_process: true,
                tun_ipv6: false,
                block_quic: false,
                bypass_lan: false,
                tun_interface_name: None,
                sidecar: None,
                probe: None,
                tls_fragment_singbox: false,
                tls_fragment_xray: false,
            },
        )
        .unwrap();
        let rules = built.value["route"]["rules"].as_array().unwrap();
        let pinned = rules
            .iter()
            .find(|r| r.get("domain_suffix").is_some())
            .expect("pin rule");
        assert_eq!(pinned["outbound"], tag);
    }

    #[test]
    fn rule_pin_stale_node_falls_back_to_proxy() {
        use crate::domain::{Rule, RuleTarget, RuleType};
        let node = sample_ss();
        let mut rule = Rule::new(
            RuleType::DomainSuffix,
            "openai.com".into(),
            RuleTarget::Node,
            10,
        );
        rule.node_id = Some("deadbeefdeadbeef".into());
        rule.node_name = Some("gone".into());
        let built = build_singbox_config(
            &[node],
            &BuildOptions {
                node_subscriptions: std::collections::HashMap::new(),
                mixed_port: 2080,
                allow_lan: false,
                api_port: 19090,
                extra_inbounds: vec![],
                api_secret: "test".into(),
                current_node_id: None,
                log_level: "info".into(),
                rules: vec![rule],
                rule_sets: vec![],
                pools: vec![],
                chains: vec![],
                tun_enabled: false,
                tun_stack: "mixed".into(),
                dns: DnsSettings::default(),
                outbound_mode: OutboundMode::Rule,
                route_final: "proxy".into(),
                auto_select: crate::domain::AutoSelectMode::Off,
                probe_url: "https://www.gstatic.com/generate_204".into(),
                find_process: true,
                tun_ipv6: false,
                block_quic: false,
                bypass_lan: false,
                tun_interface_name: None,
                sidecar: None,
                probe: None,
                tls_fragment_singbox: false,
                tls_fragment_xray: false,
            },
        )
        .unwrap();
        let rules = built.value["route"]["rules"].as_array().unwrap();
        let pinned = rules
            .iter()
            .find(|r| r.get("domain_suffix").is_some())
            .expect("stale pin rule");
        assert_eq!(pinned["outbound"], "proxy");
    }

    #[test]
    fn smart_rule_builds_filtered_selector() {
        use crate::domain::{Rule, RuleTarget, RuleType};
        let mut hk = sample_ss();
        hk.id = "aaaaaaaaaaaaaaaa".into();
        hk.name = "香港 01".into();
        let mut sg = sample_ss();
        sg.id = "bbbbbbbbbbbbbbbb".into();
        sg.name = "新加坡 01".into();
        let mut rule = Rule::new(
            RuleType::DomainSuffix,
            "chatgpt.com".into(),
            RuleTarget::Smart,
            10,
        );
        rule.smart_exclude = vec!["香港".into()];
        let built = build_singbox_config(
            &[hk, sg.clone()],
            &BuildOptions {
                node_subscriptions: std::collections::HashMap::new(),
                mixed_port: 2080,
                allow_lan: false,
                api_port: 19090,
                extra_inbounds: vec![],
                api_secret: "test".into(),
                current_node_id: None,
                log_level: "info".into(),
                rules: vec![rule.clone()],
                rule_sets: vec![],
                pools: vec![],
                chains: vec![],
                tun_enabled: false,
                tun_stack: "mixed".into(),
                dns: DnsSettings::default(),
                outbound_mode: OutboundMode::Rule,
                route_final: "proxy".into(),
                auto_select: crate::domain::AutoSelectMode::Off,
                probe_url: "https://www.gstatic.com/generate_204".into(),
                find_process: true,
                tun_ipv6: false,
                block_quic: false,
                bypass_lan: false,
                tun_interface_name: None,
                sidecar: None,
                probe: None,
                tls_fragment_singbox: false,
                tls_fragment_xray: false,
            },
        )
        .unwrap();
        let group = rule.smart_outbound_tag();
        let outs = built.value["outbounds"].as_array().unwrap();
        let sel = outs
            .iter()
            .find(|o| o.get("tag") == Some(&json!(group)))
            .expect("smart selector");
        let pool = sel["outbounds"].as_array().unwrap();
        assert_eq!(pool.len(), 1);
        assert_eq!(pool[0], json!(outbound_tag(&sg)));
        let rules = built.value["route"]["rules"].as_array().unwrap();
        let routed = rules
            .iter()
            .find(|r| r.get("domain_suffix").is_some())
            .expect("smart route");
        assert_eq!(routed["outbound"], group);
    }

    #[test]
    fn inline_rule_set_converts_domain_and_suffix_to_punycode_but_not_keyword() {
        let rules = vec![
            Rule::new(RuleType::Domain, "中文.com".into(), RuleTarget::Proxy, 0),
            Rule::new(
                RuleType::DomainSuffix,
                "中国.com".into(),
                RuleTarget::Proxy,
                1,
            ),
            Rule::new(RuleType::DomainKeyword, "中文".into(), RuleTarget::Proxy, 2),
        ];
        let headless = build_headless_rules(&rules).expect("non-empty headless body");
        let domain = headless
            .iter()
            .find(|r| r.get("domain").is_some())
            .expect("domain bucket");
        assert_eq!(domain["domain"], json!(["xn--fiq228c.com"]));
        let suffix = headless
            .iter()
            .find(|r| r.get("domain_suffix").is_some())
            .expect("domain_suffix bucket");
        assert_eq!(suffix["domain_suffix"], json!(["xn--fiqs8s.com"]));
        let keyword = headless
            .iter()
            .find(|r| r.get("domain_keyword").is_some())
            .expect("domain_keyword bucket");
        assert_eq!(keyword["domain_keyword"], json!(["中文"]));
    }

    #[test]
    fn legacy_route_rules_convert_domain_and_suffix_to_punycode_but_not_keyword() {
        let rules = vec![
            Rule::new(RuleType::Domain, "中文.com".into(), RuleTarget::Proxy, 0),
            Rule::new(RuleType::DomainKeyword, "中文".into(), RuleTarget::Proxy, 1),
        ];
        let out = build_route_rules(
            &rules,
            &[],
            &["direct".into()],
            &Default::default(),
            &Default::default(),
        );
        assert_eq!(out[0]["domain"], json!(["xn--fiq228c.com"]));
        assert_eq!(out[1]["domain_keyword"], json!(["中文"]));
    }

    // ---- Proxy Chain: pool selectors + detour chains ---------------------

    fn sample_node(id: &str, name: &str) -> ProxyNode {
        let mut n = sample_ss();
        n.id = id.into();
        n.name = name.into();
        n
    }

    #[test]
    fn explicit_pool_selector_lists_members_in_configured_order() {
        use crate::domain::{NodePool, PoolMode};
        let nodes = vec![sample_node("n1", "HK-1"), sample_node("n2", "HK-2")];
        let tags: Vec<String> = nodes.iter().map(outbound_tag).collect();
        let pool = NodePool::new(
            "手动池",
            PoolMode::Explicit {
                node_ids: vec!["n2".into(), "n1".into()],
            },
        );
        let selectors = build_pool_selectors(&[pool.clone()], &nodes, &tags);
        assert_eq!(selectors.len(), 1);
        // Explicit mode is a deliberate user-picked order — must not get
        // silently re-sorted by latency like Keyword mode does.
        assert_eq!(
            selectors[0]["outbounds"],
            json!([outbound_tag(&nodes[1]), outbound_tag(&nodes[0])])
        );
        assert_eq!(selectors[0]["tag"], pool.outbound_tag());
    }

    #[test]
    fn keyword_pool_selector_sorts_by_latency_like_smart_rules() {
        use crate::domain::{NodePool, PoolMode};
        let mut fast = sample_node("n1", "JP-fast");
        fast.latency_ms = Some(50);
        let mut slow = sample_node("n2", "JP-slow");
        slow.latency_ms = Some(500);
        let nodes = vec![slow.clone(), fast.clone()];
        let tags: Vec<String> = nodes.iter().map(outbound_tag).collect();
        let pool = NodePool::new(
            "日本",
            PoolMode::Keyword {
                include: vec!["JP".into()],
                exclude: vec![],
            },
        );
        let selectors = build_pool_selectors(&[pool], &nodes, &tags);
        assert_eq!(
            selectors[0]["outbounds"],
            json!([outbound_tag(&fast), outbound_tag(&slow)]),
            "lower latency must sort first, same as filter_pool_tags for Smart rules"
        );
        assert_eq!(selectors[0]["default"], json!(outbound_tag(&fast)));
    }

    #[test]
    fn pool_with_no_live_members_emits_no_selector() {
        // sing-box rejects a selector with an empty `outbounds` array — a
        // keyword pool matching nothing must vanish, not emit broken JSON.
        use crate::domain::{NodePool, PoolMode};
        let nodes = vec![sample_node("n1", "HK-1")];
        let tags: Vec<String> = nodes.iter().map(outbound_tag).collect();
        let pool = NodePool::new(
            "空池",
            PoolMode::Keyword {
                include: vec!["找不到".into()],
                exclude: vec![],
            },
        );
        assert!(build_pool_selectors(&[pool], &nodes, &tags).is_empty());
    }

    #[test]
    fn diag_inbound_selector_and_rule_emit_only_with_chains() {
        // The diagnostics egress (loopback mixed inbound + chain-diag
        // selector + priority inbound rule) is the rule-free way
        // `diagnose_chain` fetches a chosen chain's exit IP. It must exist
        // exactly when at least one chain resolves, and never leak to the
        // LAN.
        use crate::domain::{ChainHop, ProxyChain};
        let opts = |chains: Vec<ProxyChain>| BuildOptions {
            node_subscriptions: std::collections::HashMap::new(),
            mixed_port: 2080,
            allow_lan: false,
            api_port: 19090,
            extra_inbounds: vec![],
            api_secret: "test".into(),
            current_node_id: None,
            log_level: "info".into(),
            rules: vec![],
            rule_sets: vec![],
            pools: vec![],
            chains,
            tun_enabled: false,
            tun_stack: "mixed".into(),
            dns: DnsSettings::default(),
            outbound_mode: OutboundMode::Rule,
            route_final: "proxy".into(),
            auto_select: crate::domain::AutoSelectMode::Off,
            probe_url: "https://www.gstatic.com/generate_204".into(),
            find_process: true,
            tun_ipv6: false,
            block_quic: false,
            bypass_lan: false,
            tun_interface_name: None,
            sidecar: None,
            probe: None,
            tls_fragment_singbox: false,
            tls_fragment_xray: false,
        };
        let nodes = vec![sample_node("n1", "A"), sample_node("n2", "B")];
        let chain = ProxyChain::new(
            "诊断链",
            vec![
                ChainHop::Node {
                    node_id: "n1".into(),
                },
                ChainHop::Node {
                    node_id: "n2".into(),
                },
            ],
        );

        let with = build_singbox_config(&nodes, &opts(vec![chain])).unwrap();
        let diag_in = with.value["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == json!("diag-in"))
            .expect("diag inbound emitted");
        assert_eq!(diag_in["listen"], json!("127.0.0.1"), "loopback only");
        assert_eq!(diag_in["listen_port"], json!(26486));
        let selector = with.value["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == json!("chain-diag"))
            .expect("chain-diag selector");
        let members = selector["outbounds"].as_array().unwrap();
        assert!(members.len() >= 2, "chain exit tags + direct fallback");
        assert_eq!(members[members.len() - 1], json!("direct"));
        // Right after the sniff rule and ahead of every user rule.
        let first_rule = &with.value["route"]["rules"].as_array().unwrap()[1];
        assert_eq!(first_rule["inbound"], json!(["diag-in"]));
        assert_eq!(first_rule["outbound"], json!("chain-diag"));

        let without = build_singbox_config(&nodes, &opts(vec![])).unwrap();
        assert!(
            !without.value["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["tag"] == json!("diag-in")),
            "no chains -> no diag inbound"
        );
        assert!(
            !without.value["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["tag"] == json!("chain-diag")),
            "no chains -> no diag selector"
        );
    }

    #[test]
    fn probe_lane_gives_every_node_an_account_that_leaves_through_it() {
        // Latency tests go out through one account per node: the lane's
        // inbound carries them and a rule per account sends each out through
        // its own node, whatever the user's rules say. A node delegated to a
        // sidecar keeps its tag in the main config, so it gets one too.
        use crate::domain::{Rule, RuleTarget, RuleType};
        let nodes = vec![sample_node("n1", "A"), sample_node("n2", "B")];
        let mut opts = sidecar_opts(Some(SidecarPlan {
            ports: vec![crate::config::SidecarPort {
                node_id: "n2".into(),
                port: 20890,
                kind: crate::core::CoreKind::Xray,
            }],
        }));
        opts.rules = vec![Rule::new(
            RuleType::DomainSuffix,
            "example.com".into(),
            RuleTarget::Direct,
            10,
        )];
        opts.probe = Some(ProbeLane {
            port: 26499,
            secret: "lane-secret".into(),
        });
        let built = build_singbox_config(&nodes, &opts).unwrap();

        let lane = built.value["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|inbound| inbound["tag"] == json!(PROBE_INBOUND_TAG))
            .expect("probe inbound emitted");
        assert_eq!(lane["type"], json!("mixed"));
        assert_eq!(lane["listen"], json!("127.0.0.1"), "loopback only");
        assert_eq!(lane["listen_port"], json!(26499));
        let accounts = lane["users"].as_array().unwrap();
        let expected: Vec<Value> = nodes
            .iter()
            .map(|node| json!({ "username": outbound_tag(node), "password": "lane-secret" }))
            .collect();
        assert_eq!(
            accounts, &expected,
            "one account per node, the tag as username"
        );

        let rules = built.value["route"]["rules"].as_array().unwrap();
        let user_rule = rules
            .iter()
            .position(|rule| rule["domain_suffix"] == json!(["example.com"]))
            .expect("user rule");
        for node in &nodes {
            let tag = outbound_tag(node);
            let at = rules
                .iter()
                .position(|rule| {
                    rule["inbound"] == json!([PROBE_INBOUND_TAG])
                        && rule["auth_user"] == json!([tag])
                })
                .unwrap_or_else(|| panic!("no rule for account {tag}"));
            assert!(at > 0, "after the sniff rule");
            assert!(at < user_rule, "ahead of every user rule");
            assert_eq!(rules[at]["outbound"], json!(tag));
        }

        // Without the option there is no lane at all.
        let plain = build_singbox_config(&nodes, &sidecar_opts(None)).unwrap();
        let mentions_lane = |value: &Value| value["inbound"] == json!([PROBE_INBOUND_TAG]);
        assert!(plain.value["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|inbound| inbound["tag"] != json!(PROBE_INBOUND_TAG)));
        assert!(plain.value["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| !mentions_lane(rule)));
    }

    #[test]
    fn chain_routes_to_the_exit_and_each_hop_detours_to_the_previous() {
        // sing-box's `A.detour = B` means "A's server connection is dialed
        // through B, and A remains the exit". For a user-facing chain
        // hop[0] → hop[1] → hop[2] → internet that means: rules point at the
        // LAST hop (the exit the internet sees), and hop[i] carries
        // `detour: hop[i-1]`; hop[0] is dialed directly by the client. The
        // original implementation had this exactly backwards — [US → HK]
        // chains egressed from the US.
        use crate::domain::{ChainHop, ProxyChain};
        let nodes = vec![
            sample_node("n1", "Entry"),
            sample_node("n2", "Middle"),
            sample_node("n3", "Exit"),
        ];
        let tags: Vec<String> = nodes.iter().map(outbound_tag).collect();
        let chain = ProxyChain::new(
            "三跳链",
            vec![
                ChainHop::Node {
                    node_id: "n1".into(),
                },
                ChainHop::Node {
                    node_id: "n2".into(),
                },
                ChainHop::Node {
                    node_id: "n3".into(),
                },
            ],
        );
        let (outbounds, entry_tags) = build_chain_outbounds(&[chain.clone()], &[], &nodes, &tags);
        let entry_tag = entry_tags.get(&chain.id).cloned().expect("chain resolves");

        let by_tag = |t: &str| -> &Value {
            outbounds
                .iter()
                .find(|o| o["tag"] == json!(t))
                .unwrap_or_else(|| panic!("missing outbound {t}"))
        };
        // Route rules must point at the EXIT hop's chain-local tag — the
        // internet sees this node's IP.
        let hop2 = by_tag(&entry_tag);
        let hop2_detour = hop2["detour"]
            .as_str()
            .expect("exit hop detours")
            .to_string();
        let hop1 = by_tag(&hop2_detour);
        let hop1_detour = hop1["detour"]
            .as_str()
            .expect("middle hop detours")
            .to_string();
        let hop0 = by_tag(&hop1_detour);
        // The client-side entry dials out directly — no further detour.
        assert!(
            hop0.get("detour").is_none(),
            "the client-side entry must not detour anywhere — the client dials it directly"
        );
        // The detour chain must follow hop order: 2→1→0.
        assert_ne!(hop2_detour, hop1_detour);
    }

    #[test]
    fn chain_hop_outbounds_never_reuse_the_node_directly_selectable_tag() {
        // A node used inside a chain is often also directly selectable via
        // RuleTarget::Node elsewhere. If the chain clone reused
        // `outbound_tag(node)`, rewriting its `detour` would silently hijack
        // every other rule/pin that references the same node outside the
        // chain — the clone must live under its own chain-local tag.
        use crate::domain::{ChainHop, ProxyChain};
        let nodes = vec![sample_node("n1", "Shared"), sample_node("n2", "Exit")];
        let tags: Vec<String> = nodes.iter().map(outbound_tag).collect();
        let chain = ProxyChain::new(
            "共享节点链",
            vec![
                ChainHop::Node {
                    node_id: "n1".into(),
                },
                ChainHop::Node {
                    node_id: "n2".into(),
                },
            ],
        );
        let (outbounds, entry_tags) = build_chain_outbounds(&[chain.clone()], &[], &nodes, &tags);
        let entry_tag = entry_tags[&chain.id].clone();
        assert_ne!(
            entry_tag,
            outbound_tag(&nodes[0]),
            "chain hop clone must not collide with the node's directly-selectable tag"
        );
        // The plain node outbound (used when picked directly) is untouched —
        // no stray `detour` was smuggled onto it.
        let plain = outbounds
            .iter()
            .find(|o| o["tag"] == json!(outbound_tag(&nodes[0])));
        assert!(
            plain.is_none(),
            "build_chain_outbounds only mints chain-local clones, never the plain node outbound"
        );
    }

    #[test]
    fn chain_with_stale_hop_resolves_to_no_entry_tag() {
        // A node removed from a subscription after the chain was built must
        // not silently truncate the chain (which would leak traffic through
        // fewer hops than the user configured) — the whole chain goes dark
        // and callers fall back to the main proxy group instead.
        use crate::domain::{ChainHop, ProxyChain};
        let nodes = vec![sample_node("n1", "Entry")];
        let tags: Vec<String> = nodes.iter().map(outbound_tag).collect();
        let chain = ProxyChain::new(
            "断链",
            vec![
                ChainHop::Node {
                    node_id: "n1".into(),
                },
                ChainHop::Node {
                    node_id: "gone".into(),
                },
            ],
        );
        let (outbounds, entry_tags) = build_chain_outbounds(&[chain.clone()], &[], &nodes, &tags);
        assert!(outbounds.is_empty(), "a broken chain must emit nothing");
        assert!(
            !entry_tags.contains_key(&chain.id),
            "a broken chain must not resolve to a partial/misleading entry tag"
        );
    }

    #[test]
    fn chain_with_leading_pool_reuses_the_shared_selector_as_client_entry() {
        // A pool at hop[0] is the client-side entry — the client dials the
        // selected member directly, so the shared pool selector works as-is
        // and the exit node clone detours into it. No expansion needed.
        use crate::domain::{ChainHop, NodePool, PoolMode, ProxyChain};
        let nodes = vec![sample_node("n1", "PoolMember"), sample_node("n2", "Exit")];
        let tags: Vec<String> = nodes.iter().map(outbound_tag).collect();
        let pool = NodePool::new(
            "落地池",
            PoolMode::Explicit {
                node_ids: vec!["n1".into()],
            },
        );
        let chain = ProxyChain::new(
            "过池链",
            vec![
                ChainHop::Pool {
                    pool_id: pool.id.clone(),
                },
                ChainHop::Node {
                    node_id: "n2".into(),
                },
            ],
        );
        let (chain_outbounds, entry_tags) =
            build_chain_outbounds(&[chain.clone()], &[pool.clone()], &nodes, &tags);
        let entry = entry_tags[&chain.id].clone();
        assert_ne!(
            entry,
            pool.outbound_tag(),
            "route points at the exit node clone, not the entry pool selector"
        );

        let exit_ob = chain_outbounds
            .iter()
            .find(|o| o["tag"] == json!(entry))
            .expect("exit clone emitted");
        assert_eq!(
            exit_ob["detour"],
            json!(pool.outbound_tag()),
            "exit clone dials through the (client-side) pool selector"
        );
        assert!(
            chain_outbounds
                .iter()
                .all(|o| o["type"] != json!("selector")),
            "a hop[0] pool needs no chain-local selector"
        );
    }

    #[test]
    fn chain_with_trailing_pool_expands_members_into_detour_clones() {
        // A pool at i ≥ 1 is dialed through hop[i-1] — the shared selector's
        // detour-less members can't express that, so the chain expands the
        // pool into per-member clones (each detouring into the previous
        // hop) under a chain-local selector, and rules route to that
        // selector (its selected member is the exit).
        use crate::domain::{ChainHop, NodePool, PoolMode, ProxyChain};
        let nodes = vec![sample_node("n1", "Entry"), sample_node("n2", "PoolMember")];
        let tags: Vec<String> = nodes.iter().map(outbound_tag).collect();
        let pool = NodePool::new(
            "出口池",
            PoolMode::Explicit {
                node_ids: vec!["n2".into()],
            },
        );
        let chain = ProxyChain::new(
            "入口过池",
            vec![
                ChainHop::Node {
                    node_id: "n1".into(),
                },
                ChainHop::Pool {
                    pool_id: pool.id.clone(),
                },
            ],
        );
        let (chain_outbounds, entry_tags) =
            build_chain_outbounds(&[chain.clone()], &[pool.clone()], &nodes, &tags);
        let entry = entry_tags[&chain.id].clone();
        assert_ne!(
            entry,
            pool.outbound_tag(),
            "exit pool gets a chain-local selector"
        );

        let selector = chain_outbounds
            .iter()
            .find(|o| o["tag"] == json!(entry))
            .expect("chain-local pool selector emitted");
        assert_eq!(selector["type"], json!("selector"));
        let members = selector["outbounds"].as_array().unwrap();
        assert_eq!(members.len(), 1, "one clone per pool member");

        // The member clone detours into the entry hop, and is itself a
        // clone — the member's directly-selectable tag stays untouched.
        let member_tag = members[0].as_str().unwrap().to_string();
        assert_ne!(member_tag, outbound_tag(&nodes[1]));
        let member_ob = chain_outbounds
            .iter()
            .find(|o| o["tag"] == json!(member_tag))
            .expect("member clone emitted");
        let entry_tag_ref = member_ob["detour"]
            .as_str()
            .expect("member clone detours")
            .to_string();
        assert_ne!(
            entry_tag_ref,
            outbound_tag(&nodes[0]),
            "entry hop is a chain-local clone"
        );

        let entry_ob = chain_outbounds
            .iter()
            .find(|o| o["tag"] == json!(entry_tag_ref))
            .expect("entry hop emitted");
        assert_eq!(
            entry_ob.get("detour"),
            None,
            "the client-side entry dials out directly"
        );

        // sing-box requires detour targets to be defined before their
        // referrers — the entry clone must precede the member clone.
        let entry_pos = chain_outbounds
            .iter()
            .position(|o| o["tag"] == json!(entry_tag_ref))
            .unwrap();
        let member_pos = chain_outbounds
            .iter()
            .position(|o| o["tag"] == json!(member_tag))
            .unwrap();
        assert!(entry_pos < member_pos, "detour target precedes referrer");
    }

    #[test]
    fn rule_with_chain_target_resolves_to_chain_entry_tag() {
        use crate::domain::{ChainHop, ProxyChain};
        let nodes = vec![sample_node("n1", "A"), sample_node("n2", "B")];
        let tags: Vec<String> = nodes.iter().map(outbound_tag).collect();
        let chain = ProxyChain::new(
            "规则链",
            vec![
                ChainHop::Node {
                    node_id: "n1".into(),
                },
                ChainHop::Node {
                    node_id: "n2".into(),
                },
            ],
        );
        let (_, entry_tags) = build_chain_outbounds(&[chain.clone()], &[], &nodes, &tags);
        let mut rule = Rule::new(RuleType::Domain, "example.com".into(), RuleTarget::Chain, 0);
        rule.chain_id = Some(chain.id.clone());
        let resolved = resolve_rule_outbound(
            &rule,
            &nodes,
            &tags,
            &entry_tags,
            &std::collections::HashMap::new(),
        );
        assert_eq!(resolved, entry_tags[&chain.id]);
    }

    #[test]
    fn rule_with_dangling_chain_id_falls_back_to_proxy() {
        // Chain deleted after the rule was saved — same stale-pin contract
        // as RuleTarget::Node with a removed node_id.
        let nodes = vec![sample_node("n1", "A")];
        let tags: Vec<String> = nodes.iter().map(outbound_tag).collect();
        let mut rule = Rule::new(RuleType::Domain, "example.com".into(), RuleTarget::Chain, 0);
        rule.chain_id = Some("chain-does-not-exist".into());
        let resolved = resolve_rule_outbound(
            &rule,
            &nodes,
            &tags,
            &Default::default(),
            &std::collections::HashMap::new(),
        );
        assert_eq!(resolved, "proxy");
    }

    // ---- Xray sidecar delegation -----------------------------------------

    fn sidecar_opts(plan: Option<SidecarPlan>) -> BuildOptions {
        BuildOptions {
            node_subscriptions: std::collections::HashMap::new(),
            mixed_port: 2080,
            allow_lan: false,
            api_port: 19090,
            extra_inbounds: vec![],
            api_secret: "test".into(),
            current_node_id: None,
            log_level: "info".into(),
            rules: vec![],
            rule_sets: vec![],
            pools: vec![],
            chains: vec![],
            tun_enabled: false,
            tun_stack: "mixed".into(),
            dns: DnsSettings::default(),
            outbound_mode: OutboundMode::Rule,
            route_final: "proxy".into(),
            auto_select: crate::domain::AutoSelectMode::Off,
            probe_url: "https://www.gstatic.com/generate_204".into(),
            find_process: true,
            tun_ipv6: false,
            block_quic: false,
            bypass_lan: false,
            tun_interface_name: None,
            sidecar: plan,
            probe: None,
            tls_fragment_singbox: false,
            tls_fragment_xray: false,
        }
    }

    #[test]
    fn sidecar_delegated_node_becomes_socks_outbound_with_same_tag() {
        let native = sample_node("n2", "HK-native");
        let delegated = sample_node("n1", "HK-xray");
        let nodes = vec![native, delegated];
        let plan = SidecarPlan {
            ports: vec![crate::config::SidecarPort {
                node_id: "n1".into(),
                port: 20890,
                kind: crate::core::CoreKind::Xray,
            }],
        };
        let built = build_singbox_config(&nodes, &sidecar_opts(Some(plan))).unwrap();
        let tag = outbound_tag(&nodes[1]);
        let outbounds = built.value["outbounds"].as_array().unwrap();

        // Delegated node: plain socks outbound pointing at its sidecar port.
        let out = outbounds
            .iter()
            .find(|o| o["tag"] == json!(tag))
            .expect("delegated tag present");
        assert_eq!(out["type"], "socks");
        assert_eq!(out["server"], "127.0.0.1");
        assert_eq!(out["server_port"], 20890);

        // Native node untouched.
        let native_tag = outbound_tag(&nodes[0]);
        let native_out = outbounds
            .iter()
            .find(|o| o["tag"] == json!(native_tag))
            .unwrap();
        assert_eq!(native_out["type"], "shadowsocks");

        // Selector keeps both tags — hot switching keeps working.
        let selector = outbounds
            .iter()
            .find(|o| o["tag"] == json!("proxy"))
            .unwrap();
        let members = selector["outbounds"].as_array().unwrap();
        assert!(members.contains(&json!(tag)));
        assert!(members.contains(&json!(native_tag)));
        assert_eq!(built.selected_tag, native_tag, "first node stays selected");
    }

    #[test]
    fn sidecar_plan_none_keeps_everything_native() {
        let nodes = vec![sample_node("n1", "A")];
        let built = build_singbox_config(&nodes, &sidecar_opts(None)).unwrap();
        let tag = outbound_tag(&nodes[0]);
        let out = built.value["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == json!(tag))
            .unwrap();
        assert_eq!(out["type"], "shadowsocks");
    }

    #[test]
    fn tun_sidecar_emits_loop_guard_rules() {
        let mut ip_node = sample_node("n1", "HK-xray");
        ip_node.server = "203.0.113.7".into();
        let domain_node = sample_node("n2", "HK-mihomo");
        let nodes = vec![ip_node, domain_node];
        let plan = SidecarPlan {
            ports: vec![
                crate::config::SidecarPort {
                    node_id: "n1".into(),
                    port: 20890,
                    kind: crate::core::CoreKind::Xray,
                },
                crate::config::SidecarPort {
                    node_id: "n2".into(),
                    port: 20891,
                    kind: crate::core::CoreKind::Mihomo,
                },
            ],
        };
        let mut opts = sidecar_opts(Some(plan));
        opts.tun_enabled = true;
        let built = build_singbox_config(&nodes, &opts).unwrap();
        let rules = built.value["route"]["rules"].as_array().unwrap();

        // Process rule: every sidecar kind in the plan, both platform name
        // variants, egress direct.
        let process_rule = rules
            .iter()
            .find(|r| r.get("process_name").is_some())
            .expect("process_name loop-guard rule present");
        assert_eq!(process_rule["outbound"], "direct");
        let names = process_rule["process_name"].as_array().unwrap();
        for expected in ["xray", "xray.exe", "mihomo", "mihomo.exe"] {
            assert!(names.contains(&json!(expected)), "missing {expected}");
        }

        // The guard must win over hijack-dns / block-quic / user rules, or
        // the sidecar's own DNS + QUIC egress still loops / gets swallowed.
        let process_idx = rules
            .iter()
            .position(|r| r.get("process_name").is_some())
            .unwrap();
        let hijack_idx = rules
            .iter()
            .position(|r| r["action"] == json!("hijack-dns"))
            .expect("hijack-dns rule present under TUN");
        assert!(process_idx < hijack_idx);

        // IP-literal server fallback covers delegated nodes with static
        // IPs; domain-based servers rely on the process rule alone.
        let ip_rule = rules
            .iter()
            .find(|r| r.get("ip_cidr").is_some())
            .expect("ip_cidr fallback rule present");
        assert_eq!(ip_rule["ip_cidr"], json!(["203.0.113.7/32"]));
        assert_eq!(ip_rule["outbound"], "direct");
    }

    #[test]
    fn sidecar_loop_guard_requires_tun() {
        // Same delegation plan but TUN off: no guard rules — under
        // system-proxy mode the sidecar's own egress never transits
        // sing-box, and a process rule would be inert anyway.
        let nodes = vec![sample_node("n1", "HK-xray")];
        let plan = SidecarPlan {
            ports: vec![crate::config::SidecarPort {
                node_id: "n1".into(),
                port: 20890,
                kind: crate::core::CoreKind::Xray,
            }],
        };
        let built = build_singbox_config(&nodes, &sidecar_opts(Some(plan))).unwrap();
        let rules = built.value["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().all(|r| r.get("process_name").is_none()));
        assert!(rules.iter().all(|r| r.get("ip_cidr").is_none()));
    }

    #[test]
    fn tun_without_sidecar_has_no_loop_guard() {
        let nodes = vec![sample_node("n1", "A")];
        let mut opts = sidecar_opts(None);
        opts.tun_enabled = true;
        let built = build_singbox_config(&nodes, &opts).unwrap();
        let rules = built.value["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().all(|r| r.get("process_name").is_none()));
        assert!(rules.iter().all(|r| r.get("ip_cidr").is_none()));
    }

    #[test]
    fn xhttp_node_never_generates_a_native_singbox_outbound() {
        // sing-box has no xhttp transport: the node must be rejected with the
        // delegation hint, never silently downgraded to another transport.
        let mut n = sample_node("n1", "A");
        n.transport = Some(Transport::Xhttp {
            path: Some("/x".into()),
            host: None,
            mode: None,
            extra: None,
        });
        let err = build_singbox_config(&[n], &sidecar_opts(None)).unwrap_err();
        assert!(err.to_string().contains("xhttp"), "got: {err}");
    }

    fn sample_masque(id: &str) -> ProxyNode {
        let mut n = sample_node(id, "MQ");
        n.protocol = Protocol::Masque;
        n.tls = Some(TlsConfig {
            enabled: true,
            ..Default::default()
        });
        n.config = ProtocolConfig::Masque {
            private_key: "priv".into(),
            public_key: "pub".into(),
            ip: None,
            ipv6: None,
            mtu: None,
            network: None,
            congestion_controller: None,
        };
        n
    }

    #[test]
    fn masque_node_never_generates_a_native_singbox_outbound() {
        // Same contract as xhttp: sing-box has no masque outbound at all —
        // reject with the mihomo delegation hint, never a silent fallback.
        let err = build_singbox_config(&[sample_masque("m1")], &sidecar_opts(None)).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("masque"), "got: {msg}");
        assert!(msg.contains("mihomo"), "delegation hint: {msg}");
    }

    #[test]
    fn masque_node_delegates_to_mihomo_sidecar_port() {
        // Pinned to the mihomo sidecar, the same node becomes a plain socks
        // outbound at its delegated port — tag preserved, everything else
        // (selectors, rule pins, hot-switch) keeps working.
        let plan = SidecarPlan {
            ports: vec![crate::config::SidecarPort {
                node_id: "m1".into(),
                port: 20890,
                kind: crate::core::CoreKind::Mihomo,
            }],
        };
        let built = build_singbox_config(
            &[sample_node("n1", "A"), sample_masque("m1")],
            &sidecar_opts(Some(plan)),
        )
        .unwrap();
        let tag = "node-m1";
        let out = built.value["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == json!(tag))
            .expect("delegated masque tag present");
        assert_eq!(out["type"], "socks");
        assert_eq!(out["server"], "127.0.0.1");
        assert_eq!(out["server_port"], 20890);
    }

    fn sample_hysteria2(obfs: Option<&str>, obfs_password: Option<&str>) -> ProxyNode {
        ProxyNode {
            id: "0011223344556677".into(),
            name: "HY2".into(),
            protocol: Protocol::Hysteria2,
            server: "hy2.example.com".into(),
            port: 52056,
            tls: None,
            transport: None,
            udp: Some(true),
            config: ProtocolConfig::Hysteria2 {
                password: "pw".into(),
                up_mbps: None,
                down_mbps: None,
                obfs: obfs.map(String::from),
                obfs_password: obfs_password.map(String::from),
            },
            source: Some("hysteria2".into()),
            raw: None,
            latency_ms: None,
            latency_at: None,
            server_dns: None,
        }
    }

    fn sample_vless(flow: Option<&str>) -> ProxyNode {
        ProxyNode {
            id: "8899aabbccddeeff".into(),
            name: "VL".into(),
            protocol: Protocol::Vless,
            server: "vl.example.com".into(),
            port: 443,
            tls: None,
            transport: None,
            udp: Some(true),
            config: ProtocolConfig::Vless {
                uuid: "uuid".into(),
                flow: flow.map(String::from),
                packet_encoding: "xudp".into(),
            },
            source: Some("vless".into()),
            raw: None,
            latency_ms: None,
            latency_at: None,
            server_dns: None,
        }
    }

    #[test]
    fn hysteria2_obfs_without_password_is_dropped() {
        // Malformed subscription links sometimes carry obfs=salamander with
        // a truncated/missing obfs-password param. sing-box fatals at
        // startup ("missing obfs password") if obfs.type is set without
        // obfs.password, so the whole obfs field must be omitted instead.
        let (_, outbound, _) =
            node_to_outbound(&sample_hysteria2(Some("salamander"), None)).unwrap();
        assert!(
            outbound.get("obfs").is_none(),
            "expected no obfs field, got: {outbound}"
        );
    }

    #[test]
    fn hysteria2_obfs_with_password_is_kept() {
        let (_, outbound, _) =
            node_to_outbound(&sample_hysteria2(Some("salamander"), Some("secret"))).unwrap();
        assert_eq!(outbound["obfs"]["type"], "salamander");
        assert_eq!(outbound["obfs"]["password"], "secret");
    }

    #[test]
    fn vless_non_standard_flow_is_dropped() {
        // "xtls-rprx-vision-udp443" is an Xray-core-only flow value; sing-box
        // rejects it, so it must not be forwarded verbatim.
        let (_, outbound, _) =
            node_to_outbound(&sample_vless(Some("xtls-rprx-vision-udp443"))).unwrap();
        assert!(
            outbound.get("flow").is_none(),
            "expected no flow field, got: {outbound}"
        );
    }

    #[test]
    fn vless_standard_flow_is_kept() {
        let (_, outbound, _) = node_to_outbound(&sample_vless(Some("xtls-rprx-vision"))).unwrap();
        assert_eq!(outbound["flow"], "xtls-rprx-vision");
    }
    fn base_build_options() -> BuildOptions {
        BuildOptions {
            node_subscriptions: std::collections::HashMap::new(),
            mixed_port: 2080,
            allow_lan: false,
            api_port: 19090,
            extra_inbounds: vec![],
            api_secret: "test".into(),
            current_node_id: None,
            log_level: "info".into(),
            rules: vec![],
            rule_sets: vec![],
            pools: vec![],
            chains: vec![],
            tun_enabled: false,
            tun_stack: "mixed".into(),
            dns: DnsSettings::default(),
            outbound_mode: OutboundMode::Rule,
            route_final: "proxy".into(),
            auto_select: crate::domain::AutoSelectMode::Off,
            probe_url: String::new(),
            find_process: true,
            tun_ipv6: false,
            block_quic: false,
            bypass_lan: false,
            tun_interface_name: None,
            sidecar: None,
            probe: None,
            tls_fragment_singbox: false,
            tls_fragment_xray: false,
        }
    }

    #[test]
    fn tls_fragment_marks_only_tls_bearing_outbounds() {
        let mut tls_node = sample_vless(None);
        tls_node.tls = Some(TlsConfig {
            enabled: true,
            server_name: Some("vl.example.com".into()),
            insecure: None,
            alpn: None,
            utls_fingerprint: None,
            reality_public_key: None,
            reality_short_id: None,
        });
        let plain_node = sample_ss();
        let nodes = vec![tls_node, plain_node];

        // Off (default): no fragment key anywhere.
        let built = build_singbox_config(&nodes, &base_build_options()).expect("build");
        for ob in built.value["outbounds"].as_array().unwrap() {
            assert!(ob
                .get("tls")
                .map(|t| t.get("fragment").is_none())
                .unwrap_or(true));
        }

        // On: only the TLS-bearing outbound carries tls.fragment.
        let opts = {
            let mut o = base_build_options();
            o.tls_fragment_singbox = true;
            o
        };
        let built = build_singbox_config(&nodes, &opts).expect("build");
        let mut marked = 0;
        for ob in built.value["outbounds"].as_array().unwrap() {
            if ob
                .get("tls")
                .map(|t| t.get("fragment") == Some(&serde_json::json!(true)))
                .unwrap_or(false)
            {
                marked += 1;
                assert_eq!(
                    ob["tls"]["enabled"], true,
                    "only tls-enabled outbounds are marked"
                );
            }
        }
        assert_eq!(marked, 1, "exactly one TLS-bearing node outbound");
    }
    /// Live validation against a real sing-box binary (`check -c`): proves
    /// the `tls.fragment` dial option we emit is accepted by the actual
    /// core (verified against v1.13.18). Ignored by default — requires the
    /// dev-tree bundled binary (run `scripts/fetch-bundled-core-*` first):
    /// `cargo test --lib config::builder::tests::live_tls_fragment_config_validates -- --ignored`
    #[test]
    #[ignore = "needs the bundled dev sing-box binary"]
    fn live_tls_fragment_config_validates() {
        let bin = crate::core::find_bundled_core(None, crate::core::CoreKind::SingBox)
            .expect("bundled sing-box binary — run the fetch-bundled-core script");
        let mut node = sample_vless(None);
        node.server = "127.0.0.1".into();
        node.tls = Some(TlsConfig {
            enabled: true,
            server_name: Some("www.example.com".into()),
            insecure: None,
            alpn: None,
            utls_fingerprint: Some("chrome".into()),
            reality_public_key: None,
            reality_short_id: None,
        });
        let opts = BuildOptions {
            node_subscriptions: std::collections::HashMap::new(),
            tls_fragment_singbox: true,
            ..base_build_options()
        };
        let built = build_singbox_config(&[node], &opts).expect("build");
        assert!(built.value.to_string().contains("\"fragment\":true"));
        let dir = std::env::temp_dir().join(format!("satelite-frag-live-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("active.json");
        std::fs::write(&path, built.value.to_string()).unwrap();
        let output = std::process::Command::new(&bin)
            .args(["check", "-c"])
            .arg(&path)
            .output()
            .expect("spawn sing-box");
        assert!(
            output.status.success(),
            "sing-box check failed:
{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Live validation against a real sing-box binary (`check -c`): both
    /// subscription-pool shapes — a whole-set pool and a per-rule pool inside
    /// a Mixed set — must emit selectors and route references the actual core
    /// accepts. Ignored by default — requires the dev-tree bundled binary:
    /// `cargo test --lib config::builder::tests::live_subscription_pool_config_validates -- --ignored`
    #[test]
    #[ignore = "needs the bundled dev sing-box binary"]
    fn live_subscription_pool_config_validates() {
        let bin = crate::core::find_bundled_core(None, crate::core::CoreKind::SingBox)
            .expect("bundled sing-box binary — run the fetch-bundled-core script");
        let (mut nodes, _, subs) = subscription_fixture();
        for node in nodes.iter_mut() {
            node.server = "127.0.0.1".into();
        }
        let mut per_rule = Rule::new(
            RuleType::DomainSuffix,
            "tv.com".into(),
            RuleTarget::Subscription,
            10,
        );
        per_rule.subscription_id = Some("sub-b".into());
        per_rule.id = Rule::compute_id(
            RuleType::DomainSuffix,
            "tv.com",
            RuleTarget::Subscription,
            None,
            &[],
            &[],
            None,
            Some("sub-b"),
        );
        let mut mixed = RuleSet::new_user("混合", vec![per_rule.clone()]);
        mixed.strategy = RuleSetStrategy::Smart;
        // The whole-set pool is keyword-narrowed (compound subscription +
        // whitelist).
        let mut set = subscription_set("机场 A", &["a.com", "b.com"]);
        set.smart_include = keywords(&["A-"]);
        let whole_set_group = set.smart_set_outbound_tag();
        let opts = BuildOptions {
            node_subscriptions: subs,
            rule_sets: vec![set, mixed],
            ..base_build_options()
        };
        let built = build_singbox_config(&nodes, &opts).expect("build");
        let outbounds: Vec<&str> = outbounds_of(&built)
            .iter()
            .filter_map(|o| o["tag"].as_str())
            .collect();
        assert!(outbounds.contains(&whole_set_group.as_str()));
        assert!(outbounds.contains(&per_rule.smart_outbound_tag().as_str()));

        let dir =
            std::env::temp_dir().join(format!("satelite-subpool-live-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("active.json");
        std::fs::write(&path, built.value.to_string()).unwrap();
        let output = std::process::Command::new(&bin)
            .args(["check", "-c"])
            .arg(&path)
            .output()
            .expect("spawn sing-box");
        assert!(
            output.status.success(),
            "sing-box check failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn private_node(id: &str, server: &str) -> ProxyNode {
        let mut node = sample_node(id, "Private");
        node.server = server.into();
        node
    }

    fn outbounds_of(built: &BuiltConfig) -> &Vec<Value> {
        built.value["outbounds"].as_array().unwrap()
    }

    fn dns_servers_of(built: &BuiltConfig) -> &Vec<Value> {
        built.value["dns"]["servers"].as_array().unwrap()
    }

    fn find_outbound<'a>(built: &'a BuiltConfig, tag: &str) -> &'a Value {
        outbounds_of(built)
            .iter()
            .find(|o| o["tag"] == json!(tag))
            .unwrap_or_else(|| panic!("outbound {tag} emitted"))
    }

    // A private-domain airport declares its own resolvers for node servers
    // (`dns.proxy-server-nameserver(-policy)`). sing-box has no equivalent
    // of mihomo's proxy-server-nameserver, so a hinted outbound carries
    // `domain_resolver` → a dedicated DNS server. Without it the hostname is
    // looked up through the default resolver and every node dies with
    // NXDOMAIN — the "all latency tests time out" report.
    #[test]
    fn hinted_node_resolves_its_server_through_a_dedicated_dns_server() {
        use crate::domain::ServerDns;
        let mut hinted = private_node("n1", "edge.node");
        hinted.server_dns = ServerDns::new(
            vec![
                "https://pb-dns.example.com:8443/dns-query/t0ken#DIRECT".into(),
                "tcp://192.0.2.10:39321".into(),
            ],
            None,
        );
        let plain = private_node("n2", "public.example.com");
        let hinted_tag = outbound_tag(&hinted);
        let plain_tag = outbound_tag(&plain);
        let baseline =
            build_singbox_config(std::slice::from_ref(&plain), &base_build_options()).unwrap();
        let built = build_singbox_config(&[hinted, plain], &base_build_options()).unwrap();

        let resolver = find_outbound(&built, &hinted_tag)["domain_resolver"]
            .as_str()
            .expect("hinted outbound carries domain_resolver")
            .to_string();
        assert!(resolver.starts_with("dns-node-"));
        assert!(
            find_outbound(&built, &plain_tag)
                .get("domain_resolver")
                .is_none(),
            "a node without a hint keeps the app's default resolver"
        );

        // Exactly one server was added — for the resolver the outbound
        // points at. The IP-literal one wins the single slot (no bootstrap
        // hostname to poison); the unreferenced DoH hostname is not emitted.
        let added: Vec<&Value> = dns_servers_of(&built)
            .iter()
            .filter(|server| {
                server["tag"]
                    .as_str()
                    .is_some_and(|tag| tag.starts_with("dns-node-"))
            })
            .collect();
        assert_eq!(
            dns_servers_of(&built).len(),
            dns_servers_of(&baseline).len() + 1
        );
        assert_eq!(added.len(), 1);
        assert_eq!(
            added[0],
            &json!({
                "type": "tcp",
                "tag": resolver,
                "server": "192.0.2.10",
                "server_port": 39321,
            })
        );
        // An absent detour is already a direct dial; sing-box refuses an
        // explicit `detour: direct` at start (v1.14.0).
        assert!(added[0].get("detour").is_none());
    }

    #[test]
    fn nodes_sharing_a_resolver_share_one_dns_server() {
        use crate::domain::ServerDns;
        let hint = || {
            ServerDns::new(
                vec![
                    "https://pb-dns.example.com:8443/dns-query/t0ken".into(),
                    "tcp://192.0.2.10:39321".into(),
                ],
                None,
            )
        };
        let mut a = private_node("n1", "a.edge.node");
        a.server_dns = hint();
        let mut b = private_node("n2", "b.edge.node");
        b.server_dns = hint();
        let nodes = vec![a, b];
        let built = build_singbox_config(&nodes, &base_build_options()).unwrap();
        let resolvers: Vec<&Value> = nodes
            .iter()
            .map(|node| &find_outbound(&built, &outbound_tag(node))["domain_resolver"])
            .collect();
        assert_eq!(resolvers[0], resolvers[1]);
        assert_eq!(
            dns_servers_of(&built)
                .iter()
                .filter(|server| server["tag"] == *resolvers[0])
                .count(),
            1
        );
    }

    // Chain hops are clones of a node's outbound; they dial the same server,
    // so the clone must resolve it the same way.
    #[test]
    fn chain_hop_clone_inherits_the_server_resolver() {
        use crate::domain::{ChainHop, ProxyChain, ServerDns};
        let mut entry = private_node("n1", "edge.node");
        entry.server_dns = ServerDns::new(vec!["tcp://192.0.2.10:39321".into()], None);
        let exit = sample_node("n2", "Exit");
        let chain = ProxyChain::new(
            "私有链",
            vec![
                ChainHop::Node {
                    node_id: "n1".into(),
                },
                ChainHop::Node {
                    node_id: "n2".into(),
                },
            ],
        );
        let built = build_singbox_config(
            &[entry, exit],
            &BuildOptions {
                node_subscriptions: std::collections::HashMap::new(),
                chains: vec![chain],
                ..base_build_options()
            },
        )
        .unwrap();
        let dialers: Vec<&Value> = outbounds_of(&built)
            .iter()
            .filter(|outbound| outbound["server"] == "edge.node")
            .collect();
        assert_eq!(
            dialers.len(),
            2,
            "the node's own outbound + its chain-hop clone"
        );
        for dialer in &dialers {
            assert!(
                dialer["domain_resolver"]
                    .as_str()
                    .is_some_and(|tag| tag.starts_with("dns-node-")),
                "every outbound dialing the private server resolves through its resolver"
            );
        }
        assert_eq!(dialers[0]["domain_resolver"], dialers[1]["domain_resolver"]);
    }

    // A sidecar-delegated node is a loopback socks outbound in the main
    // config — nothing to resolve here. The sidecar config carries the hint.
    #[test]
    fn sidecar_delegated_hinted_node_adds_nothing_to_the_main_config() {
        use crate::domain::ServerDns;
        let mut node = private_node("n1", "edge.node");
        node.server_dns = ServerDns::new(vec!["tcp://192.0.2.10:39321".into()], None);
        let tag = outbound_tag(&node);
        let plan = SidecarPlan {
            ports: vec![SidecarPort {
                node_id: "n1".into(),
                port: 21001,
                kind: crate::core::CoreKind::Mihomo,
            }],
        };
        let built = build_singbox_config(&[node], &sidecar_opts(Some(plan))).unwrap();
        let outbound = find_outbound(&built, &tag);
        assert_eq!(outbound["type"], json!("socks"));
        assert_eq!(outbound["server"], json!("127.0.0.1"));
        assert!(outbound.get("domain_resolver").is_none());
        assert!(dns_servers_of(&built).iter().all(|server| server["tag"]
            .as_str()
            .is_none_or(|tag| !tag.starts_with("dns-node-"))));
    }

    // `hosts` rows pin a node server outright: a static answer in the hosts
    // layer, no resolver and no `domain_resolver`.
    #[test]
    fn pinned_server_address_joins_the_hosts_layer() {
        use crate::domain::ServerDns;
        let mut node = private_node("n1", "Edge.Node");
        node.server_dns = ServerDns::new(
            vec!["tcp://192.0.2.10:39321".into()],
            Some("192.0.2.11".into()),
        );
        let tag = outbound_tag(&node);

        // No user hosts → the hosts server + rule are created.
        let built = build_singbox_config(&[node.clone()], &base_build_options()).unwrap();
        assert!(find_outbound(&built, &tag).get("domain_resolver").is_none());
        let servers = dns_servers_of(&built);
        assert!(
            servers.iter().all(|server| server["tag"]
                .as_str()
                .is_none_or(|tag| !tag.starts_with("dns-node-"))),
            "a pinned address needs no resolver"
        );
        let hosts = servers
            .iter()
            .find(|server| server["type"] == "hosts")
            .expect("hosts server");
        assert_eq!(hosts["predefined"]["edge.node"], json!(["192.0.2.11"]));
        let rules = built.value["dns"]["rules"].as_array().unwrap();
        assert_eq!(
            rules[0]["server"],
            json!(hosts["tag"]),
            "hosts answers come first"
        );
        assert!(rules[0]["domain"]
            .as_array()
            .unwrap()
            .contains(&json!("edge.node")));

        // With user hosts the row joins the existing layer, and the user's
        // own row for the same name wins.
        let mut opts = base_build_options();
        opts.dns.hosts = crate::domain::HostsConfig {
            enabled: true,
            include_system: false,
            entries: vec![
                crate::domain::HostsEntry {
                    id: "h1".into(),
                    enabled: true,
                    domain: "edge.node".into(),
                    addr: "10.0.0.8".into(),
                },
                crate::domain::HostsEntry {
                    id: "h2".into(),
                    enabled: true,
                    domain: "corp.example".into(),
                    addr: "10.0.0.9".into(),
                },
            ],
        };
        let built = build_singbox_config(&[node], &opts).unwrap();
        let servers = dns_servers_of(&built);
        assert_eq!(
            servers
                .iter()
                .filter(|server| server["type"] == "hosts")
                .count(),
            1
        );
        let hosts = servers
            .iter()
            .find(|server| server["type"] == "hosts")
            .unwrap();
        assert_eq!(
            hosts["predefined"]["edge.node"],
            json!(["10.0.0.8"]),
            "user row wins"
        );
        assert_eq!(hosts["predefined"]["corp.example"], json!(["10.0.0.9"]));
    }

    // A hostname-addressed resolver needs a bootstrap resolver of its own —
    // required since sing-box 1.14 whenever more than one DNS server exists.
    // It gets the tag of `route.default_domain_resolver`.
    #[test]
    fn hostname_resolver_bootstraps_through_the_default_domain_resolver() {
        use crate::domain::ServerDns;
        let mut node = private_node("n1", "edge.node");
        node.server_dns = ServerDns::new(
            vec!["https://pb-dns.example.com:8443/dns-query/t0ken".into()],
            None,
        );
        let tag = outbound_tag(&node);
        for (tun, expected) in [(false, "dns-local"), (true, "dns-cn")] {
            let built = build_singbox_config(
                &[node.clone()],
                &BuildOptions {
                    node_subscriptions: std::collections::HashMap::new(),
                    tun_enabled: tun,
                    ..base_build_options()
                },
            )
            .unwrap();
            let resolver = find_outbound(&built, &tag)["domain_resolver"]
                .as_str()
                .unwrap();
            let server = dns_servers_of(&built)
                .iter()
                .find(|server| server["tag"] == resolver)
                .unwrap();
            assert_eq!(server["type"], json!("https"));
            assert_eq!(server["server"], json!("pb-dns.example.com"));
            assert_eq!(server["server_port"], json!(8443));
            assert_eq!(server["path"], json!("/dns-query/t0ken"));
            assert_eq!(server["domain_resolver"], json!(expected));
            assert_eq!(
                built.value["route"]["default_domain_resolver"],
                json!(expected)
            );
        }
    }

    #[test]
    fn hint_never_applies_to_ip_literal_servers_or_bare_nodes() {
        use crate::domain::ServerDns;
        let mut literal = private_node("n1", "192.0.2.11");
        literal.server_dns = ServerDns::new(vec!["tcp://192.0.2.10:39321".into()], None);
        let bare = private_node("n2", "public.example.com");
        let nodes = vec![literal, bare.clone()];
        let built = build_singbox_config(&nodes, &base_build_options()).unwrap();
        for node in &nodes {
            assert!(find_outbound(&built, &outbound_tag(node))
                .get("domain_resolver")
                .is_none());
        }
        let baseline = build_singbox_config(&[bare], &base_build_options()).unwrap();
        assert_eq!(built.value["dns"], baseline.value["dns"]);
    }

    /// Live validation against a real sing-box binary. `check -c` accepts
    /// both start-up traps of this feature (`detour: direct`, a hostname
    /// resolver without `domain_resolver`), so the core is actually started
    /// and must stay up. Ignored by default — requires the dev-tree bundled
    /// binary (run `scripts/fetch-bundled-core-*` first):
    /// `cargo test --lib config::builder::tests::live_server_dns_config_starts -- --ignored`
    #[test]
    #[ignore = "needs the bundled dev sing-box binary"]
    fn live_server_dns_config_starts() {
        use crate::domain::ServerDns;
        let bin = crate::core::find_bundled_core(None, crate::core::CoreKind::SingBox)
            .expect("bundled sing-box binary — run the fetch-bundled-core script");
        let mut pinned = private_node("n1", "edge.node");
        pinned.server_dns = ServerDns::new(Vec::new(), Some("192.0.2.11".into()));
        let mut tcp = private_node("n2", "tcp.edge.node");
        tcp.server_dns = ServerDns::new(
            vec![
                "https://pb-dns.example.com:8443/dns-query/t0ken".into(),
                "tcp://192.0.2.10:39321".into(),
            ],
            None,
        );
        let mut doh = private_node("n3", "doh.edge.node");
        doh.server_dns =
            ServerDns::new(vec!["https://doh.edge.example:8443/dns-query".into()], None);
        let port = 30000 + (std::process::id() % 10000) as u16;
        let opts = BuildOptions {
            node_subscriptions: std::collections::HashMap::new(),
            mixed_port: port,
            api_port: port + 1,
            ..base_build_options()
        };
        let built = build_singbox_config(&[pinned, tcp, doh], &opts).expect("build");
        let dir =
            std::env::temp_dir().join(format!("satelite-server-dns-live-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("active.json");
        std::fs::write(&path, built.value.to_string()).unwrap();

        let check = std::process::Command::new(&bin)
            .args(["check", "-c"])
            .arg(&path)
            .output()
            .expect("spawn sing-box");
        assert!(
            check.status.success(),
            "sing-box check failed:\n{}",
            String::from_utf8_lossy(&check.stderr)
        );

        // `run` is what rejects the traps `check` lets through — the core
        // must come up and stay up.
        let mut child = std::process::Command::new(&bin)
            .args(["run", "-c"])
            .arg(&path)
            .current_dir(&dir)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sing-box run");
        // A start-up FATAL shows within a few hundred milliseconds; staying
        // up for three seconds means every server was accepted.
        let mut uptime = std::time::Duration::ZERO;
        while uptime < std::time::Duration::from_secs(3) {
            std::thread::sleep(std::time::Duration::from_millis(100));
            uptime += std::time::Duration::from_millis(100);
            if child.try_wait().expect("wait").is_some() {
                break;
            }
        }
        let _ = child.kill();
        let output = child.wait_with_output().expect("reap sing-box");
        let logs = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            uptime >= std::time::Duration::from_secs(3),
            "sing-box exited after {uptime:?}:\n{logs}"
        );
    }
}
