//! Build Xray JSON from normalized [`ProxyNode`]s — the Xray counterpart of
//! `config/builder.rs` (sing-box). The two generators are fully independent
//! (same pattern as v2rayN's `CoreConfigSingboxService` vs
//! `CoreConfigV2rayService`) and only share the input domain model.
//!
//! Key semantic differences vs sing-box, by design:
//! - No `selector` outbound: Xray has no runtime node-switch API. The main
//!   target is the selected node's own outbound; switching nodes regenerates
//!   the config and restarts the core.
//! - `auto_select=kernel` maps to a `routing.balancers` entry with the
//!   `leastPing` strategy plus a top-level `observatory` (v2rayN scheme).
//! - Builtin remote rule sets are expressed as `geosite:` / `geoip:`
//!   matchers (requires geosite.dat / geoip.dat via XRAY_LOCATION_ASSET).
//!   User-added remote `.srs` sets are sing-box-only and skipped here.
//! - Per-connection observability does not exist; traffic totals come from
//!   the `metrics` module (`/debug/vars`) configured below.

use crate::config::builder::{
    effective_route_rules, outbound_tag, resolve_selected_tag, rule_pool_tags,
    rule_set_is_empty_for_config, set_pool_tags, BuildOptions, BuiltConfig,
};
use crate::config::punycode::to_ascii_domain;
use crate::config::server_dns::{server_hostname, xray_resolver_address};
use crate::core::kind::CoreKind;
use crate::domain::{
    is_builtin_remote_id, DnsAction, DnsRule, DnsServerSpec, DomainMatcher, OutboundMode,
    ProtocolConfig, ProxyNode, RuleSet, RuleSetStrategy, RuleTarget, RuleType, Transport,
    DOMESTIC_DNS_POOL,
};
use crate::error::{AppError, AppResult};
use serde_json::{json, Map, Value};

/// Tag of the leastPing balancer used when `auto_select=kernel`.
const BALANCER_TAG: &str = "proxy-balancer";
/// Freedom outbound that fragments TLS ClientHellos (`tls_fragment_xray`);
/// TLS-bearing node outbounds dial through it via `sockopt.dialerProxy`.
const FRAGMENT_OUT_TAG: &str = "fragment-out";
/// `dns.tag` — inboundTag carried by queries of untagged DNS servers.
const DNS_MODULE_TAG: &str = "dns-module";
/// Tag of the direct domestic resolver server (matched via inboundTag).
const DIRECT_DNS_TAG: &str = "direct-dns";
/// All node outbound tags share this prefix (balancer/observatory selectors
/// match by prefix).
const NODE_TAG_PREFIX: &str = "node-";

/// Wire TLS ClientHello fragmentation into an Xray outbound list (settings
/// `tls_fragment_xray`, used by both the main and sidecar generators).
/// Xray has no per-outbound switch — the canonical wiring is a dedicated
/// freedom outbound carrying `fragment` (tlshello) that node outbounds dial
/// through via `sockopt.dialerProxy`. Only TLS-bearing nodes (security
/// tls/reality) get the detour; plain/transport-only nodes have no
/// ClientHello to split, and balancers carry no streamSettings.
fn apply_xray_tls_fragment(outbounds: &mut Vec<Value>) {
    for outbound in outbounds.iter_mut() {
        let tls_bearing = outbound
            .get("streamSettings")
            .and_then(|s| s.get("security"))
            .and_then(Value::as_str)
            .is_some_and(|sec| sec == "tls" || sec == "reality");
        if !tls_bearing {
            continue;
        }
        let stream = outbound
            .get_mut("streamSettings")
            .and_then(Value::as_object_mut)
            .expect("tls_bearing implies streamSettings");
        let sockopt = stream
            .entry("sockopt")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(obj) = sockopt.as_object_mut() {
            obj.insert("dialerProxy".into(), json!(FRAGMENT_OUT_TAG));
        }
    }
    outbounds.push(json!({
        "tag": FRAGMENT_OUT_TAG,
        "protocol": "freedom",
        "settings": {
            "fragment": { "packets": "tlshello", "length": "100-200", "interval": "10-20" }
        }
    }));
}

pub fn build_xray_config(nodes: &[ProxyNode], opts: &BuildOptions) -> AppResult<BuiltConfig> {
    let mut supported: Vec<ProxyNode> = nodes
        .iter()
        .filter(|n| CoreKind::Xray.supports(n.protocol))
        .cloned()
        .collect();
    if supported.is_empty() {
        return Err(AppError::Config(
            "no Xray-compatible nodes (supports vmess/vless/shadowsocks/trojan/hysteria2(no obfs)/socks5/http/wireguard)".into(),
        ));
    }

    // Same tag space as sing-box (`node-<id[..16]>`): a stored id collision
    // would emit duplicate outbound tags and Xray refuses the config.
    let renamed = ProxyNode::ensure_unique_ids(supported.iter_mut());
    if renamed > 0 {
        crate::app_log::warn(
            "xray_config",
            format!("{renamed} 个节点 id 重复，已在生成时改写 tag 以避免校验失败"),
        );
    }

    let mut tags = Vec::new();
    let mut outbounds = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    for node in &supported {
        match node_to_xray_outbound(node) {
            Ok(outbound) => {
                tags.push(outbound_tag(node));
                outbounds.push(outbound);
            }
            Err(e) => skipped.push(format!("{}: {e}", node.name)),
        }
    }
    if outbounds.is_empty() {
        return Err(AppError::Config(format!(
            "failed to map any node to an Xray outbound: {}",
            skipped.join("; ")
        )));
    }
    for reason in &skipped {
        crate::app_log::warn("xray_config", format!("skipped node: {reason}"));
    }

    let selected_tag = resolve_selected_tag(&supported, &tags, opts.current_node_id.as_deref());
    // kernel auto-select → balancer; otherwise the selected node's outbound.
    let main_target = if opts.auto_select.is_kernel() {
        BALANCER_TAG.to_string()
    } else {
        selected_tag.clone()
    };

    // Whole-set pools — Filter sets, explicit node-pool sets and
    // subscription pools — route through a multi-node pool. Xray has no
    // selector outbound, so each pool becomes a balancer over the exact tags
    // of its member nodes (leastPing; the shared observatory probes the node-
    // prefix so members have latency data). Empty pools fall back to the main
    // target. Local sets and the three builtin remote sets (geodata matchers)
    // both apply; user-added .srs sets are skipped in `build_routing` and
    // never reach a route rule.
    let mut filter_balancers = Vec::new();
    let mut filter_balancer_tags: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for set in opts.rule_sets.iter().filter(|set| {
        set.enabled && (set.remote.is_none() || is_builtin_remote_id(&set.id)) && set.is_pool()
    }) {
        // Builtin remote sets match through geodata with no downloaded cache;
        // a local set must hold at least one matchable rule.
        if set.remote.is_none() && rule_set_is_empty_for_config(set) {
            continue;
        }
        let pool = set_pool_tags(set, &supported, &tags, &opts.node_subscriptions);
        if pool.is_empty() {
            continue;
        }
        let balancer_tag = format!("filter-{}", &set.id[..set.id.len().min(12)]);
        filter_balancers.push(json!({
            "tag": balancer_tag,
            "selector": pool,
            "strategy": { "type": "leastPing" },
        }));
        filter_balancer_tags.insert(set.id.clone(), balancer_tag);
    }

    let effective_rules = effective_route_rules(&opts.rule_sets, &opts.rules);

    // Per-RULE pools (keyword-filtered `Smart` and subscription-scoped
    // `Subscription` targets): sing-box gives each a `smart-<id>` selector;
    // under Xray each becomes a leastPing balancer over the exact pool tags.
    // Empty pools route to the main target.
    let mut smart_balancers = Vec::new();
    let mut smart_balancer_tags: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for rule in effective_rules
        .iter()
        .filter(|r| r.enabled && r.target.is_pool() && !r.payload.trim().is_empty())
    {
        let pool = rule_pool_tags(rule, &supported, &tags, &opts.node_subscriptions);
        if pool.is_empty() {
            continue;
        }
        let balancer_tag = rule.smart_outbound_tag();
        smart_balancers.push(json!({
            "tag": balancer_tag,
            "selector": pool,
            "strategy": { "type": "leastPing" },
        }));
        smart_balancer_tags.insert(rule.id.clone(), balancer_tag);
    }

    let (route_rules, dns_egress_rules) = build_routing(
        opts,
        &supported,
        &tags,
        &effective_rules,
        &main_target,
        &filter_balancer_tags,
        &smart_balancer_tags,
    );

    let dns = build_dns(opts, &opts.rule_sets, &effective_rules, &supported);
    let inbounds = build_inbounds(opts);

    // TLS ClientHello fragmentation (settings `tls_fragment_xray`), shared
    // with the sidecar generator — see `apply_xray_tls_fragment`.
    if opts.tls_fragment_xray {
        apply_xray_tls_fragment(&mut outbounds);
    }

    outbounds.push(json!({ "tag": "direct", "protocol": "freedom" }));
    outbounds.push(json!({ "tag": "block", "protocol": "blackhole" }));
    if opts.tun_enabled {
        // Hand raw UDP/53 traffic arriving through the tun inbound to the
        // built-in DNS module (which applies the split above).
        outbounds.push(json!({ "tag": "dns-out", "protocol": "dns" }));
    }

    let mut config = Map::new();
    config.insert(
        "log".into(),
        json!({ "loglevel": xray_log_level(&opts.log_level) }),
    );
    config.insert("dns".into(), dns);
    config.insert("inbounds".into(), Value::Array(inbounds));
    config.insert("outbounds".into(), Value::Array(outbounds));
    let mut routing = Map::new();
    routing.insert("domainStrategy".into(), json!("IPIfNonMatch"));
    let mut rules = Vec::new();
    if opts.tun_enabled {
        rules.extend(tun_safety_rules());
        rules.push(json!({
            "type": "field", "inboundTag": ["tun-in"], "network": "udp", "port": "53",
            "outboundTag": "dns-out"
        }));
    }
    rules.extend(dns_egress_rules);
    if opts.block_quic {
        // Xray has no sniff-based QUIC rejection; blocking UDP/443 achieves
        // the same "make browsers fall back to TCP" effect.
        rules.push(json!({
            "type": "field", "network": "udp", "port": "443", "outboundTag": "block"
        }));
    }
    rules.extend(route_rules);
    if opts.bypass_lan && opts.outbound_mode == OutboundMode::Rule {
        rules.push(json!({
            "type": "field",
            "domain": ["domain:local", "domain:localhost"],
            "outboundTag": "direct"
        }));
        rules.push(json!({
            "type": "field", "ip": ["geoip:private"], "outboundTag": "direct"
        }));
    }
    // Final rule: Rule mode honors route_final; Global/Direct force the mode.
    let final_outbound = match opts.outbound_mode {
        OutboundMode::Rule => match opts.normalized_route_final() {
            "direct" => "direct".to_string(),
            "block" => "block".to_string(),
            _ => main_target.clone(),
        },
        OutboundMode::Global => main_target.clone(),
        OutboundMode::Direct => "direct".to_string(),
    };
    rules.push(json!({
        "type": "field", "network": "tcp,udp", "outboundTag": final_outbound
    }));

    // Under kernel auto-select the main target IS the balancer tag — which is
    // not an outbound. Every rule built above that resolved to the main
    // target (DNS egress, builtin remote sets, proxy-target user rules, the
    // final rule) must reference it via `balancerTag` or the dispatcher
    // rejects the connection ("non existing outTag"). One choke-point pass
    // fixes them all; `xray run -test` does NOT validate tag references, so
    // this class of bug is only caught here and by unit tests.
    if opts.auto_select.is_kernel() {
        for rule in rules.iter_mut() {
            if rule.get("outboundTag").and_then(Value::as_str) == Some(BALANCER_TAG) {
                if let Some(obj) = rule.as_object_mut() {
                    obj.remove("outboundTag");
                    obj.insert("balancerTag".into(), json!(BALANCER_TAG));
                }
            }
        }
    }
    routing.insert("rules".into(), Value::Array(rules));
    let mut balancers = Vec::new();
    if opts.auto_select.is_kernel() {
        balancers.push(json!({
            "tag": BALANCER_TAG,
            "selector": [NODE_TAG_PREFIX],
            "strategy": { "type": "leastPing" },
        }));
    }
    balancers.extend(filter_balancers);
    balancers.extend(smart_balancers);
    if !balancers.is_empty() {
        routing.insert("balancers".into(), Value::Array(balancers));
    }
    config.insert("routing".into(), Value::Object(routing));
    // leastPing needs probe data: keep the observatory up for kernel
    // auto-select and for any Filter-pool / per-rule smart-pool balancer.
    if opts.auto_select.is_kernel()
        || !filter_balancer_tags.is_empty()
        || !smart_balancer_tags.is_empty()
    {
        let probe_url = if opts.probe_url.trim().is_empty() {
            "https://www.gstatic.com/generate_204"
        } else {
            opts.probe_url.trim()
        };
        config.insert(
            "observatory".into(),
            json!({
                "subjectSelector": [NODE_TAG_PREFIX],
                "probeURL": probe_url,
                "probeInterval": "3m",
                "enableConcurrency": true,
            }),
        );
    }
    // Traffic stats: polled from /debug/vars by api::xray_metrics.
    config.insert("stats".into(), json!({}));
    config.insert(
        "policy".into(),
        json!({
            "system": {
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true,
            }
        }),
    );
    config.insert(
        "metrics".into(),
        json!({ "listen": format!("127.0.0.1:{}", opts.api_port) }),
    );

    Ok(BuiltConfig {
        value: Value::Object(config),
        outbound_tags: tags,
        selected_tag,
    })
}

fn xray_log_level(level: &str) -> &'static str {
    match level.to_ascii_lowercase().as_str() {
        "trace" | "debug" => "debug",
        "info" | "" => "info",
        "warn" | "warning" => "warning",
        "error" | "fatal" | "panic" => "error",
        _ => "warning",
    }
}

/// Inbound tag prefix for sidecar per-node listeners: `in-sc-<port>`.
pub const SIDECAR_INBOUND_PREFIX: &str = "in-sc";

/// Minimal companion config for the Xray sidecar process
/// (`settings.xray_sidecar_*`, sing-box main mode only).
///
/// One loopback `mixed` inbound per delegated node + that node's normal
/// outbound, with a 1:1 `inboundTag → outboundTag` routing rule. Deliberately
/// emits NO Clash API, TUN, DNS module, stats/metrics, geosite/geoip matchers
/// or user rule sets — the sidecar is a dumb protocol translator behind
/// sing-box, so it starts without geodata and owns no ports besides its
/// per-node loopback inbounds. Outbound tags share the main config's
/// `node-<id[..16]>` space via [`outbound_tag`], and the sing-box side dials
/// each node through its dedicated inbound port (see
/// [`crate::config::builder::SidecarPlan`]).
///
/// Entries must already be Xray-supported (`CoreKind::Xray.supports_node`) —
/// the caller computes the delegation plan and falls back to native sing-box
/// outbounds for anything the sidecar can't speak.
///
/// `tls_fragment` mirrors the main config's `tls_fragment_xray` setting —
/// delegated nodes dial their real servers here, so the anti-DPI treatment
/// follows them into the sidecar. So do the subscriptions' proxy-server
/// resolvers (see `domain::ServerDns`): when a delegated node's server needs
/// one, a minimal DNS module carrying it is added — nothing else is ever
/// looked up here.
pub fn build_xray_sidecar_config(
    entries: &[(ProxyNode, u16)],
    tls_fragment: bool,
) -> AppResult<BuiltConfig> {
    if entries.is_empty() {
        return Err(AppError::Config(
            "xray sidecar plan is empty; nothing to delegate".into(),
        ));
    }

    let mut inbounds = Vec::new();
    let mut outbounds = Vec::new();
    let mut rules = Vec::new();
    let mut tags = Vec::new();
    let mut skipped: Vec<String> = Vec::new();

    for (node, port) in entries {
        let outbound = match node_to_xray_outbound(node) {
            Ok(outbound) => outbound,
            Err(e) => {
                skipped.push(format!("{}: {e}", node.name));
                continue;
            }
        };
        let tag = outbound_tag(node);
        let inbound_tag = format!("{SIDECAR_INBOUND_PREFIX}-{port}");
        inbounds.push(json!({
            "tag": inbound_tag,
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "mixed",
            "settings": { "auth": "noauth", "udp": true },
            "sniffing": sniffing(false),
        }));
        outbounds.push(outbound);
        // 1:1 dispatch: whatever sing-box hands to this inbound egresses
        // through exactly this node's outbound.
        rules.push(json!({
            "type": "field",
            "inboundTag": [inbound_tag],
            "outboundTag": tag,
        }));
        tags.push(tag);
    }
    for reason in &skipped {
        crate::app_log::warn("xray_sidecar", format!("skipped node: {reason}"));
    }
    if tags.is_empty() {
        return Err(AppError::Config(format!(
            "failed to map any delegated node to an Xray outbound: {}",
            skipped.join("; ")
        )));
    }

    // Resolver traffic of the nodes' own servers egresses direct (it
    // bootstraps the nodes). The freedom outbound goes last so the first
    // node stays the default outbound.
    let (server_dns_servers, server_dns_hosts) =
        server_dns_entries(entries.iter().map(|(node, _)| node));
    let has_server_dns = !server_dns_servers.is_empty() || !server_dns_hosts.is_empty();
    if has_server_dns {
        rules.push(json!({
            "type": "field",
            "inboundTag": [DIRECT_DNS_TAG],
            "outboundTag": "direct",
        }));
    }

    // Safety net for traffic that somehow misses a per-inbound rule (there
    // is no selector API, so the sidecar's "current node" is always the
    // first delegated entry).
    let selected_tag = tags[0].clone();
    rules.push(json!({
        "type": "field",
        "network": "tcp,udp",
        "outboundTag": selected_tag.clone(),
    }));

    if tls_fragment {
        apply_xray_tls_fragment(&mut outbounds);
    }
    if has_server_dns {
        outbounds.push(json!({ "tag": "direct", "protocol": "freedom" }));
    }

    let mut config = Map::new();
    config.insert("log".into(), json!({ "loglevel": "warning" }));
    config.insert("inbounds".into(), Value::Array(inbounds));
    config.insert("outbounds".into(), Value::Array(outbounds));
    if has_server_dns {
        let mut dns = Map::new();
        if !server_dns_hosts.is_empty() {
            dns.insert("hosts".into(), Value::Object(server_dns_hosts));
        }
        dns.insert("servers".into(), Value::Array(server_dns_servers));
        dns.insert("tag".into(), json!(DNS_MODULE_TAG));
        config.insert("dns".into(), Value::Object(dns));
    }
    let mut routing = Map::new();
    routing.insert("domainStrategy".into(), json!("AsIs"));
    routing.insert("rules".into(), Value::Array(rules));
    config.insert("routing".into(), Value::Object(routing));

    Ok(BuiltConfig {
        value: Value::Object(config),
        outbound_tags: tags,
        selected_tag,
    })
}

// —— inbounds ——

fn sniffing(fake_dns: bool) -> Value {
    let mut dest_override = vec!["http", "tls"];
    if fake_dns {
        dest_override.push("fakedns");
    }
    json!({
        "enabled": true,
        "destOverride": dest_override,
    })
}

fn build_inbounds(opts: &BuildOptions) -> Vec<Value> {
    let fake_dns = opts.tun_enabled && opts.dns.fake_ip.enabled;
    let mut inbounds = vec![json!({
        "tag": "mixed-in",
        "listen": if opts.allow_lan { "0.0.0.0" } else { "127.0.0.1" },
        "port": opts.mixed_port,
        "protocol": "mixed",
        "settings": { "auth": "noauth", "udp": true },
        "sniffing": sniffing(fake_dns),
    })];
    for inb in &opts.extra_inbounds {
        inbounds.push(json!({
            "tag": format!("in-mixed-{}", inb.port),
            "listen": if inb.allow_lan { "0.0.0.0" } else { "127.0.0.1" },
            "port": inb.port,
            "protocol": "mixed",
            "settings": { "auth": "noauth", "udp": true },
            "sniffing": sniffing(fake_dns),
        }));
    }
    if opts.tun_enabled {
        let mut gateway = vec!["172.18.0.1/30"];
        if opts.tun_ipv6 {
            gateway.push("fdfe:dcba:9876::1/126");
        }
        // macOS requires a name that parses as `utunN` (probed by the
        // caller); other platforms accept an arbitrary interface name.
        let tun_name = opts.tun_interface_name.as_deref().unwrap_or("satelite_tun");
        inbounds.push(json!({
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "name": tun_name,
                "MTU": 9000,
                "gateway": gateway,
                "autoSystemRoutingTable": ["0.0.0.0/0", "::/0"],
                "autoOutboundsInterface": "auto",
            },
            "sniffing": sniffing(true),
        }));
    }
    inbounds
}

/// Block NetBIOS/mDNS-style UDP noise and multicast when TUN grabs all
/// traffic (v2rayN `SampleTunRules`).
fn tun_safety_rules() -> Vec<Value> {
    vec![
        json!({
            "type": "field", "network": "udp", "port": "135,137-139,5353",
            "outboundTag": "block"
        }),
        json!({
            "type": "field",
            "ip": ["224.0.0.0/3", "ff00::/8"],
            "outboundTag": "block"
        }),
    ]
}

// —— routing ——

/// Xray domain-list entry for one of our rule matchers. Plain strings are
/// substring matches (keywords), `domain:` is suffix, `full:` exact.
fn domain_entry(rule_type: RuleType, payload: &str) -> Option<String> {
    match rule_type {
        RuleType::Domain => Some(format!("full:{}", to_ascii_domain(payload))),
        RuleType::DomainSuffix => Some(format!("domain:{}", to_ascii_domain(payload))),
        RuleType::DomainKeyword => Some(payload.to_string()),
        // Inline geoip was sing-box-legacy only; Geoip payloads already fold
        // into IpCidr-style matching upstream.
        RuleType::IpCidr | RuleType::Geoip => None,
        RuleType::Process => None,
    }
}

fn ip_entry(payload: &str) -> String {
    if payload.starts_with("geoip:") {
        payload.to_string()
    } else {
        format!("geoip:{payload}")
    }
}

/// Map one rule to an Xray field rule. `main_target` substitutes for the
/// sing-box `proxy` selector group.
fn rule_to_xray(
    rule: &crate::domain::Rule,
    nodes: &[ProxyNode],
    tags: &[String],
    main_target: &str,
    smart_balancer_tags: &std::collections::HashMap<String, String>,
) -> Option<Value> {
    use crate::domain::Rule;
    let payload = rule.payload.trim();
    if payload.is_empty() || matches!(rule.rule_type, RuleType::Geoip) {
        return None;
    }
    let Rule {
        target, node_id, ..
    } = rule;
    // Node pins point straight at the node outbound. Per-rule pools
    // (keyword / subscription) with members route through their own
    // balancer; empty pools (and plain Proxy) fall back to the main target.
    let smart_balancer = match target {
        RuleTarget::Smart | RuleTarget::Subscription => smart_balancer_tags.get(&rule.id),
        _ => None,
    };
    let outbound = match target {
        RuleTarget::Direct => "direct".to_string(),
        RuleTarget::Block => "block".to_string(),
        // Xray has no `detour` chain concept — Chain routing is a
        // sing-box-only feature (see config/builder.rs). Degrade to the main
        // target, same as an empty pool.
        RuleTarget::Proxy | RuleTarget::Smart | RuleTarget::Chain | RuleTarget::Subscription => {
            main_target.to_string()
        }
        RuleTarget::Node => {
            let pinned = node_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|id| nodes.iter().find(|n| n.id == id))
                .map(outbound_tag)
                .filter(|tag| tags.iter().any(|t| t == tag));
            pinned.unwrap_or_else(|| main_target.to_string())
        }
    };
    let mut obj = Map::new();
    obj.insert("type".into(), json!("field"));
    match rule.rule_type {
        RuleType::Domain | RuleType::DomainSuffix | RuleType::DomainKeyword => {
            obj.insert(
                "domain".into(),
                json!([domain_entry(rule.rule_type, payload)?]),
            );
        }
        RuleType::IpCidr => {
            obj.insert("ip".into(), json!([payload]));
        }
        RuleType::Process => {
            obj.insert("process".into(), json!([payload]));
        }
        RuleType::Geoip => {
            obj.insert("ip".into(), json!([ip_entry(payload)]));
        }
    }
    if let Some(balancer) = smart_balancer {
        obj.insert("balancerTag".into(), json!(balancer));
    } else {
        obj.insert("outboundTag".into(), json!(outbound));
    }
    Some(Value::Object(obj))
}

/// Whole-set rule for a builtin remote set expressed via geodata matchers.
/// A whole-set pool (`filter_balancer_tags`) routes via `balancerTag`.
fn builtin_remote_xray_rule(
    set: &RuleSet,
    main_target: &str,
    filter_balancer_tags: &std::collections::HashMap<String, String>,
) -> Option<Value> {
    let matcher = match set.id.as_str() {
        "system-geosite-cn" => json!({ "domain": ["geosite:cn"] }),
        "system-geoip-cn" => json!({ "ip": ["geoip:cn"] }),
        "system-geolocation-not-cn" => json!({ "domain": ["geosite:geolocation-!cn"] }),
        _ => return None,
    };
    let mut obj = matcher.as_object().cloned()?;
    obj.insert("type".into(), json!("field"));
    match filter_balancer_tags.get(&set.id) {
        Some(balancer) => {
            obj.insert("balancerTag".into(), json!(balancer));
        }
        None => {
            let outbound = match set.strategy {
                RuleSetStrategy::Direct => "direct",
                RuleSetStrategy::Block => "block",
                _ => main_target,
            };
            obj.insert("outboundTag".into(), json!(outbound));
        }
    }
    Some(Value::Object(obj))
}

/// Build (route rules, dns egress routing rules) for the Xray config.
/// `filter_balancer_tags` maps a Filter set id to its pool balancer tag —
/// rules of that set route via `balancerTag` instead of `outboundTag`.
#[allow(clippy::too_many_arguments)]
fn build_routing(
    opts: &BuildOptions,
    nodes: &[ProxyNode],
    tags: &[String],
    effective_rules: &[crate::domain::Rule],
    main_target: &str,
    filter_balancer_tags: &std::collections::HashMap<String, String>,
    smart_balancer_tags: &std::collections::HashMap<String, String>,
) -> (Vec<Value>, Vec<Value>) {
    let mut route_rules = Vec::new();
    match opts.outbound_mode {
        OutboundMode::Rule => {
            if opts.rule_sets.is_empty() {
                for rule in effective_rules {
                    if let Some(value) =
                        rule_to_xray(rule, nodes, tags, main_target, smart_balancer_tags)
                    {
                        route_rules.push(value);
                    }
                }
            } else {
                for set in opts.rule_sets.iter().filter(|s| s.enabled) {
                    if set.remote.is_some() {
                        if let Some(rule) =
                            builtin_remote_xray_rule(set, main_target, filter_balancer_tags)
                        {
                            route_rules.push(rule);
                        } else {
                            crate::app_log::warn(
                                "xray_config",
                                format!(
                                    "remote rule set '{}' uses the sing-box .srs format and is skipped under Xray",
                                    set.name
                                ),
                            );
                        }
                    } else {
                        // Local set: route per rule (same clamping the sing-box
                        // path applies via effective_route_rules). Whole-set
                        // Node/Filter/Subscription pins clamp onto each rule —
                        // without this, a Node-strategy set would silently
                        // route to the main target instead of its pinned node.
                        let mut rules: Vec<_> = set
                            .rules
                            .iter()
                            .filter(|r| r.enabled && !r.payload.trim().is_empty())
                            .cloned()
                            .collect();
                        rules.sort_by_key(|r| r.ord);
                        // Whole-set pools route the whole set through their
                        // pool balancer.
                        let set_balancer = if set.is_pool() {
                            filter_balancer_tags.get(&set.id)
                        } else {
                            None
                        };
                        for rule in rules {
                            let mut rule = rule;
                            if let Some(target) = set.strategy.route_target() {
                                rule.target = target;
                                rule.node_id = None;
                                rule.node_name = None;
                                rule.smart_include.clear();
                                rule.smart_exclude.clear();
                                rule.subscription_id = None;
                                rule.subscription_name = None;
                            } else {
                                crate::config::builder::clamp_rule_pin_to_set(set, &mut rule);
                            }
                            if let Some(mut value) =
                                rule_to_xray(&rule, nodes, tags, main_target, smart_balancer_tags)
                            {
                                if let Some(balancer) = set_balancer {
                                    if let Some(obj) = value.as_object_mut() {
                                        obj.remove("outboundTag");
                                        obj.insert("balancerTag".into(), json!(balancer));
                                    }
                                }
                                route_rules.push(value);
                            }
                        }
                    }
                }
            }
        }
        // Global/Direct ignore user rules entirely (final rule decides).
        OutboundMode::Global | OutboundMode::Direct => {}
    }

    // DNS egress split: block-listed domains, then the tagged direct
    // resolver, then module queries via the main target.
    let mut dns_egress = Vec::new();
    let blocked_dns: Vec<String> = opts
        .dns
        .enabled_dns_rules()
        .into_iter()
        .filter(|r| r.enabled && matches!(r.action, DnsAction::Block))
        .filter_map(|r| dns_domain_entry(r.matcher, r.payload.trim()))
        .filter(|p| !p.is_empty())
        .collect();
    if !blocked_dns.is_empty() {
        dns_egress.push(json!({
            "type": "field",
            "domain": blocked_dns,
            "inboundTag": [DNS_MODULE_TAG],
            "outboundTag": "block",
        }));
    }
    dns_egress.push(json!({
        "type": "field",
        "inboundTag": [DIRECT_DNS_TAG],
        "outboundTag": "direct",
    }));
    dns_egress.push(json!({
        "type": "field",
        "inboundTag": [DNS_MODULE_TAG],
        "outboundTag": if opts.outbound_mode == OutboundMode::Direct {
            "direct"
        } else {
            main_target
        },
    }));
    (route_rules, dns_egress)
}

fn dns_domain_entry(matcher: DomainMatcher, payload: &str) -> Option<String> {
    if payload.is_empty() {
        return None;
    }
    Some(match matcher {
        DomainMatcher::Domain => format!("full:{}", to_ascii_domain(payload)),
        DomainMatcher::DomainSuffix => format!("domain:{}", to_ascii_domain(payload)),
        DomainMatcher::DomainKeyword => payload.to_string(),
    })
}

// —— dns ——

fn build_dns(
    opts: &BuildOptions,
    sets: &[RuleSet],
    effective_rules: &[crate::domain::Rule],
    nodes: &[ProxyNode],
) -> Value {
    // Classify domains per resolver: remote (untagged server → via proxy) and
    // domestic (tagged direct server → direct egress).
    let mut remote_domains: Vec<String> = Vec::new();
    let mut domestic_domains: Vec<String> = Vec::new();
    let mut local_domains: Vec<String> = Vec::new();

    let mut push_dns_rule = |rule: &DnsRule| {
        let Some(entry) = dns_domain_entry(rule.matcher, rule.payload.trim()) else {
            return;
        };
        match rule.action {
            DnsAction::Remote => remote_domains.push(entry),
            DnsAction::Domestic => domestic_domains.push(entry),
            DnsAction::Local => local_domains.push(entry),
            DnsAction::Block => {}
        }
    };
    for rule in opts
        .dns
        .enabled_dns_rules()
        .into_iter()
        .filter(|r| r.enabled)
    {
        push_dns_rule(&rule);
    }

    // Rule-set level DNS strategy: local sets classify their domain rules;
    // builtin remote sets map onto the equivalent geosite category.
    let effective_ids: std::collections::HashSet<&str> =
        effective_rules.iter().map(|r| r.id.as_str()).collect();
    for set in sets.iter().filter(|s| s.enabled) {
        if set.remote.is_some() {
            let geosite = match set.id.as_str() {
                "system-geosite-cn" => Some("geosite:cn"),
                "system-geoip-cn" => None, // ip-only set: no DNS classification
                "system-geolocation-not-cn" => Some("geosite:geolocation-!cn"),
                _ => None,
            };
            if let Some(geosite) = geosite {
                match set.dns_strategy {
                    crate::domain::RuleSetDnsStrategy::Domestic => {
                        domestic_domains.push(geosite.into())
                    }
                    crate::domain::RuleSetDnsStrategy::Local => local_domains.push(geosite.into()),
                    crate::domain::RuleSetDnsStrategy::Remote => {
                        remote_domains.push(geosite.into())
                    }
                }
            }
            continue;
        }
        for rule in set.rules.iter().filter(|r| r.enabled) {
            // Only rules that actually reach routing carry DNS meaning.
            // Whole-set pool sets (keyword / explicit node / subscription)
            // are excluded from effective_rules upstream (they route via
            // their pool balancer here) but still classify DNS.
            if !set.is_pool() && !effective_ids.contains(rule.id.as_str()) {
                continue;
            }
            let entry = match rule.rule_type {
                RuleType::Domain | RuleType::DomainSuffix | RuleType::DomainKeyword => {
                    match domain_entry(rule.rule_type, rule.payload.trim()) {
                        Some(entry) if !rule.payload.trim().is_empty() => entry,
                        _ => continue,
                    }
                }
                _ => continue,
            };
            match set.dns_strategy {
                crate::domain::RuleSetDnsStrategy::Domestic => domestic_domains.push(entry),
                crate::domain::RuleSetDnsStrategy::Local => local_domains.push(entry),
                crate::domain::RuleSetDnsStrategy::Remote => remote_domains.push(entry),
            }
        }
    }

    // Static hosts (highest priority answers), gated by the master switch.
    let mut hosts = Map::new();
    let effective_hosts = opts.dns.effective_hosts();
    if effective_hosts.enabled {
        for entry in &effective_hosts.entries {
            if entry.enabled && !entry.domain.trim().is_empty() && !entry.addr.trim().is_empty() {
                hosts.insert(
                    to_ascii_domain(entry.domain.trim()).to_string(),
                    json!(entry.addr.trim()),
                );
            }
        }
    }

    // Node server addresses the subscriptions pin outright join the same
    // map; the user's own rows win on a collision.
    let (server_dns_servers, server_dns_hosts) = server_dns_entries(nodes.iter());
    for (server, address) in server_dns_hosts {
        hosts.entry(server).or_insert(address);
    }

    let use_fakeip = opts.tun_enabled && opts.dns.fake_ip.enabled;
    let mut servers: Vec<Value> = Vec::new();

    let dns_final = opts.dns.normalize_dns_final();

    // Unified remote pool (user-configurable, see `DnsSettings::remote_dns`;
    // empty = built-in domain::REMOTE_DNS_POOL) — the same addresses sing-box
    // and mihomo resolve from. Remote is DoH over TCP: UDP-less nodes (socks5
    // without UDP ASSOCIATE — ssh -D tunnels, cheap relays) can't carry
    // plaintext-UDP DNS through the proxy, and a dead remote resolver makes
    // Xray hand unresolved domains to the exit server (read as a DNS leak by
    // test sites). DoH rides the proxy over TCP, encrypted end to end;
    // IP-literal hosts avoid a bootstrap lookup.
    //
    // dns_final is the ONLY fallback: the primary server (index 0) is the
    // dns_final pool, the second remote entry (when the pool has one) is
    // in-pool redundancy (ordered fallback), and every other pool carries
    // skipFallback so it answers only its own classified domains — never a
    // silent cross-pool fallback, matching what the DNS-page default
    // resolver promises.
    //
    // Remote servers stay untagged so their queries carry dns.tag and
    // egress through the main outbound; the domestic server is tagged so
    // its queries egress direct.
    let remote_pool = opts.dns.effective_remote_pool();
    let mut remote = Map::new();
    remote.insert("address".into(), json!(remote_pool[0]));
    if !remote_domains.is_empty() {
        remote.insert("domains".into(), json!(remote_domains));
    }
    // Second remote entry: no domains list — pure in-pool fallback for the
    // primary remote server. Also untagged → also egresses via proxy. A
    // single-entry custom pool simply has no backup.
    let remote_backup = remote_pool.get(1).map(|addr| {
        let mut backup = Map::new();
        backup.insert("address".into(), json!(addr));
        backup
    });
    // Domestic resolver (tagged → queries route direct).
    let mut domestic = Map::new();
    domestic.insert("address".into(), json!(DOMESTIC_DNS_POOL[0]));
    domestic.insert("tag".into(), json!(DIRECT_DNS_TAG));
    if !domestic_domains.is_empty() {
        domestic.insert("domains".into(), json!(domestic_domains));
    }
    // System resolver for explicitly local-classified domains.
    let mut local = Map::new();
    local.insert("address".into(), json!("localhost"));
    if !local_domains.is_empty() {
        local.insert("domains".into(), json!(local_domains));
    }

    // Classification-only pools never act as fallback targets.
    let remote_is_primary = dns_final != "domestic" && dns_final != "local";
    if !remote_is_primary {
        remote.insert("skipFallback".into(), json!(true));
    }
    if dns_final != "domestic" {
        domestic.insert("skipFallback".into(), json!(true));
    }
    if dns_final != "local" {
        local.insert("skipFallback".into(), json!(true));
    }

    // Primary (index 0) = the dns_final pool. Every other pool degrades to
    // classification-only (skipFallback set above) and is emitted solely
    // when it has domains to classify.
    match dns_final {
        "domestic" => {
            servers.push(Value::Object(domestic));
            if !local_domains.is_empty() {
                servers.push(Value::Object(local));
            }
            if !remote_domains.is_empty() {
                servers.push(Value::Object(remote));
            }
        }
        "local" => {
            servers.push(Value::Object(local));
            if !remote_domains.is_empty() {
                servers.push(Value::Object(remote));
            }
            if !domestic_domains.is_empty() {
                servers.push(Value::Object(domestic));
            }
        }
        // remote (default): primary + in-pool redundancy (when the pool has
        // a second entry), then the other pools as classification-only.
        _ => {
            servers.push(Value::Object(remote));
            if let Some(backup) = remote_backup {
                servers.push(Value::Object(backup));
            }
            if !local_domains.is_empty() {
                servers.push(Value::Object(local));
            }
            if !domestic_domains.is_empty() {
                servers.push(Value::Object(domestic));
            }
        }
    }
    // Note: no localhost/system entry is ever appended — `dns_final` is the
    // sole fallback in every core (the former leak_protect switch and its
    // system-resolver escape hatch were removed by design).
    if use_fakeip {
        servers.push(json!("fakedns"));
    }
    servers.extend(server_dns_servers);

    let mut dns = Map::new();
    if !hosts.is_empty() {
        dns.insert("hosts".into(), Value::Object(hosts));
    }
    dns.insert("servers".into(), Value::Array(servers));
    dns.insert("tag".into(), json!(DNS_MODULE_TAG));
    if use_fakeip {
        dns.insert(
            "fakedns".into(),
            json!([{ "ipPool": opts.dns.fake_ip.inet4_range, "poolSize": 65535 }]),
        );
    }
    Value::Object(dns)
}

/// Subscription-declared resolvers for node server addresses (see
/// `domain::ServerDns`): `(dns.servers entries, dns.hosts rows)`.
///
/// A static address pins its server under `dns.hosts`. Otherwise each
/// resolver becomes one server entry carrying every server hostname it
/// resolves in `domains`. Xray answers a name from the entries whose list
/// matches it, tried in order — so entries are emitted rank by rank (every
/// node's first-choice resolver before any second choice, see
/// `ServerDns::ranked_specs`). `skipFallback` keeps them off every other
/// query and the direct tag sends their own traffic direct: resolving a
/// node's server bootstraps that node.
fn server_dns_entries<'a>(
    nodes: impl Iterator<Item = &'a ProxyNode>,
) -> (Vec<Value>, Map<String, Value>) {
    let mut hosts = Map::new();
    // `(address, port)` → server hostnames, in emission order.
    let mut entries: Vec<(Value, Vec<String>)> = Vec::new();
    // A pinned address settles the server; its resolver list is unused.
    let resolvers: Vec<(&ProxyNode, Vec<DnsServerSpec>)> = nodes
        .filter_map(|node| {
            let dns = node.server_dns_hint()?;
            match &dns.host {
                Some(address) => {
                    hosts
                        .entry(server_hostname(&node.server))
                        .or_insert_with(|| json!(address));
                    None
                }
                None => Some((node, dns.ranked_specs())),
            }
        })
        .collect();
    let ranks = resolvers
        .iter()
        .map(|(_, specs)| specs.len())
        .max()
        .unwrap_or(0);
    for rank in 0..ranks {
        for (node, specs) in &resolvers {
            let server = server_hostname(&node.server);
            let address = xray_resolver_address(&specs[rank]);
            match entries.iter_mut().find(|(seen, _)| *seen == address) {
                Some((_, domains)) => {
                    if !domains.contains(&server) {
                        domains.push(server);
                    }
                }
                None => entries.push((address, vec![server])),
            }
        }
    }
    let servers = entries
        .into_iter()
        .map(|(mut address, domains)| {
            address["domains"] = json!(domains);
            address["skipFallback"] = json!(true);
            address["tag"] = json!(DIRECT_DNS_TAG);
            address
        })
        .collect();
    (servers, hosts)
}

// —— outbounds ——

fn node_to_xray_outbound(node: &ProxyNode) -> AppResult<Value> {
    let tag = outbound_tag(node);
    // REALITY supports raw (tcp) / grpc / xhttp transports only — fail the
    // node here with a clear reason instead of letting `xray run -test`
    // reject the whole config at startup.
    let reality = node
        .tls
        .as_ref()
        .is_some_and(|t| t.enabled && t.reality_public_key.is_some());
    if reality
        && !matches!(
            node.transport.as_ref(),
            None | Some(Transport::Tcp)
                | Some(Transport::Grpc { .. })
                | Some(Transport::Xhttp { .. })
        )
    {
        return Err(AppError::Config(
            "REALITY only supports tcp/grpc/xhttp transports under Xray".into(),
        ));
    }
    // Xray v26 removed the h2/http transport at config load
    // (`infra/conf/transport_internet.go` → PrintRemovedFeatureError; XHTTP
    // stream-one H2/H3 is the designated replacement). Emitting
    // `network:"http"` produces a config the core refuses outright — fail the
    // node here with guidance instead. sing-box and mihomo still serve h2
    // natively, so the node keeps working under those cores.
    if matches!(node.transport.as_ref(), Some(Transport::Http { .. })) {
        return Err(AppError::Config(
            "h2/http transport was removed in Xray v26: node filtered from this config (sing-box/mihomo still serve it, or switch the node to ws/grpc/xhttp)".into(),
        ));
    }
    let (protocol, settings) = protocol_settings(node)?;
    let mut obj = Map::new();
    obj.insert("tag".into(), json!(tag));
    obj.insert("protocol".into(), json!(protocol));
    obj.insert("settings".into(), settings);
    if let Some(stream) = stream_settings(node) {
        obj.insert("streamSettings".into(), stream);
    }
    // The subscription declares a private resolver for this server (see
    // `domain::ServerDns`): make the outbound resolve its own server address
    // through the built-in DNS, which carries that resolver for this name —
    // left alone, Xray hands the name to the system resolver.
    if node.server_dns_hint().is_some() {
        let mut stream = match obj.remove("streamSettings") {
            Some(Value::Object(stream)) => stream,
            _ => Map::new(),
        };
        let sockopt = stream.entry("sockopt").or_insert_with(|| json!({}));
        sockopt["domainStrategy"] = json!("UseIP");
        obj.insert("streamSettings".into(), Value::Object(stream));
    }
    Ok(Value::Object(obj))
}

fn protocol_settings(node: &ProxyNode) -> AppResult<(&'static str, Value)> {
    Ok(match &node.config {
        ProtocolConfig::Vmess {
            uuid,
            alter_id,
            security,
        } => (
            "vmess",
            json!({
                "vnext": [{
                    "address": node.server,
                    "port": node.port,
                    "users": [{
                        "id": uuid,
                        "alterId": alter_id,
                        "security": security,
                        "email": "t@t.tt",
                    }],
                }],
            }),
        ),
        ProtocolConfig::Vless { uuid, flow, .. } => {
            let mut user = Map::new();
            user.insert("id".into(), json!(uuid));
            user.insert("encryption".into(), json!("none"));
            user.insert("email".into(), json!("t@t.tt"));
            // XTLS flow disables mux (Xray requirement; we never enable mux anyway).
            if let Some(flow) = flow.as_deref().filter(|f| !f.is_empty()) {
                user.insert("flow".into(), json!(flow));
            }
            (
                "vless",
                json!({
                    "vnext": [{
                        "address": node.server,
                        "port": node.port,
                        "users": [Value::Object(user)],
                    }],
                }),
            )
        }
        ProtocolConfig::Shadowsocks {
            method,
            password,
            plugin,
            ..
        } => {
            if plugin.as_deref().is_some_and(|p| !p.trim().is_empty()) {
                crate::app_log::warn(
                    "xray_config",
                    format!(
                        "node {}: SIP003 plugins are not supported under Xray; ignoring plugin",
                        node.name
                    ),
                );
            }
            (
                "shadowsocks",
                json!({
                    "servers": [{
                        "address": node.server,
                        "port": node.port,
                        "method": method,
                        "password": password,
                        "ota": false,
                        "level": 1,
                    }],
                }),
            )
        }
        ProtocolConfig::Hysteria2 { obfs, .. } => {
            // Xray's hysteria transport has no obfs field (only unrelated
            // masquerade options) — salamander-obfuscated nodes can't be
            // represented and must fail here rather than silently drop obfs.
            if obfs.as_deref().is_some_and(|o| !o.is_empty()) {
                return Err(AppError::Config(
                    "hysteria2 obfs is not supported by Xray".into(),
                ));
            }
            // HysteriaClientConfig.Build() rejects anything but version 2.
            (
                "hysteria",
                json!({
                    "version": 2,
                    "address": node.server,
                    "port": node.port,
                }),
            )
        }
        ProtocolConfig::Trojan { password } => (
            "trojan",
            json!({
                "servers": [{
                    "address": node.server,
                    "port": node.port,
                    "password": password,
                    "level": 1,
                }],
            }),
        ),
        ProtocolConfig::Socks5 { username, password } => {
            let mut server = Map::new();
            server.insert("address".into(), json!(node.server));
            server.insert("port".into(), json!(node.port));
            if let (Some(user), Some(pass)) = (username, password) {
                if !user.is_empty() && !pass.is_empty() {
                    server.insert(
                        "users".into(),
                        json!([{ "user": user, "pass": pass, "level": 1 }]),
                    );
                }
            }
            ("socks", json!({ "servers": [Value::Object(server)] }))
        }
        ProtocolConfig::Http {
            username, password, ..
        } => {
            let mut settings = Map::new();
            settings.insert("address".into(), json!(node.server));
            settings.insert("port".into(), json!(node.port));
            if let (Some(user), Some(pass)) = (username, password) {
                if !user.is_empty() && !pass.is_empty() {
                    settings.insert("user".into(), json!(user));
                    settings.insert("pass".into(), json!(pass));
                    settings.insert("level".into(), json!(1));
                }
            }
            ("http", Value::Object(settings))
        }
        ProtocolConfig::WireGuard {
            local_address,
            private_key,
            peer_public_key,
            pre_shared_key,
            reserved,
            mtu,
        } => {
            let mut peer = Map::new();
            peer.insert("publicKey".into(), json!(peer_public_key));
            if let Some(psk) = pre_shared_key.as_deref().filter(|s| !s.is_empty()) {
                peer.insert("preSharedKey".into(), json!(psk));
            }
            peer.insert(
                "endpoint".into(),
                json!(format!("{}:{}", node.server, node.port)),
            );
            let mut settings = Map::new();
            settings.insert("secretKey".into(), json!(private_key));
            settings.insert("address".into(), json!(local_address));
            settings.insert("peers".into(), json!([Value::Object(peer)]));
            if !reserved.is_empty() {
                settings.insert("reserved".into(), json!(reserved));
            }
            if let Some(mtu) = mtu {
                settings.insert("mtu".into(), json!(mtu));
            }
            ("wireguard", Value::Object(settings))
        }
        other => {
            return Err(AppError::Config(format!(
                "protocol {} is not supported by Xray",
                other_name(other)
            )))
        }
    })
}

fn other_name(config: &ProtocolConfig) -> &'static str {
    match config {
        ProtocolConfig::Hysteria2 { .. } => "hysteria2",
        ProtocolConfig::Hysteria { .. } => "hysteria",
        ProtocolConfig::Tuic { .. } => "tuic",
        ProtocolConfig::ShadowTls { .. } => "shadowtls",
        ProtocolConfig::Ssh { .. } => "ssh",
        ProtocolConfig::Naive { .. } => "naive",
        ProtocolConfig::Tor { .. } => "tor",
        ProtocolConfig::AnyTls { .. } => "anytls",
        ProtocolConfig::Snell { .. } => "snell",
        ProtocolConfig::Masque { .. } => "masque",
        _ => "unknown",
    }
}

/// streamSettings: transport (network) + security (tls / reality). Returns
/// `None` for a plain TCP node without TLS (nothing meaningful to configure).
fn stream_settings(node: &ProxyNode) -> Option<Value> {
    let transport = node.transport.as_ref();
    let tls = node.tls.as_ref().filter(|t| t.enabled);
    let is_hysteria2 = node.protocol == crate::domain::Protocol::Hysteria2;
    if !is_hysteria2 && matches!(transport, None | Some(Transport::Tcp)) && tls.is_none() {
        return None;
    }
    let network = if is_hysteria2 {
        "hysteria"
    } else {
        match transport {
            None | Some(Transport::Tcp) => "tcp",
            Some(Transport::Ws { .. }) => "ws",
            Some(Transport::Grpc { .. }) => "grpc",
            Some(Transport::Http { .. }) => "http",
            Some(Transport::HttpUpgrade { .. }) => "httpupgrade",
            Some(Transport::Xhttp { .. }) => "xhttp",
        }
    };

    let is_reality = tls.is_some_and(|t| t.reality_public_key.is_some());

    let mut stream = Map::new();
    stream.insert("network".into(), json!(network));

    if is_hysteria2 {
        if let crate::domain::ProtocolConfig::Hysteria2 { password, .. } = &node.config {
            // HysteriaConfig.Build() (streamSettings.hysteriaSettings) also
            // requires version: 2, same as the outbound settings above.
            stream.insert(
                "hysteriaSettings".into(),
                json!({ "version": 2, "auth": password }),
            );
        }
    }

    match transport {
        Some(Transport::Ws {
            path,
            headers,
            max_early_data,
        }) => {
            let mut ws = Map::new();
            if let Some(host) = headers
                .as_ref()
                .and_then(|h| h.get("Host").or_else(|| h.get("host")))
            {
                ws.insert("host".into(), json!(host));
            }
            if let Some(path) = path.as_deref().filter(|p| !p.is_empty()) {
                ws.insert("path".into(), json!(path));
            }
            if let Some(ed) = max_early_data.filter(|v| *v > 0) {
                ws.insert("maxEarlyData".into(), json!(ed));
            }
            stream.insert("wsSettings".into(), Value::Object(ws));
        }
        Some(Transport::Grpc { service_name }) => {
            let mut grpc = Map::new();
            if let Some(name) = service_name.as_deref().filter(|s| !s.is_empty()) {
                grpc.insert("serviceName".into(), json!(name));
            }
            stream.insert("grpcSettings".into(), Value::Object(grpc));
        }
        Some(Transport::Http { path, host }) => {
            let mut http = Map::new();
            if let Some(hosts) = host {
                if !hosts.is_empty() {
                    http.insert("host".into(), json!(hosts));
                }
            }
            if let Some(path) = path.as_deref().filter(|p| !p.is_empty()) {
                http.insert("path".into(), json!(path));
            }
            stream.insert("httpSettings".into(), Value::Object(http));
        }
        Some(Transport::HttpUpgrade { path, host }) => {
            let mut hu = Map::new();
            if let Some(host) = host.as_deref().filter(|s| !s.is_empty()) {
                hu.insert("host".into(), json!(host));
            }
            if let Some(path) = path.as_deref().filter(|p| !p.is_empty()) {
                hu.insert("path".into(), json!(path));
            }
            stream.insert("httpupgradeSettings".into(), Value::Object(hu));
        }
        Some(Transport::Xhttp {
            path,
            host,
            mode,
            extra,
        }) => {
            let mut xh = Map::new();
            if let Some(host) = host.as_deref().filter(|s| !s.is_empty()) {
                xh.insert("host".into(), json!(host));
            }
            if let Some(path) = path.as_deref().filter(|p| !p.is_empty()) {
                xh.insert("path".into(), json!(path));
            }
            // Xray defaults to "auto"; only emit an explicit mode when set.
            if let Some(mode) = mode.as_deref().filter(|m| !m.is_empty()) {
                xh.insert("mode".into(), json!(mode));
            }
            // XHTTP tunables: embed verbatim as a JSON object. Xray refuses
            // the whole config over an `extra` it can't unmarshal, so invalid
            // JSON is dropped with a warn instead of poisoning the config.
            if let Some(extra) = extra.as_deref().filter(|s| !s.is_empty()) {
                match serde_json::from_str::<Value>(extra) {
                    Ok(Value::Object(map)) if !map.is_empty() => {
                        xh.insert("extra".into(), Value::Object(map));
                    }
                    _ => {
                        crate::app_log::warn(
                            "xray_config",
                            format!("node {}: ignoring invalid xhttp extra", node.name),
                        );
                    }
                }
            }
            stream.insert("xhttpSettings".into(), Value::Object(xh));
        }
        _ => {}
    }

    if let Some(tls) = tls {
        let fingerprint = tls.utls_fingerprint.as_deref().filter(|f| !f.is_empty());
        if is_reality {
            stream.insert("security".into(), json!("reality"));
            let mut reality = Map::new();
            reality.insert("fingerprint".into(), json!(fingerprint.unwrap_or("chrome")));
            if let Some(sni) = tls.server_name.as_deref().filter(|s| !s.is_empty()) {
                reality.insert("serverName".into(), json!(sni));
            }
            if let Some(pk) = tls.reality_public_key.as_deref() {
                reality.insert("publicKey".into(), json!(pk));
            }
            if let Some(sid) = tls.reality_short_id.as_deref().filter(|s| !s.is_empty()) {
                reality.insert("shortId".into(), json!(sid));
            }
            reality.insert("show".into(), json!(false));
            stream.insert("realitySettings".into(), Value::Object(reality));
        } else {
            stream.insert("security".into(), json!("tls"));
            let mut tls_settings = Map::new();
            if let Some(sni) = tls.server_name.as_deref().filter(|s| !s.is_empty()) {
                tls_settings.insert("serverName".into(), json!(sni));
            }
            if let Some(alpn) = tls.alpn.as_ref().filter(|a| !a.is_empty()) {
                tls_settings.insert("alpn".into(), json!(alpn));
            }
            if let Some(fp) = fingerprint {
                tls_settings.insert("fingerprint".into(), json!(fp));
            }
            if tls.insecure == Some(true) {
                // Xray ≥ 26 removed `allowInsecure` (rejected at config load,
                // "migrated to pinnedPeerCertSha256" which needs a cert hash
                // we don't have). Certificate verification stays ON; nodes
                // with self-signed certs fail per-connection, not the start.
                crate::app_log::warn(
                    "xray_config",
                    format!(
                        "node {}: skip-cert-verify is ignored under Xray (cert verification stays on)",
                        node.name
                    ),
                );
            }
            stream.insert("tlsSettings".into(), Value::Object(tls_settings));
        }
    }

    Some(Value::Object(stream))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        DnsSettings, OutboundMode, Protocol, ProtocolConfig, ProxyNode, Rule, RuleType, TlsConfig,
        Transport, REMOTE_DNS_POOL,
    };

    fn vless_node(name: &str, flow: Option<&str>) -> ProxyNode {
        ProxyNode {
            id: String::new(),
            name: name.into(),
            protocol: Protocol::Vless,
            server: "example.com".into(),
            port: 443,
            tls: Some(TlsConfig {
                enabled: true,
                server_name: Some("sni.example.com".into()),
                insecure: None,
                alpn: None,
                utls_fingerprint: Some("chrome".into()),
                reality_public_key: Some("pbk".into()),
                reality_short_id: Some("abcd0123".into()),
            }),
            // REALITY supports tcp/grpc only; the default node uses plain TCP.
            transport: Some(Transport::Tcp),
            udp: None,
            config: ProtocolConfig::Vless {
                uuid: "uuid-1".into(),
                flow: flow.map(str::to_string),
                packet_encoding: "xudp".into(),
            },
            source: None,
            raw: None,
            latency_ms: None,
            latency_at: None,
            server_dns: None,
        }
        .with_computed_id()
    }

    fn default_opts() -> BuildOptions {
        BuildOptions {
            node_subscriptions: std::collections::HashMap::new(),
            mixed_port: 2080,
            allow_lan: false,
            api_port: 19090,
            extra_inbounds: Vec::new(),
            api_secret: String::new(),
            current_node_id: None,
            log_level: "info".into(),
            rules: Vec::new(),
            rule_sets: Vec::new(),
            pools: Vec::new(),
            chains: Vec::new(),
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
            bypass_lan: true,
            tun_interface_name: None,
            sidecar: None,
            probe: None,
            tls_fragment_singbox: false,
            tls_fragment_xray: false,
        }
    }

    #[test]
    fn builds_minimal_config_with_stats() {
        let nodes = vec![vless_node("n1", None)];
        let built = build_xray_config(&nodes, &default_opts()).expect("build");
        let v = &built.value;
        assert_eq!(v["log"]["loglevel"], "info");
        assert_eq!(v["inbounds"][0]["protocol"], "mixed");
        assert_eq!(v["inbounds"][0]["port"], 2080);
        assert_eq!(v["metrics"]["listen"], "127.0.0.1:19090");
        assert_eq!(v["policy"]["system"]["statsOutboundUplink"], true);
        let outbounds = v["outbounds"].as_array().unwrap();
        assert_eq!(outbounds.len(), 3); // node + direct + block
        assert_eq!(outbounds[1]["tag"], "direct");
        assert_eq!(outbounds[1]["protocol"], "freedom");
        assert_eq!(outbounds[2]["protocol"], "blackhole");
        // final rule routes to the selected node (no selector in Xray)
        let rules = v["routing"]["rules"].as_array().unwrap();
        let last = rules.last().unwrap();
        assert_eq!(last["outboundTag"], built.selected_tag);
    }

    #[test]
    fn vless_outbound_reality_and_flow() {
        let nodes = vec![vless_node("vision", Some("xtls-rprx-vision"))];
        let built = build_xray_config(&nodes, &default_opts()).expect("build");
        let outbound = &built.value["outbounds"][0];
        assert_eq!(outbound["protocol"], "vless");
        assert_eq!(outbound["settings"]["vnext"][0]["address"], "example.com");
        let user = &outbound["settings"]["vnext"][0]["users"][0];
        assert_eq!(user["id"], "uuid-1");
        assert_eq!(user["encryption"], "none");
        assert_eq!(user["flow"], "xtls-rprx-vision");
        let stream = &outbound["streamSettings"];
        assert_eq!(stream["network"], "tcp");
        assert_eq!(stream["security"], "reality");
        assert_eq!(stream["realitySettings"]["publicKey"], "pbk");
        assert_eq!(stream["realitySettings"]["shortId"], "abcd0123");
        assert_eq!(stream["realitySettings"]["fingerprint"], "chrome");
    }

    #[test]
    fn ws_tls_stream_shape() {
        let mut node = vless_node("ws", None);
        node.tls = Some(TlsConfig {
            enabled: true,
            server_name: Some("sni.example.com".into()),
            insecure: Some(true),
            alpn: Some(vec!["h2".into(), "http/1.1".into()]),
            utls_fingerprint: None,
            reality_public_key: None,
            reality_short_id: None,
        });
        node.transport = Some(Transport::Ws {
            path: Some("/ws".into()),
            headers: Some(
                [("Host".to_string(), "cdn.example.com".to_string())]
                    .into_iter()
                    .collect(),
            ),
            max_early_data: Some(2048),
        });
        let built = build_xray_config(&[node], &default_opts()).expect("build");
        let stream = &built.value["outbounds"][0]["streamSettings"];
        assert_eq!(stream["network"], "ws");
        assert_eq!(stream["wsSettings"]["path"], "/ws");
        assert_eq!(stream["wsSettings"]["host"], "cdn.example.com");
        assert_eq!(stream["wsSettings"]["maxEarlyData"], 2048);
        assert_eq!(stream["security"], "tls");
        assert_eq!(stream["tlsSettings"]["serverName"], "sni.example.com");
        // Xray ≥ 26 rejects `allowInsecure` at config load — insecure nodes
        // keep verification on and never emit the field.
        assert!(stream["tlsSettings"].get("allowInsecure").is_none());
        assert_eq!(stream["tlsSettings"]["alpn"], json!(["h2", "http/1.1"]));
    }

    #[test]
    fn reality_with_ws_transport_is_rejected() {
        let mut node = vless_node("bad", None);
        node.transport = Some(Transport::Ws {
            path: Some("/ws".into()),
            headers: None,
            max_early_data: None,
        });
        // The invalid node is skipped; with no other nodes the build fails.
        assert!(build_xray_config(&[node], &default_opts()).is_err());
    }

    #[test]
    fn xhttp_stream_shape_and_reality_combo() {
        // Plain xhttp: path/host land in xhttpSettings, explicit mode kept.
        let mut node = vless_node("xh", None);
        node.transport = Some(Transport::Xhttp {
            path: Some("/upload".into()),
            host: Some("cdn.example.com".into()),
            mode: Some("stream-up".into()),
            extra: None,
        });
        let built = build_xray_config(&[node.clone()], &default_opts()).expect("build");
        let stream = &built.value["outbounds"][0]["streamSettings"];
        assert_eq!(stream["network"], "xhttp");
        assert_eq!(stream["xhttpSettings"]["path"], "/upload");
        assert_eq!(stream["xhttpSettings"]["host"], "cdn.example.com");
        assert_eq!(stream["xhttpSettings"]["mode"], "stream-up");

        // REALITY + xhttp is a supported Xray combination.
        node.tls = Some(TlsConfig {
            enabled: true,
            server_name: Some("sni.example.com".into()),
            insecure: None,
            alpn: None,
            utls_fingerprint: Some("chrome".into()),
            reality_public_key: Some("a".repeat(43)),
            reality_short_id: Some("abcd0123".into()),
        });
        let built = build_xray_config(&[node], &default_opts()).expect("build");
        let stream = &built.value["outbounds"][0]["streamSettings"];
        assert_eq!(stream["network"], "xhttp");
        assert_eq!(stream["security"], "reality");
    }

    #[test]
    fn xhttp_extra_passthrough_and_invalid_dropped() {
        // Valid JSON object → embedded verbatim as xhttpSettings.extra.
        let mut node = vless_node("xh-extra", None);
        node.tls = Some(TlsConfig {
            enabled: true,
            server_name: Some("sni.example.com".into()),
            insecure: None,
            alpn: None,
            utls_fingerprint: None,
            reality_public_key: None,
            reality_short_id: None,
        });
        node.transport = Some(Transport::Xhttp {
            path: Some("/upload".into()),
            host: Some("cdn.example.com".into()),
            mode: None,
            extra: Some(r#"{"xPaddingBytes":"100-1000","noGRPCHeader":true}"#.into()),
        });
        let built = build_xray_config(&[node], &default_opts()).expect("build");
        let extra = &built.value["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"];
        assert_eq!(extra["xPaddingBytes"], "100-1000");
        assert_eq!(extra["noGRPCHeader"], true);

        // Invalid JSON must be dropped, not emitted — Xray refuses the whole
        // config over an `extra` it can't unmarshal.
        let mut node = vless_node("xh-badextra", None);
        node.tls = None;
        node.transport = Some(Transport::Xhttp {
            path: Some("/upload".into()),
            host: None,
            mode: None,
            extra: Some("not json".into()),
        });
        let built = build_xray_config(&[node], &default_opts()).expect("build");
        let xh = &built.value["outbounds"][0]["streamSettings"]["xhttpSettings"];
        assert!(xh.get("extra").is_none());
    }

    #[test]
    fn h2_transport_node_is_rejected_at_generation() {
        // Xray v26 removed the h2/http transport at config load; the
        // generator must skip such nodes with a pointed error instead of
        // emitting a config the core refuses outright.
        let mut node = vless_node("h2", None);
        // Drop the helper's default REALITY tls so the rejection comes from
        // the transport rule itself (REALITY would reject first otherwise).
        node.tls = None;
        node.transport = Some(Transport::Http {
            path: Some("/h2".into()),
            host: Some(vec!["h2.example.com".into()]),
        });
        let err = build_xray_config(&[node], &default_opts()).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("h2/http transport was removed"), "got: {msg}");
        // And the list-level filter hides the shape under Xray entirely.
        let mut n2 = vless_node("h2b", None);
        n2.tls = None;
        n2.transport = Some(Transport::Http {
            path: None,
            host: None,
        });
        assert!(!CoreKind::Xray.supports_node(&n2));
        assert!(CoreKind::SingBox.supports_node(&n2));
        assert!(CoreKind::Mihomo.supports_node(&n2));
    }

    #[test]
    fn mihomo_supports_node_rejects_xhttp_but_xray_accepts() {
        let mut node = vless_node("xh", None);
        node.transport = Some(Transport::Xhttp {
            path: Some("/x".into()),
            host: None,
            mode: None,
            extra: None,
        });
        assert!(CoreKind::Xray.supports_node(&node));
        assert!(!CoreKind::Mihomo.supports_node(&node));
        // sing-box keeps the node listed (delegation decision happens at
        // plan/build time) — the supports set itself is protocol-level.
        assert!(CoreKind::SingBox.supports_node(&node));
    }

    #[test]
    fn vmess_outbound_shape() {
        let mut node = vless_node("vm", None);
        node.protocol = Protocol::Vmess;
        node.config = ProtocolConfig::Vmess {
            uuid: "u2".into(),
            alter_id: 0,
            security: "auto".into(),
        };
        node.tls = None;
        node.transport = None;
        let built = build_xray_config(&[node], &default_opts()).expect("build");
        let outbound = &built.value["outbounds"][0];
        assert_eq!(outbound["protocol"], "vmess");
        assert_eq!(outbound["settings"]["vnext"][0]["users"][0]["alterId"], 0);
        assert!(outbound.get("streamSettings").is_none());
    }

    #[test]
    fn skips_unsupported_protocols() {
        let mut bad = vless_node("tuic", None);
        bad.protocol = Protocol::Tuic;
        bad.config = ProtocolConfig::Tuic {
            uuid: "u".into(),
            password: "p".into(),
            congestion_control: None,
            udp_relay_mode: None,
            zero_rtt_handshake: false,
        };
        let good = vless_node("ok", None);
        let built = build_xray_config(&[bad, good], &default_opts()).expect("build");
        assert_eq!(built.value["outbounds"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn hysteria2_outbound_shape() {
        let mut node = vless_node("hy2", None);
        node.protocol = Protocol::Hysteria2;
        node.transport = None;
        node.tls = Some(TlsConfig {
            enabled: true,
            server_name: Some("sni.example.com".into()),
            insecure: None,
            alpn: None,
            utls_fingerprint: None,
            reality_public_key: None,
            reality_short_id: None,
        });
        node.config = ProtocolConfig::Hysteria2 {
            password: "secret".into(),
            up_mbps: None,
            down_mbps: None,
            obfs: None,
            obfs_password: None,
        };
        let built = build_xray_config(&[node], &default_opts()).expect("build");
        let outbound = &built.value["outbounds"][0];
        assert_eq!(outbound["protocol"], "hysteria");
        assert_eq!(outbound["settings"]["version"], 2);
        assert_eq!(outbound["streamSettings"]["network"], "hysteria");
        assert_eq!(outbound["streamSettings"]["hysteriaSettings"]["version"], 2);
        assert_eq!(
            outbound["streamSettings"]["hysteriaSettings"]["auth"],
            "secret"
        );
        assert_eq!(outbound["streamSettings"]["security"], "tls");
        assert_eq!(
            outbound["streamSettings"]["tlsSettings"]["serverName"],
            "sni.example.com"
        );
    }

    #[test]
    fn hysteria2_with_obfs_is_skipped() {
        let mut node = vless_node("hy2-obfs", None);
        node.protocol = Protocol::Hysteria2;
        node.transport = None;
        node.config = ProtocolConfig::Hysteria2 {
            password: "secret".into(),
            up_mbps: None,
            down_mbps: None,
            obfs: Some("salamander".into()),
            obfs_password: Some("obfspw".into()),
        };
        let good = vless_node("ok", None);
        let built = build_xray_config(&[node, good], &default_opts()).expect("build");
        // hy2-obfs skipped; only "ok" + direct + block remain.
        assert_eq!(built.value["outbounds"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn fails_when_no_supported_nodes() {
        let mut bad = vless_node("tuic", None);
        bad.protocol = Protocol::Tuic;
        bad.config = ProtocolConfig::Tuic {
            uuid: "u".into(),
            password: "p".into(),
            congestion_control: None,
            udp_relay_mode: None,
            zero_rtt_handshake: false,
        };
        assert!(build_xray_config(&[bad], &default_opts()).is_err());
    }

    #[test]
    fn domain_matcher_prefixes() {
        use crate::domain::Rule;
        let nodes = vec![vless_node("n", None)];
        let mut opts = default_opts();
        opts.rules = vec![
            Rule::new(RuleType::Domain, "a.com".into(), RuleTarget::Direct, 10),
            Rule::new(
                RuleType::DomainSuffix,
                "b.com".into(),
                RuleTarget::Proxy,
                20,
            ),
            Rule::new(
                RuleType::DomainKeyword,
                "keyword".into(),
                RuleTarget::Block,
                30,
            ),
            Rule::new(
                RuleType::Process,
                "chrome.exe".into(),
                RuleTarget::Direct,
                40,
            ),
        ];
        let built = build_xray_config(&nodes, &opts).expect("build");
        let rules = built.value["routing"]["rules"].as_array().unwrap();
        let find = |needle: &str| {
            rules
                .iter()
                .find(|r| r.to_string().contains(needle))
                .unwrap_or_else(|| panic!("rule containing {needle} not found in {rules:?}"))
                .clone()
        };
        let exact = find("full:a.com");
        assert_eq!(exact["outboundTag"], "direct");
        let suffix = find("domain:b.com");
        assert_eq!(suffix["outboundTag"], built.selected_tag);
        let kw = find("\"keyword\"");
        assert_eq!(kw["outboundTag"], "block");
        let process = find("chrome.exe");
        assert_eq!(process["process"], json!(["chrome.exe"]));
    }

    #[test]
    fn kernel_autoselect_uses_balancer() {
        let nodes = vec![vless_node("a", None), vless_node("b", None)];
        let mut opts = default_opts();
        opts.auto_select = crate::domain::AutoSelectMode::Kernel;
        let built = build_xray_config(&nodes, &opts).expect("build");
        let routing = &built.value["routing"];
        assert_eq!(routing["balancers"][0]["tag"], "proxy-balancer");
        assert_eq!(routing["balancers"][0]["strategy"]["type"], "leastPing");
        assert_eq!(routing["balancers"][0]["selector"], json!(["node-"]));
        let last = routing["rules"].as_array().unwrap().last().unwrap();
        assert_eq!(last["balancerTag"], "proxy-balancer");
        assert!(last.get("outboundTag").is_none());
        assert_eq!(
            built.value["observatory"]["subjectSelector"],
            json!(["node-"])
        );
    }

    /// Regression: under kernel auto-select every path that resolves to the
    /// main target (DNS egress, builtin remote proxy sets, proxy-target user
    /// rules, final) used to emit `outboundTag: "proxy-balancer"` — a tag
    /// that is a BALANCER, not an outbound. The dispatcher then failed every
    /// such connection ("non existing outTag"). `xray run -test` does not
    /// validate tag references, so only this guard catches the class.
    #[test]
    fn kernel_mode_never_references_balancer_as_outbound() {
        let nodes = vec![vless_node("a", None), vless_node("b", None)];
        let mut opts = default_opts();
        opts.auto_select = crate::domain::AutoSelectMode::Kernel;
        // User proxy-target rule + builtin remote proxy set + DNS egress —
        // all three previously leaked the bare balancer tag.
        let set = RuleSet::new_user(
            "代理",
            vec![Rule::new(
                RuleType::DomainSuffix,
                "youtube.com".into(),
                RuleTarget::Proxy,
                10,
            )],
        );
        let mut builtin = crate::domain::build_builtin_remote_set(
            crate::domain::builtin_remote_spec("system-geolocation-not-cn").unwrap(),
        );
        builtin.strategy = RuleSetStrategy::Proxy;
        opts.rule_sets = vec![set, builtin];
        let built = build_xray_config(&nodes, &opts).expect("build");
        let routing = &built.value["routing"];
        assert!(routing["balancers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["tag"] == "proxy-balancer"));

        let rules = routing["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .all(|r| r.get("outboundTag").and_then(Value::as_str) != Some("proxy-balancer")),
            "a rule still references the balancer via outboundTag: {rules:?}"
        );
        // And the proxy-resolved rules actually reach the balancer.
        let yt = rules
            .iter()
            .find(|r| r.to_string().contains("youtube.com"))
            .expect("youtube rule");
        assert_eq!(yt["balancerTag"], "proxy-balancer");
        let overseas = rules
            .iter()
            .find(|r| r.to_string().contains("geolocation-!cn"))
            .expect("builtin overseas rule");
        assert_eq!(overseas["balancerTag"], "proxy-balancer");
        let dns_egress = rules
            .iter()
            .find(|r| r["inboundTag"] == json!(["dns-module"]))
            .expect("dns egress rule");
        assert_eq!(dns_egress["balancerTag"], "proxy-balancer");
    }

    #[test]
    fn dns_split_and_tags() {
        let nodes = vec![vless_node("n", None)];
        let mut opts = default_opts();
        opts.dns.rules_enabled = true;
        opts.dns.rules.push(DnsRule {
            id: "dd1".into(),
            enabled: true,
            matcher: DomainMatcher::DomainSuffix,
            payload: "cn.example".into(),
            action: DnsAction::Domestic,
        });
        let built = build_xray_config(&nodes, &opts).expect("build");
        let dns = &built.value["dns"];
        assert_eq!(dns["tag"], "dns-module");
        let servers = dns["servers"].as_array().unwrap();
        // default dns_final=remote → remote DoH primary (both pool entries,
        // second is in-pool redundancy, untagged so it also egresses via
        // proxy), domestic tagged skipFallback (classification-only).
        assert_eq!(servers[0]["address"], REMOTE_DNS_POOL[0]);
        assert_eq!(servers[1]["address"], REMOTE_DNS_POOL[1]);
        assert!(servers[1].get("skipFallback").is_none());
        // domestic classification-only: tagged direct, skipFallback, only
        // carrying the classified domains (builtin LAN suffixes keep the
        // local server present by default, so look it up instead of
        // assuming an index).
        let domestic = servers
            .iter()
            .find(|s| s["tag"] == json!("direct-dns"))
            .expect("domestic classification entry");
        assert_eq!(domestic["address"], DOMESTIC_DNS_POOL[0]);
        assert_eq!(domestic["skipFallback"], true);
        assert_eq!(domestic["domains"], json!(["domain:cn.example"]));
        // routing: direct-dns → direct, dns-module → main target
        let rules = built.value["routing"]["rules"].as_array().unwrap();
        let direct_dns = rules
            .iter()
            .find(|r| r["inboundTag"] == json!(["direct-dns"]))
            .unwrap();
        assert_eq!(direct_dns["outboundTag"], "direct");
    }

    /// dns_final is the ONLY fallback: with final=domestic the domestic
    /// server is primary and the remote pool degrades to classification-only
    /// (skipFallback) instead of acting as a cross-pool fallback.
    #[test]
    fn dns_final_domestic_makes_remote_classification_only() {
        let nodes = vec![vless_node("n", None)];
        let mut opts = default_opts();
        opts.dns.dns_final = "domestic".into();
        let built = build_xray_config(&nodes, &opts).expect("build");
        let servers = built.value["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers[0]["address"], DOMESTIC_DNS_POOL[0]);
        assert_eq!(servers[0]["tag"], "direct-dns");
        assert!(servers[0].get("skipFallback").is_none());
        // Remote classification-only when a rule classifies domains to it;
        // with nothing to classify it is omitted entirely.
        assert!(
            servers
                .iter()
                .all(|s| s["address"] != json!(REMOTE_DNS_POOL[0])),
            "unclassified remote pool must not be present as fallback"
        );

        let mut opts = opts;
        opts.dns.rules_enabled = true;
        opts.dns.rules.push(DnsRule {
            id: "dr1".into(),
            enabled: true,
            matcher: DomainMatcher::DomainSuffix,
            payload: "foreign.example".into(),
            action: DnsAction::Remote,
        });
        let built = build_xray_config(&nodes, &opts).expect("build");
        let servers = built.value["dns"]["servers"].as_array().unwrap();
        let remote = servers
            .iter()
            .find(|s| s["address"] == json!(REMOTE_DNS_POOL[0]))
            .expect("remote classification entry");
        assert_eq!(remote["skipFallback"], true);
        assert_eq!(remote["domains"], json!(["domain:foreign.example"]));
    }

    /// A user-configured remote pool replaces the built-in addresses; a
    /// single-entry pool simply emits no backup server.
    #[test]
    fn custom_remote_dns_pool_overrides_builtin() {
        let nodes = vec![vless_node("n", None)];
        let mut opts = default_opts();
        opts.dns.remote_dns = vec!["https://9.9.9.9/dns-query".into()];
        let built = build_xray_config(&nodes, &opts).expect("build");
        let servers = built.value["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers[0]["address"], json!("https://9.9.9.9/dns-query"));
        assert!(
            servers
                .iter()
                .all(|s| s["address"] != json!(REMOTE_DNS_POOL[0])
                    && s["address"] != json!(REMOTE_DNS_POOL[1])),
            "built-in pool addresses must be fully replaced"
        );

        // Two-entry custom pool keeps the primary + backup form.
        opts.dns.remote_dns = vec![
            "https://9.9.9.9/dns-query".into(),
            "https://94.140.14.14/dns-query".into(),
        ];
        let built = build_xray_config(&nodes, &opts).expect("build");
        let servers = built.value["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers[0]["address"], json!("https://9.9.9.9/dns-query"));
        assert_eq!(
            servers[1]["address"],
            json!("https://94.140.14.14/dns-query")
        );
        assert!(servers[1].get("skipFallback").is_none());
    }

    /// Local-classified domains get the system resolver under any dns_final
    /// (regression guard: they used to be silently dropped unless the final
    /// itself was local).
    #[test]
    fn local_dns_rules_emit_system_resolver_under_remote_final() {
        let nodes = vec![vless_node("n", None)];
        let mut opts = default_opts();
        opts.dns.rules_enabled = true;
        opts.dns.rules.push(DnsRule {
            id: "dl1".into(),
            enabled: true,
            matcher: DomainMatcher::DomainSuffix,
            payload: "corp.internal".into(),
            action: DnsAction::Local,
        });
        let built = build_xray_config(&nodes, &opts).expect("build");
        let servers = built.value["dns"]["servers"].as_array().unwrap();
        let local = servers
            .iter()
            .find(|s| s["address"] == json!("localhost"))
            .expect("system resolver present for local-classified domains");
        assert_eq!(local["skipFallback"], true);
        // Builtin LAN suffixes ride along; the user rule must be in the list.
        let domains = local["domains"].as_array().unwrap();
        assert!(domains.contains(&json!("domain:corp.internal")));
    }

    #[test]
    fn tun_adds_hijack_and_safety_rules() {
        let nodes = vec![vless_node("n", None)];
        let mut opts = default_opts();
        opts.tun_enabled = true;
        let built = build_xray_config(&nodes, &opts).expect("build");
        let text = built.value.to_string();
        assert!(text.contains("\"protocol\":\"tun\""));
        assert!(text.contains("autoSystemRoutingTable"));
        assert!(text.contains("\"outboundTag\":\"dns-out\""));
        // dns-out outbound exists
        assert!(built.value["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["tag"] == "dns-out"));
        // safety: block udp 135,137-139,5353 + multicast
        assert!(text.contains("135,137-139,5353"));
        assert!(text.contains("224.0.0.0/3"));
    }

    #[test]
    fn outbound_mode_direct_forces_direct_final() {
        let nodes = vec![vless_node("n", None)];
        let mut opts = default_opts();
        opts.outbound_mode = OutboundMode::Direct;
        let built = build_xray_config(&nodes, &opts).expect("build");
        let last = built.value["routing"]["rules"]
            .as_array()
            .unwrap()
            .last()
            .unwrap();
        assert_eq!(last["outboundTag"], "direct");
    }

    fn node_tag_of(node: &ProxyNode) -> String {
        crate::config::outbound_tag(node)
    }

    #[test]
    fn per_rule_node_pin_routes_to_that_node() {
        let a = vless_node("nodeA", None);
        let b = vless_node("nodeB", None);
        let mut rule = Rule::new(
            RuleType::DomainSuffix,
            "aa.com".into(),
            RuleTarget::Node,
            10,
        );
        rule.node_id = Some(a.id.clone());
        let mut set = RuleSet::new_user("custom", vec![rule]);
        set.strategy = RuleSetStrategy::Smart; // per-rule decisions preserved
        let mut opts = default_opts();
        opts.rule_sets = vec![set];
        let built = build_xray_config(&[a.clone(), b], &opts).expect("build");
        let text = built.value.to_string();
        let needle = format!(
            "\"domain\":[\"domain:aa.com\"],\"outboundTag\":\"{}\"",
            node_tag_of(&a)
        );
        assert!(
            text.contains(&needle),
            "expected aa.com pinned to nodeA; rules: {text}"
        );
    }

    #[test]
    fn whole_set_node_strategy_pins_all_rules() {
        let a = vless_node("nodeA", None);
        let b = vless_node("nodeB", None);
        // Real-store shape: batch_set_rule_targets rewrites every rule in a
        // Node-strategy set to target=Node with the set-level pin.
        let mut rule = Rule::new(
            RuleType::DomainSuffix,
            "aa.com".into(),
            RuleTarget::Node,
            10,
        );
        rule.node_id = Some(b.id.clone());
        let mut set = RuleSet::new_user("pinned", vec![rule]);
        set.strategy = RuleSetStrategy::Node;
        set.node_id = Some(b.id.clone());
        let mut opts = default_opts();
        opts.rule_sets = vec![set];
        let built = build_xray_config(&[a, b.clone()], &opts).expect("build");
        let text = built.value.to_string();
        let needle = format!(
            "\"domain\":[\"domain:aa.com\"],\"outboundTag\":\"{}\"",
            node_tag_of(&b)
        );
        assert!(
            text.contains(&needle),
            "expected aa.com pinned to the set's node (B); rules: {text}"
        );
    }

    #[test]
    fn legacy_flat_rule_node_pin_routes_to_that_node() {
        let a = vless_node("nodeA", None);
        let b = vless_node("nodeB", None);
        let mut rule = Rule::new(RuleType::Domain, "aa.com".into(), RuleTarget::Node, 10);
        rule.node_id = Some(a.id.clone());
        let mut opts = default_opts();
        opts.rules = vec![rule]; // no rule_sets → legacy flat path
        let built = build_xray_config(&[a.clone(), b], &opts).expect("build");
        let text = built.value.to_string();
        let needle = format!(
            "\"domain\":[\"full:aa.com\"],\"outboundTag\":\"{}\"",
            node_tag_of(&a)
        );
        assert!(
            text.contains(&needle),
            "expected aa.com pinned to nodeA; rules: {text}"
        );
    }

    #[test]
    fn filter_set_routes_through_keyword_pool_balancer() {
        let a = vless_node("香港-01", None);
        let b = vless_node("美国-01", None);
        let rule = Rule::new(
            RuleType::DomainSuffix,
            "stream.tv".into(),
            RuleTarget::Smart,
            10,
        );
        let mut set = RuleSet::new_user("filter", vec![rule]);
        set.strategy = RuleSetStrategy::Filter;
        set.smart_include = vec!["香港".into()];
        let mut opts = default_opts();
        opts.rule_sets = vec![set];
        let built = build_xray_config(&[a, b], &opts).expect("build");

        // The rule references the pool balancer, not an outbound tag.
        let rules = built.value["routing"]["rules"].as_array().unwrap();
        let stream_rule = rules
            .iter()
            .find(|r| r.to_string().contains("stream.tv"))
            .expect("stream.tv rule");
        assert!(stream_rule.get("outboundTag").is_none());
        let balancer_tag = stream_rule["balancerTag"].as_str().unwrap().to_string();

        // The balancer's selector holds exactly the keyword-matched node(s).
        let balancers = built.value["routing"]["balancers"].as_array().unwrap();
        let balancer = balancers
            .iter()
            .find(|b| b["tag"] == json!(balancer_tag))
            .expect("pool balancer");
        assert_eq!(balancer["selector"].as_array().unwrap().len(), 1);
        assert_eq!(balancer["selector"][0], json!(built.outbound_tags[0]));
        assert_eq!(balancer["strategy"]["type"], "leastPing");

        // leastPing needs probes: observatory present even with auto_select off.
        assert!(built.value["observatory"].is_object());
    }

    #[test]
    fn filter_set_with_empty_pool_falls_back_to_main_target() {
        let a = vless_node("nodeA", None);
        let rule = Rule::new(
            RuleType::DomainSuffix,
            "stream.tv".into(),
            RuleTarget::Smart,
            10,
        );
        let mut set = RuleSet::new_user("filter", vec![rule]);
        set.strategy = RuleSetStrategy::Filter;
        set.smart_include = vec!["不存在的关键词".into()];
        let mut opts = default_opts();
        opts.rule_sets = vec![set];
        let built = build_xray_config(&[a], &opts).expect("build");
        let text = built.value.to_string();
        assert!(text.contains("stream.tv"));
        // No pool balancer: the rule keeps a plain outboundTag (main target).
        assert!(!text.contains("filter-"));
        let rules = built.value["routing"]["rules"].as_array().unwrap();
        let stream_rule = rules
            .iter()
            .find(|r| r.to_string().contains("stream.tv"))
            .unwrap();
        assert_eq!(stream_rule["outboundTag"], built.selected_tag);
        assert!(built.value.get("observatory").is_none());
    }

    // ---- Subscription pools ------------------------------------------------

    /// Node → subscription map over `(node, subscription)` pairs — what
    /// `AppStore::enabled_node_subscriptions` hands the generator.
    fn sub_map(entries: &[(&ProxyNode, &str)]) -> std::collections::HashMap<String, String> {
        entries
            .iter()
            .map(|(node, sub)| (node.id.clone(), sub.to_string()))
            .collect()
    }

    /// A whole-set subscription pool over `sub-a`, shaped the way the store
    /// writes one (`batch_set_rule_targets`).
    fn subscription_set(name: &str, payload: &str) -> RuleSet {
        let mut rule = Rule::new(
            RuleType::DomainSuffix,
            payload.into(),
            RuleTarget::Subscription,
            10,
        );
        rule.subscription_id = Some("sub-a".into());
        let mut set = RuleSet::new_user(name, vec![rule]);
        set.strategy = RuleSetStrategy::Subscription;
        set.subscription_id = Some("sub-a".into());
        set
    }

    /// `vless_node` on a server of its own. The plain fixture hashes the same
    /// id for every node (same server + credentials), which collapses the
    /// node → subscription map onto one key and trips the duplicate-id
    /// rewrite above — the pool under test would be an artefact of both.
    fn sub_node(name: &str, server: &str) -> ProxyNode {
        let mut node = vless_node(name, None);
        node.server = server.into();
        node.with_computed_id()
    }

    fn routing_rules(built: &BuiltConfig) -> &Vec<Value> {
        built.value["routing"]["rules"].as_array().unwrap()
    }

    fn balancer_of<'a>(built: &'a BuiltConfig, tag: &str) -> &'a Value {
        built.value["routing"]["balancers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["tag"] == json!(tag))
            .expect("pool balancer")
    }

    #[test]
    fn subscription_set_routes_through_subscription_pool_balancer() {
        let a = sub_node("A-1", "a.example.com");
        let b = sub_node("A-2", "b.example.com");
        let c = sub_node("B-1", "c.example.com");
        let set = subscription_set("sub", "stream.tv");
        let mut opts = default_opts();
        opts.rule_sets = vec![set.clone()];
        opts.node_subscriptions = sub_map(&[(&a, "sub-a"), (&b, "sub-a"), (&c, "sub-b")]);
        let built = build_xray_config(&[a, b, c], &opts).expect("build");

        // The rule references the pool balancer, not an outbound tag.
        let stream_rule = routing_rules(&built)
            .iter()
            .find(|r| r.to_string().contains("stream.tv"))
            .expect("stream.tv rule");
        assert!(stream_rule.get("outboundTag").is_none());
        let balancer_tag = format!("filter-{}", &set.id[..set.id.len().min(12)]);
        assert_eq!(stream_rule["balancerTag"], json!(balancer_tag));

        // Members = exactly the subscription's nodes.
        let balancer = balancer_of(&built, &balancer_tag);
        assert_eq!(
            balancer["selector"],
            json!([built.outbound_tags[0], built.outbound_tags[1]])
        );
        assert_eq!(balancer["strategy"]["type"], "leastPing");
        // leastPing needs probes: observatory present even with auto_select off.
        assert!(built.value["observatory"].is_object());
    }

    #[test]
    fn subscription_set_with_empty_pool_falls_back_to_main_target() {
        // Subscription disabled → absent from the node → subscription map.
        let a = vless_node("A-1", None);
        let set = subscription_set("sub", "stream.tv");
        let mut opts = default_opts();
        opts.rule_sets = vec![set];
        let built = build_xray_config(&[a], &opts).expect("build");
        let text = built.value.to_string();
        assert!(
            !text.contains("filter-"),
            "no pool balancer for an empty pool"
        );
        let stream_rule = routing_rules(&built)
            .iter()
            .find(|r| r.to_string().contains("stream.tv"))
            .unwrap();
        assert_eq!(stream_rule["outboundTag"], built.selected_tag);
        assert!(built.value.get("observatory").is_none());
    }

    #[test]
    fn builtin_remote_set_routes_through_its_whole_set_pool_balancer() {
        use crate::domain::{build_builtin_remote_set, BUILTIN_REMOTE_RULE_SETS};
        // The bundled remote sets match via geodata, carry no local rules and
        // need no .srs cache — their whole-set pool still applies.
        let a = sub_node("A-1", "a.example.com");
        let c = sub_node("B-1", "c.example.com");
        let mut opts = default_opts();
        opts.node_subscriptions = sub_map(&[(&a, "sub-a"), (&c, "sub-b")]);

        let mut set = build_builtin_remote_set(&BUILTIN_REMOTE_RULE_SETS[0]);
        set.strategy = RuleSetStrategy::Subscription;
        set.subscription_id = Some("sub-b".into());
        let balancer_tag = format!("filter-{}", &set.id[..set.id.len().min(12)]);
        opts.rule_sets = vec![set.clone()];
        let built = build_xray_config(&[a.clone(), c.clone()], &opts).expect("build");
        let rule = routing_rules(&built)
            .iter()
            .find(|r| r.to_string().contains("geosite:geolocation-!cn"))
            .expect("builtin remote rule");
        assert!(rule.get("outboundTag").is_none());
        assert_eq!(rule["balancerTag"], json!(balancer_tag));
        assert_eq!(
            balancer_of(&built, &balancer_tag)["selector"],
            json!([built.outbound_tags[1]])
        );

        // Keyword pools on a builtin remote set ride the same path.
        let mut filter = build_builtin_remote_set(&BUILTIN_REMOTE_RULE_SETS[0]);
        filter.strategy = RuleSetStrategy::Filter;
        filter.smart_include = vec!["A-".into()];
        opts.rule_sets = vec![filter.clone()];
        let built = build_xray_config(&[a.clone(), c.clone()], &opts).expect("build");
        let rule = routing_rules(&built)
            .iter()
            .find(|r| r.to_string().contains("geosite:geolocation-!cn"))
            .unwrap();
        assert_eq!(rule["balancerTag"], json!(balancer_tag));
        assert_eq!(
            balancer_of(&built, &balancer_tag)["selector"],
            json!([built.outbound_tags[0]])
        );

        // Plain strategies are untouched: Direct keeps its outbound tag.
        let mut direct = build_builtin_remote_set(&BUILTIN_REMOTE_RULE_SETS[0]);
        direct.strategy = RuleSetStrategy::Direct;
        opts.rule_sets = vec![direct];
        let built = build_xray_config(&[a, c], &opts).expect("build");
        let rule = routing_rules(&built)
            .iter()
            .find(|r| r.to_string().contains("geosite:geolocation-!cn"))
            .unwrap();
        assert_eq!(rule["outboundTag"], "direct");
    }

    #[test]
    fn per_rule_subscription_pool_routes_through_balancer() {
        let a = sub_node("A-1", "a.example.com");
        let c = sub_node("B-1", "c.example.com");
        let mut rule = Rule::new(
            RuleType::DomainSuffix,
            "tv.com".into(),
            RuleTarget::Subscription,
            10,
        );
        rule.subscription_id = Some("sub-b".into());
        let mut set = RuleSet::new_user("mixed", vec![rule.clone()]);
        set.strategy = RuleSetStrategy::Smart;
        let mut opts = default_opts();
        opts.rule_sets = vec![set];
        opts.node_subscriptions = sub_map(&[(&a, "sub-a"), (&c, "sub-b")]);
        let built = build_xray_config(&[a, c], &opts).expect("build");

        let tv_rule = routing_rules(&built)
            .iter()
            .find(|r| r.to_string().contains("tv.com"))
            .expect("tv.com rule");
        assert!(tv_rule.get("outboundTag").is_none());
        assert_eq!(tv_rule["balancerTag"], json!(rule.smart_outbound_tag()));
        assert_eq!(
            balancer_of(&built, &rule.smart_outbound_tag())["selector"],
            json!([built.outbound_tags[1]])
        );
    }

    #[test]
    fn compound_subscription_set_routes_through_the_narrowed_balancer() {
        // Subscription + whitelist: A-1 / A-2 in sub-a, B-1 in sub-b; the
        // whitelist keeps a single member of sub-a.
        let a = sub_node("A-1", "a.example.com");
        let b = sub_node("A-2", "b.example.com");
        let c = sub_node("B-1", "c.example.com");
        let mut set = subscription_set("sub", "stream.tv");
        set.smart_include = vec!["A-2".into()];
        let balancer_tag = format!("filter-{}", &set.id[..set.id.len().min(12)]);
        let mut opts = default_opts();
        opts.rule_sets = vec![set];
        opts.node_subscriptions = sub_map(&[(&a, "sub-a"), (&b, "sub-a"), (&c, "sub-b")]);
        let built = build_xray_config(&[a.clone(), b.clone(), c.clone()], &opts).expect("build");
        let stream_rule = routing_rules(&built)
            .iter()
            .find(|r| r.to_string().contains("stream.tv"))
            .expect("stream.tv rule");
        assert_eq!(stream_rule["balancerTag"], json!(balancer_tag));
        assert_eq!(
            balancer_of(&built, &balancer_tag)["selector"],
            json!([built.outbound_tags[1]])
        );

        // Nothing in the subscription matches the keywords → no pool balancer,
        // the rule falls back to the main target.
        let mut set = subscription_set("sub", "stream.tv");
        set.smart_include = vec!["B-".into()];
        opts.rule_sets = vec![set];
        let built = build_xray_config(&[a, b, c], &opts).expect("build");
        assert!(
            !built.value.to_string().contains("filter-"),
            "no pool balancer for an empty pool"
        );
        let stream_rule = routing_rules(&built)
            .iter()
            .find(|r| r.to_string().contains("stream.tv"))
            .unwrap();
        assert_eq!(stream_rule["outboundTag"], built.selected_tag);
    }

    #[test]
    fn per_rule_compound_pool_routes_through_its_own_balancer() {
        let a = sub_node("A-1", "a.example.com");
        let b = sub_node("A-2", "b.example.com");
        let mut rule = Rule::new(
            RuleType::DomainSuffix,
            "tv.com".into(),
            RuleTarget::Subscription,
            10,
        );
        rule.subscription_id = Some("sub-a".into());
        rule.smart_include = vec!["A-2".into()];
        let mut set = RuleSet::new_user("mixed", vec![rule.clone()]);
        set.strategy = RuleSetStrategy::Smart;
        let mut opts = default_opts();
        opts.rule_sets = vec![set];
        opts.node_subscriptions = sub_map(&[(&a, "sub-a"), (&b, "sub-a")]);
        let built = build_xray_config(&[a, b], &opts).expect("build");
        let tv_rule = routing_rules(&built)
            .iter()
            .find(|r| r.to_string().contains("tv.com"))
            .expect("tv.com rule");
        assert_eq!(tv_rule["balancerTag"], json!(rule.smart_outbound_tag()));
        assert_eq!(
            balancer_of(&built, &rule.smart_outbound_tag())["selector"],
            json!([built.outbound_tags[1]])
        );
    }

    #[test]
    fn per_rule_smart_keyword_pool_routes_through_balancer() {
        // The user's real shape: a Smart-strategy set holding rules with
        // target=Smart and per-rule include keywords (e.g. chatgpt.com→新加坡).
        let sg = vless_node("新加坡-01", None);
        let hk = vless_node("香港-01", None);
        let us = vless_node("美国-01", None);
        let mut rule = Rule::new(
            RuleType::DomainSuffix,
            "chatgpt.com".into(),
            RuleTarget::Smart,
            10,
        );
        rule.smart_include = vec!["新加坡".into()];
        let mut set = RuleSet::new_user("AI · 智能", vec![rule]);
        set.strategy = RuleSetStrategy::Smart;
        let mut opts = default_opts();
        opts.rule_sets = vec![set];
        let built = build_xray_config(&[sg, hk, us], &opts).expect("build");

        let rules = built.value["routing"]["rules"].as_array().unwrap();
        let chatgpt = rules
            .iter()
            .find(|r| r.to_string().contains("chatgpt.com"))
            .expect("chatgpt rule");
        assert!(chatgpt.get("outboundTag").is_none());
        let balancer_tag = chatgpt["balancerTag"].as_str().unwrap().to_string();
        assert!(balancer_tag.starts_with("smart-"));

        let balancers = built.value["routing"]["balancers"].as_array().unwrap();
        let balancer = balancers
            .iter()
            .find(|b| b["tag"] == json!(balancer_tag))
            .expect("smart pool balancer");
        // Pool holds exactly the keyword-matched node(s).
        assert_eq!(balancer["selector"].as_array().unwrap().len(), 1);
        assert_eq!(balancer["selector"][0], json!(built.outbound_tags[0]));
        assert_eq!(balancer["strategy"]["type"], "leastPing");
        // Observatory up (auto_select off) so leastPing has probe data.
        assert!(built.value["observatory"].is_object());
    }

    #[test]
    fn per_rule_smart_empty_pool_falls_back_to_main_target() {
        let a = vless_node("nodeA", None);
        let mut rule = Rule::new(
            RuleType::DomainSuffix,
            "wtf.com".into(),
            RuleTarget::Smart,
            10,
        );
        rule.smart_include = vec!["不存在的关键词".into()];
        let mut set = RuleSet::new_user("smart", vec![rule]);
        set.strategy = RuleSetStrategy::Smart;
        let mut opts = default_opts();
        opts.rule_sets = vec![set];
        let built = build_xray_config(&[a], &opts).expect("build");
        let rules = built.value["routing"]["rules"].as_array().unwrap();
        let wtf = rules
            .iter()
            .find(|r| r.to_string().contains("wtf.com"))
            .unwrap();
        assert!(wtf.get("balancerTag").is_none());
        assert_eq!(wtf["outboundTag"], built.selected_tag);
        assert!(built.value.get("observatory").is_none());
    }

    #[test]
    fn hosts_map_into_dns() {
        let nodes = vec![vless_node("n", None)];
        let mut opts = default_opts();
        opts.dns.hosts.enabled = true;
        opts.dns.hosts.entries = vec![crate::domain::HostsEntry {
            id: "h1".into(),
            enabled: true,
            domain: "local.test".into(),
            addr: "10.0.0.8".into(),
        }];
        let built = build_xray_config(&nodes, &opts).expect("build");
        assert_eq!(built.value["dns"]["hosts"]["local.test"], "10.0.0.8");
    }

    #[test]
    fn bypass_lan_in_rule_mode_only() {
        let nodes = vec![vless_node("n", None)];
        let mut opts = default_opts();
        opts.bypass_lan = true;
        let built = build_xray_config(&nodes, &opts).expect("build");
        assert!(built.value.to_string().contains("geoip:private"));
        let mut opts_global = opts.clone();
        opts_global.outbound_mode = OutboundMode::Global;
        let built_g = build_xray_config(&nodes, &opts_global).expect("build");
        assert!(!built_g.value.to_string().contains("geoip:private"));
    }

    /// Live validation against a real xray binary (`xray run -test -c`):
    /// proves the generated document is accepted by the actual core, not just
    /// by our own JSON expectations. Ignored by default — requires the
    /// dev-tree bundled binary (run `scripts/fetch-bundled-xray-*` first):
    /// `cargo test --lib config::xray::tests::live_config_validates -- --ignored`
    #[test]
    #[ignore = "needs the bundled dev xray binary"]
    fn live_config_validates() {
        let bin = crate::core::find_bundled_core(None, CoreKind::Xray)
            .expect("bundled xray binary — run the fetch-bundled-xray script");
        let mut node = vless_node("live", Some("xtls-rprx-vision"));
        node.server = "127.0.0.1".into();
        node.port = 443;
        node.tls = Some(TlsConfig {
            enabled: true,
            server_name: Some("sni.example.com".into()),
            insecure: None,
            alpn: None,
            utls_fingerprint: Some("chrome".into()),
            // Valid-format x25519 key + hex shortId so reality config parses.
            reality_public_key: Some("a".repeat(43)),
            reality_short_id: Some("abcd0123".into()),
        });
        node.transport = Some(Transport::Grpc {
            service_name: Some("svc".into()),
        });
        // Second node: plain TLS + ws + skip-cert-verify — the combination
        // that once emitted the removed `allowInsecure` field and was
        // rejected at config load (regression guard).
        let mut tls_node = vless_node("live-ws", None);
        tls_node.server = "127.0.0.1".into();
        tls_node.port = 8443;
        tls_node.tls = Some(TlsConfig {
            enabled: true,
            server_name: Some("cdn.example.com".into()),
            insecure: Some(true),
            alpn: Some(vec!["http/1.1".into()]),
            utls_fingerprint: Some("chrome".into()),
            reality_public_key: None,
            reality_short_id: None,
        });
        tls_node.transport = Some(Transport::Ws {
            path: Some("/ws".into()),
            headers: None,
            max_early_data: None,
        });
        let nodes = vec![node, tls_node];
        let mut opts = default_opts();
        // Include a Filter (keyword-pool) set: the real binary must accept
        // the exact-tag selector balancer + balancerTag rule + observatory.
        let filter_rule = Rule::new(
            RuleType::DomainSuffix,
            "stream.tv".into(),
            RuleTarget::Smart,
            10,
        );
        let mut filter_set = RuleSet::new_user("pool", vec![filter_rule]);
        filter_set.strategy = RuleSetStrategy::Filter;
        filter_set.smart_include = vec!["live".into()];
        opts.rule_sets = vec![filter_set];
        let built = build_xray_config(&nodes, &opts).expect("build");

        let tmp = std::env::temp_dir().join(format!(
            "satelite-xray-live-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&tmp, serde_json::to_vec(&built.value).unwrap()).unwrap();
        let output = std::process::Command::new(&bin)
            .args(["run", "-test", "-c"])
            .arg(&tmp)
            .output()
            .expect("spawn xray");
        let _ = std::fs::remove_file(&tmp);
        assert!(
            output.status.success(),
            "xray run -test rejected the generated config:\n{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    // ---- live full-pipeline / full-matrix validation -----------------------

    /// Runs `xray run -test -c` on a generated config document and returns the
    /// core's complaint (stdout+stderr) on failure.
    fn xray_test_accepts(bin: &std::path::Path, config: &Value) -> Result<(), String> {
        let tmp = std::env::temp_dir().join(format!(
            "satelite-xray-matrix-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&tmp, serde_json::to_vec(config).unwrap()).unwrap();
        let output = std::process::Command::new(bin)
            .args(["run", "-test", "-c"])
            .arg(&tmp)
            .output()
            .map_err(|e| format!("spawn xray: {e}"))?;
        let _ = std::fs::remove_file(&tmp);
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ))
        }
    }

    /// Subscription pools against the real core: a whole-set pool and a
    /// per-rule pool inside a Mixed set both become leastPing balancers.
    /// `run -test` does not resolve tag references (the unit tests pin those
    /// down), but it proves the balancer + observatory + rule shape loads.
    /// `cargo test --lib config::xray::tests::live_subscription_pool_config_validates -- --ignored`
    #[test]
    #[ignore = "needs the bundled dev xray binary"]
    fn live_subscription_pool_config_validates() {
        let bin = crate::core::find_bundled_core(None, CoreKind::Xray)
            .expect("bundled xray binary — run the fetch-bundled-xray script");
        // Loopback servers, one port per node so the computed ids stay apart.
        // The fixture's REALITY key is a placeholder the real parser rejects —
        // swap in a valid-format x25519 key like `live_config_validates`.
        let pool_node = |name: &str, port: u16| {
            let mut node = vless_node(name, None);
            node.server = "127.0.0.1".into();
            node.port = port;
            if let Some(tls) = node.tls.as_mut() {
                tls.reality_public_key = Some("a".repeat(43));
            }
            node.with_computed_id()
        };
        let a = pool_node("A-1", 443);
        let b = pool_node("A-2", 8443);
        let c = pool_node("B-1", 9443);
        let mut per_rule = Rule::new(
            RuleType::DomainSuffix,
            "tv.com".into(),
            RuleTarget::Subscription,
            10,
        );
        per_rule.subscription_id = Some("sub-b".into());
        let mut mixed = RuleSet::new_user("mixed", vec![per_rule.clone()]);
        mixed.strategy = RuleSetStrategy::Smart;
        // A builtin remote set (geodata matcher) routed through a subscription
        // pool as well: its rule carries a balancerTag instead of a tag.
        let mut builtin =
            crate::domain::build_builtin_remote_set(&crate::domain::BUILTIN_REMOTE_RULE_SETS[0]);
        builtin.strategy = RuleSetStrategy::Subscription;
        builtin.subscription_id = Some("sub-a".into());
        // The whole-set pool is keyword-narrowed (compound subscription +
        // whitelist): one member instead of sub-a's two.
        let mut set = subscription_set("sub", "stream.tv");
        set.smart_include = vec!["A-1".into()];
        let mut opts = default_opts();
        opts.rule_sets = vec![set, mixed, builtin];
        opts.node_subscriptions = sub_map(&[(&a, "sub-a"), (&b, "sub-a"), (&c, "sub-b")]);
        let built = build_xray_config(&[a, b, c], &opts).expect("build");
        let balancers = built.value["routing"]["balancers"].as_array().unwrap();
        assert_eq!(balancers.len(), 3, "one balancer per subscription pool");
        assert!(built.value["observatory"].is_object());

        xray_test_accepts(&bin, &built.value)
            .expect("xray run -test accepts the subscription pools");
    }

    /// Full share-link pipeline against the real core: real-world shaped
    /// links (the edgetunnel vless+xhttp field report is why this exists) →
    /// URI parser → model → generator → `xray run -test -c`. A regression in
    /// any layer — a dropped query param, a renamed streamSettings field, a
    /// config the core no longer accepts — fails here with the core's own
    /// error text.
    /// `cargo test --lib config::xray::tests::live_share_link_pipeline_validates -- --ignored`
    #[test]
    #[ignore = "needs the bundled dev xray binary"]
    fn live_share_link_pipeline_validates() {
        let bin = crate::core::find_bundled_core(None, CoreKind::Xray)
            .expect("bundled xray binary — run the fetch-bundled-xray script");
        let links: &[&str] = &[
            // edgetunnel (CF workers) vless + xhttp + TLS — the reported
            // combo, including the v2rayN-style base64url `extra` tunables.
            "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@edgetunnel.example-workers.dev:443?encryption=none&security=tls&sni=edgetunnel.example-workers.dev&fp=chrome&type=xhttp&host=edgetunnel.example-workers.dev&path=%2Fupload&mode=auto&extra=eyJ4UGFkZGluZ0J5dGVzIjoiMTAwLTEwMDAiLCJub0dSUENIZWFkZXIiOnRydWV9#CF-XHTTP",
            // vless + ws + TLS CDN shape (early-data path param kept verbatim).
            "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@cdn.example.com:443?encryption=none&security=tls&sni=cdn.example.com&fp=chrome&type=ws&host=cdn.example.com&path=%2Fws%3Fed%3D2048#CF-WS",
            // vless + httpupgrade.
            "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@hu.example.com:443?encryption=none&security=tls&sni=hu.example.com&type=httpupgrade&host=hu.example.com&path=%2Fhu#VLESS-HU",
            // trojan + grpc + TLS.
            "trojan://pw123@example.com:443?security=tls&sni=example.com&type=grpc&serviceName=svc#TR-GRPC",
            // ss SIP002 userinfo form.
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.com:8388#SS-BASE64",
        ];
        for link in links {
            let parsed = crate::subscription::parse_single_uri(link, None)
                .unwrap_or_else(|e| panic!("parse failed for {link}: {e:?}"));
            let node = parsed.nodes.first().cloned().expect("one parsed node");
            let built = build_xray_config(&[node], &default_opts())
                .unwrap_or_else(|e| panic!("build failed for {link}: {e:?}"));
            if let Err(core_err) = xray_test_accepts(&bin, &built.value) {
                panic!("xray run -test rejected the config for {link}:\n{core_err}");
            }
        }
    }

    /// Full protocol × transport × security matrix against the real core.
    /// Every combination the generator claims to support must be accepted by
    /// `xray run -test`; combinations the generator must reject fail the build
    /// with a single node; combinations the core rejects are pinned as
    /// `CoreReject` so the table documents them (and flips loudly if a future
    /// Xray starts accepting them).
    /// `cargo test --lib config::xray::tests::live_all_protocol_matrix_validates -- --ignored`
    #[test]
    #[ignore = "needs the bundled dev xray binary"]
    fn live_all_protocol_matrix_validates() {
        let bin = crate::core::find_bundled_core(None, CoreKind::Xray)
            .expect("bundled xray binary — run the fetch-bundled-xray script");

        enum Expect {
            /// Generator emits it and the core accepts it.
            Valid,
            /// Generator refuses (node skipped → single-node build errors).
            GenReject,
            /// Generator emits it; the core refuses at config load. Pinned so
            /// the breakage is visible instead of silent.
            CoreReject,
        }

        fn plain_tls() -> Option<TlsConfig> {
            Some(TlsConfig {
                enabled: true,
                server_name: Some("sni.example.com".into()),
                insecure: None,
                alpn: None,
                utls_fingerprint: None,
                reality_public_key: None,
                reality_short_id: None,
            })
        }
        fn chrome_tls(alpn: Option<Vec<String>>, insecure: bool) -> Option<TlsConfig> {
            Some(TlsConfig {
                enabled: true,
                server_name: Some("sni.example.com".into()),
                insecure: insecure.then_some(true),
                alpn,
                utls_fingerprint: Some("chrome".into()),
                reality_public_key: None,
                reality_short_id: None,
            })
        }
        fn reality_tls() -> Option<TlsConfig> {
            Some(TlsConfig {
                enabled: true,
                server_name: Some("sni.example.com".into()),
                insecure: None,
                alpn: None,
                utls_fingerprint: Some("chrome".into()),
                // 43-char base64url-shaped x25519 key + hex shortId (same
                // shapes as live_config_validates uses successfully).
                reality_public_key: Some("a".repeat(43)),
                reality_short_id: Some("abcd0123".into()),
            })
        }
        fn transports(mode: Option<&str>) -> Vec<(&'static str, Option<Transport>)> {
            vec![
                ("tcp", None),
                (
                    "ws",
                    Some(Transport::Ws {
                        path: Some("/ws?ed=2048".into()),
                        headers: Some(
                            [("Host".to_string(), "cdn.example.com".to_string())]
                                .into_iter()
                                .collect(),
                        ),
                        max_early_data: Some(2048),
                    }),
                ),
                (
                    "grpc",
                    Some(Transport::Grpc {
                        service_name: Some("svc".into()),
                    }),
                ),
                // v26 removed the h2/http transport at config load
                // (infra/conf TransportProtocol.Build → PrintRemovedFeatureError);
                // the generator rejects such nodes (GenReject below), same
                // contract as REALITY over ws/httpupgrade.
                (
                    "http",
                    Some(Transport::Http {
                        path: Some("/h2".into()),
                        host: Some(vec!["h2.example.com".into()]),
                    }),
                ),
                (
                    "httpupgrade",
                    Some(Transport::HttpUpgrade {
                        path: Some("/hu".into()),
                        host: Some("hu.example.com".into()),
                    }),
                ),
                (
                    "xhttp",
                    Some(Transport::Xhttp {
                        path: Some("/upload".into()),
                        host: Some("cdn.example.com".into()),
                        mode: mode.map(str::to_string),
                        extra: None,
                    }),
                ),
            ]
        }
        fn node(
            name: &str,
            protocol: ProtocolConfig,
            proto: Protocol,
            transport: Option<Transport>,
            tls: Option<TlsConfig>,
        ) -> ProxyNode {
            ProxyNode {
                id: String::new(),
                name: name.into(),
                protocol: proto,
                server: "example.com".into(),
                port: 443,
                tls,
                transport,
                udp: None,
                config: protocol,
                source: None,
                raw: None,
                latency_ms: None,
                latency_at: None,
                server_dns: None,
            }
            .with_computed_id()
        }
        fn vmess_cfg() -> ProtocolConfig {
            ProtocolConfig::Vmess {
                uuid: "d342d11e-d424-4583-b36e-524ab1f0afa4".into(),
                alter_id: 0,
                security: "auto".into(),
            }
        }
        fn vless_cfg(flow: Option<&str>) -> ProtocolConfig {
            ProtocolConfig::Vless {
                uuid: "d342d11e-d424-4583-b36e-524ab1f0afa4".into(),
                flow: flow.map(str::to_string),
                packet_encoding: "xudp".into(),
            }
        }
        fn trojan_cfg() -> ProtocolConfig {
            ProtocolConfig::Trojan {
                password: "pw".into(),
            }
        }
        fn ss_cfg(plugin: bool) -> ProtocolConfig {
            ProtocolConfig::Shadowsocks {
                method: "aes-256-gcm".into(),
                password: "password".into(),
                plugin: plugin.then(|| "obfs-local".into()),
                plugin_opts: plugin.then(|| "obfs=http".into()),
                shadow_tls: None,
            }
        }

        // (label, node, expectation)
        let mut combos: Vec<(String, ProxyNode, Expect)> = Vec::new();

        // vmess across every transport (TLS) + plain tcp without TLS.
        for (tname, transport) in transports(Some("auto")) {
            let expect = if tname == "http" {
                // Xray v26 removed the h2 transport; generator must refuse.
                Expect::GenReject
            } else {
                Expect::Valid
            };
            combos.push((
                format!("vmess+{tname}+tls"),
                node(
                    &format!("vm-{tname}"),
                    vmess_cfg(),
                    Protocol::Vmess,
                    transport,
                    plain_tls(),
                ),
                expect,
            ));
        }
        combos.push((
            "vmess+tcp+plain".into(),
            node("vm-plain", vmess_cfg(), Protocol::Vmess, None, None),
            Expect::Valid,
        ));

        // vless: flow=vision with REALITY (tcp) and TLS; all transports with
        // TLS; xhttp also with REALITY and with security=none; ALPN pair +
        // skip-cert-verify on ws.
        combos.push((
            "vless+tcp+reality+vision".into(),
            node(
                "vl-rv",
                vless_cfg(Some("xtls-rprx-vision")),
                Protocol::Vless,
                None,
                reality_tls(),
            ),
            Expect::Valid,
        ));
        combos.push((
            "vless+tcp+tls+vision".into(),
            node(
                "vl-vis",
                vless_cfg(Some("xtls-rprx-vision")),
                Protocol::Vless,
                None,
                plain_tls(),
            ),
            Expect::Valid,
        ));
        for (tname, transport) in transports(None) {
            let expect = if tname == "http" {
                // Xray v26 removed the h2 transport; generator must refuse.
                Expect::GenReject
            } else {
                Expect::Valid
            };
            combos.push((
                format!("vless+{tname}+tls"),
                node(
                    &format!("vl-{tname}"),
                    vless_cfg(None),
                    Protocol::Vless,
                    transport,
                    plain_tls(),
                ),
                expect,
            ));
        }
        combos.push((
            "vless+xhttp+reality".into(),
            node(
                "vl-xh-rv",
                vless_cfg(None),
                Protocol::Vless,
                Some(Transport::Xhttp {
                    path: Some("/upload".into()),
                    host: Some("cdn.example.com".into()),
                    mode: None,
                    extra: None,
                }),
                reality_tls(),
            ),
            Expect::Valid,
        ));
        combos.push((
            "vless+xhttp+plain".into(),
            node(
                "vl-xh-plain",
                vless_cfg(None),
                Protocol::Vless,
                Some(Transport::Xhttp {
                    path: Some("/upload".into()),
                    host: Some("cdn.example.com".into()),
                    mode: None,
                    extra: None,
                }),
                None,
            ),
            Expect::Valid,
        ));
        combos.push((
            "vless+xhttp+tls+fp-alpn-insecure".into(),
            node(
                "vl-xh-fp",
                vless_cfg(None),
                Protocol::Vless,
                Some(Transport::Xhttp {
                    path: Some("/upload".into()),
                    host: Some("cdn.example.com".into()),
                    mode: Some("auto".into()),
                    extra: None,
                }),
                chrome_tls(Some(vec!["h2".into(), "http/1.1".into()]), true),
            ),
            Expect::Valid,
        ));
        // v2rayN-style tunables: a valid JSON object must survive into
        // xhttpSettings.extra and the core must accept it.
        combos.push((
            "vless+xhttp+tls+extra".into(),
            node(
                "vl-xh-extra",
                vless_cfg(None),
                Protocol::Vless,
                Some(Transport::Xhttp {
                    path: Some("/upload".into()),
                    host: Some("cdn.example.com".into()),
                    mode: None,
                    extra: Some(r#"{"xPaddingBytes":"100-1000","noGRPCHeader":true}"#.into()),
                }),
                plain_tls(),
            ),
            Expect::Valid,
        ));
        // Generator passes an unknown mode through verbatim; the core refuses
        // it at config load ("unsupported mode") — pinned, not silent.
        combos.push((
            "vless+xhttp+tls+bad-mode".into(),
            node(
                "vl-xh-bad",
                vless_cfg(None),
                Protocol::Vless,
                Some(Transport::Xhttp {
                    path: Some("/upload".into()),
                    host: Some("cdn.example.com".into()),
                    mode: Some("bogus".into()),
                    extra: None,
                }),
                plain_tls(),
            ),
            Expect::CoreReject,
        ));
        // All four documented xhttp modes must be accepted.
        for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
            combos.push((
                format!("vless+xhttp+tls+{mode}"),
                node(
                    &format!("vl-xh-{mode}"),
                    vless_cfg(None),
                    Protocol::Vless,
                    Some(Transport::Xhttp {
                        path: Some("/upload".into()),
                        host: Some("cdn.example.com".into()),
                        mode: Some(mode.into()),
                        extra: None,
                    }),
                    plain_tls(),
                ),
                Expect::Valid,
            ));
        }

        // trojan across transports (trojan implies TLS at the server, the
        // generator still emits whatever streamSettings say).
        for (tname, transport) in transports(None) {
            let expect = if tname == "http" {
                // Xray v26 removed the h2 transport; generator must refuse.
                Expect::GenReject
            } else {
                Expect::Valid
            };
            combos.push((
                format!("trojan+{tname}+tls"),
                node(
                    &format!("tr-{tname}"),
                    trojan_cfg(),
                    Protocol::Trojan,
                    transport,
                    plain_tls(),
                ),
                expect,
            ));
        }

        // shadowsocks: plain, with ws (no TLS), with SIP003 plugin (warned and
        // dropped by the generator), and xhttp+TLS.
        combos.push((
            "ss+tcp+plain".into(),
            node("ss-plain", ss_cfg(false), Protocol::Shadowsocks, None, None),
            Expect::Valid,
        ));
        combos.push((
            "ss+ws+plain".into(),
            node(
                "ss-ws",
                ss_cfg(false),
                Protocol::Shadowsocks,
                Some(Transport::Ws {
                    path: Some("/ws".into()),
                    headers: None,
                    max_early_data: None,
                }),
                None,
            ),
            Expect::Valid,
        ));
        combos.push((
            "ss+tcp+plain+plugin-dropped".into(),
            node("ss-plugin", ss_cfg(true), Protocol::Shadowsocks, None, None),
            Expect::Valid,
        ));
        combos.push((
            "ss+xhttp+tls".into(),
            node(
                "ss-xh",
                ss_cfg(false),
                Protocol::Shadowsocks,
                Some(Transport::Xhttp {
                    path: Some("/upload".into()),
                    host: Some("cdn.example.com".into()),
                    mode: None,
                    extra: None,
                }),
                plain_tls(),
            ),
            Expect::Valid,
        ));

        // socks5 / http proxies.
        combos.push((
            "socks5+tcp+plain".into(),
            node(
                "sx-plain",
                ProtocolConfig::Socks5 {
                    username: Some("u".into()),
                    password: Some("p".into()),
                },
                Protocol::Socks5,
                None,
                None,
            ),
            Expect::Valid,
        ));
        combos.push((
            "http+tcp+plain".into(),
            node(
                "hp-plain",
                ProtocolConfig::Http {
                    username: Some("u".into()),
                    password: Some("p".into()),
                    path: None,
                },
                Protocol::Http,
                None,
                None,
            ),
            Expect::Valid,
        ));

        // hysteria2: no obfs → the hysteria transport with its own settings;
        // obfs must be refused by the generator.
        combos.push((
            "hysteria2+plain".into(),
            node(
                "hy2-plain",
                ProtocolConfig::Hysteria2 {
                    password: "pw".into(),
                    up_mbps: None,
                    down_mbps: None,
                    obfs: None,
                    obfs_password: None,
                },
                Protocol::Hysteria2,
                None,
                None,
            ),
            Expect::Valid,
        ));
        combos.push((
            "hysteria2+obfs+genreject".into(),
            node(
                "hy2-obfs",
                ProtocolConfig::Hysteria2 {
                    password: "pw".into(),
                    up_mbps: None,
                    down_mbps: None,
                    obfs: Some("salamander".into()),
                    obfs_password: Some("ob".into()),
                },
                Protocol::Hysteria2,
                None,
                None,
            ),
            Expect::GenReject,
        ));

        // wireguard: well-formed key material.
        combos.push((
            "wireguard+plain".into(),
            node(
                "wg-plain",
                ProtocolConfig::WireGuard {
                    local_address: vec!["172.16.0.2/32".into()],
                    private_key: "a".repeat(43) + "=",
                    peer_public_key: "b".repeat(43) + "=",
                    pre_shared_key: None,
                    reserved: vec![1, 2, 3],
                    mtu: Some(1420),
                },
                Protocol::WireGuard,
                None,
                None,
            ),
            Expect::Valid,
        ));

        // Protocols Xray cannot serve at all: generator must refuse.
        for (label, cfg, proto) in [
            (
                "tuic",
                ProtocolConfig::Tuic {
                    uuid: "d342d11e-d424-4583-b36e-524ab1f0afa4".into(),
                    password: "pw".into(),
                    congestion_control: Some("bbr".into()),
                    udp_relay_mode: None,
                    zero_rtt_handshake: false,
                },
                Protocol::Tuic,
            ),
            (
                "masque",
                ProtocolConfig::Masque {
                    private_key: "k".into(),
                    public_key: "pk".into(),
                    ip: Some("172.19.0.2/32".into()),
                    ipv6: None,
                    mtu: None,
                    network: None,
                    congestion_controller: None,
                },
                Protocol::Masque,
            ),
        ] {
            combos.push((
                format!("{label}+genreject"),
                node(label, cfg, proto, None, plain_tls()),
                Expect::GenReject,
            ));
        }

        // REALITY + transports it cannot ride: generator must refuse.
        for (tname, transport) in [
            (
                "ws",
                Some(Transport::Ws {
                    path: Some("/ws".into()),
                    headers: None,
                    max_early_data: None,
                }),
            ),
            (
                "httpupgrade",
                Some(Transport::HttpUpgrade {
                    path: Some("/hu".into()),
                    host: None,
                }),
            ),
        ] {
            combos.push((
                format!("vless+{tname}+reality+genreject"),
                node(
                    &format!("vl-rv-{tname}"),
                    vless_cfg(None),
                    Protocol::Vless,
                    transport,
                    reality_tls(),
                ),
                Expect::GenReject,
            ));
        }

        let total = combos.len();
        let mut failures: Vec<String> = Vec::new();
        for (label, node, expect) in &combos {
            let built = build_xray_config(std::slice::from_ref(node), &default_opts());
            match (expect, built) {
                (Expect::GenReject, Ok(b)) => {
                    // Escaped rejection: the node produced a valid config.
                    failures.push(format!(
                        "{label}: expected generator refusal, core ACCEPTED it"
                    ));
                    let _ = &b;
                }
                (Expect::GenReject, Err(_)) => {}
                (_, Err(e)) => {
                    failures.push(format!("{label}: build failed unexpectedly: {e:?}"));
                }
                (expect, Ok(built)) => {
                    let accepted = xray_test_accepts(&bin, &built.value);
                    match (expect, accepted) {
                        (Expect::Valid, Err(core_err)) => failures.push(format!(
                            "{label}: core rejected a combo we deem valid:\n{core_err}"
                        )),
                        (Expect::CoreReject, Ok(())) => failures.push(format!(
                            "{label}: core ACCEPTED a combo pinned as rejected — update the table"
                        )),
                        _ => {}
                    }
                }
            }
        }
        assert!(
            failures.is_empty(),
            "{}/{} matrix combos disagree with the core:\n{}",
            failures.len(),
            total,
            failures.join("\n---\n")
        );
    }

    // ---- Xray sidecar companion config ------------------------------------

    #[test]
    fn sidecar_config_maps_each_inbound_to_its_node() {
        let mut a = vless_node("a", None);
        a.id = "aaaa".into();
        let mut b = vless_node("b", None);
        b.id = "bbbb".into();
        let entries = vec![(a, 20890u16), (b, 20891)];
        let built = build_xray_sidecar_config(&entries, false).expect("build");
        let v = &built.value;

        // One loopback mixed inbound per node, 1:1 with the plan ports.
        let inbounds = v["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 2);
        assert_eq!(inbounds[0]["listen"], "127.0.0.1");
        assert_eq!(inbounds[0]["port"], 20890);
        assert_eq!(inbounds[0]["tag"], "in-sc-20890");
        assert_eq!(inbounds[1]["port"], 20891);

        // Per-inbound dispatch rule + a final fallback to the first node.
        let rules = v["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0]["inboundTag"], json!(["in-sc-20890"]));
        assert_eq!(rules[0]["outboundTag"], built.outbound_tags[0]);
        assert_eq!(rules[2]["outboundTag"], built.selected_tag);

        // Minimal document: no metrics/dns module, no geodata references —
        // the sidecar must start without the geosite/geoip assets.
        assert!(v.get("metrics").is_none());
        assert!(v.get("dns").is_none());
        assert!(!v.to_string().contains("geosite"));
        assert!(!v.to_string().contains("geoip"));
    }

    #[test]
    fn sidecar_config_empty_entries_error() {
        assert!(build_xray_sidecar_config(&[], false).is_err());
    }

    /// Live validation of the sidecar companion config (same harness as
    /// `live_config_validates`). Needs the bundled dev xray binary:
    /// `cargo test --lib config::xray::tests::live_sidecar_config_validates -- --ignored`
    #[test]
    #[ignore = "needs the bundled dev xray binary"]
    fn live_sidecar_config_validates() {
        let bin = crate::core::find_bundled_core(None, CoreKind::Xray)
            .expect("bundled xray binary — run the fetch-bundled-xray script");
        // Valid-format x25519 key (43 chars base64url) so the REALITY parser
        // accepts it — same fixture discipline as live_config_validates.
        let mut node = vless_node("live", None);
        node.tls = Some(TlsConfig {
            enabled: true,
            server_name: Some("sni.example.com".into()),
            insecure: None,
            alpn: None,
            utls_fingerprint: Some("chrome".into()),
            reality_public_key: Some("a".repeat(43)),
            reality_short_id: Some("abcd0123".into()),
        });
        let entries = vec![(node, 20890u16)];
        let built = build_xray_sidecar_config(&entries, false).expect("build");

        let tmp = std::env::temp_dir().join(format!(
            "satelite-xray-sidecar-live-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&tmp, serde_json::to_vec(&built.value).unwrap()).unwrap();
        let output = std::process::Command::new(&bin)
            .args(["run", "-test", "-c"])
            .arg(&tmp)
            .output()
            .expect("spawn xray");
        let _ = std::fs::remove_file(&tmp);
        assert!(
            output.status.success(),
            "xray run -test rejected the sidecar config:\n{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
    #[test]
    fn tls_fragment_wires_dialer_proxy_only_on_tls_bearing_nodes() {
        let tls_node = vless_node("n1", None); // REALITY + tcp
        let plain_node = {
            let mut n = vless_node("n2", None);
            n.tls = None;
            n.id = String::new();
            n.with_computed_id()
        };
        let nodes = vec![tls_node, plain_node];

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
        };

        // Off (default): no fragment wiring.
        let built = build_xray_config(&nodes, &base()).expect("build");
        assert!(built.value["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|ob| {
                ob.get("streamSettings")
                    .and_then(|s| s.get("sockopt"))
                    .is_none()
            }));

        // On: TLS node dials through fragment-out; plain node untouched;
        // the freedom fragment outbound exists.
        let opts = {
            let mut o = base();
            o.tls_fragment_xray = true;
            o
        };
        let built = build_xray_config(&nodes, &opts).expect("build");
        let outbounds = built.value["outbounds"].as_array().unwrap();
        let frag = outbounds
            .iter()
            .find(|ob| ob["tag"] == "fragment-out")
            .expect("fragment-out freedom outbound");
        assert_eq!(frag["protocol"], "freedom");
        assert_eq!(frag["settings"]["fragment"]["packets"], "tlshello");
        let mut wired = 0;
        for ob in outbounds {
            if let Some(sock) = ob.get("streamSettings").and_then(|s| s.get("sockopt")) {
                assert_eq!(sock["dialerProxy"], "fragment-out");
                let sec = ob["streamSettings"]["security"].as_str().unwrap_or("");
                assert!(
                    sec == "tls" || sec == "reality",
                    "only TLS-bearing nodes dial through fragment-out"
                );
                wired += 1;
            }
        }
        assert_eq!(wired, 1, "exactly the TLS-bearing node is wired");

        // Sidecar inherits the setting for its delegated nodes.
        let entries = vec![(vless_node("s1", None), 21301u16)];
        let built = build_xray_sidecar_config(&entries, true).expect("sidecar build");
        let outbounds = built.value["outbounds"].as_array().unwrap();
        assert!(outbounds.iter().any(|ob| ob["tag"] == "fragment-out"));
        assert!(outbounds.iter().any(|ob| ob
            .get("streamSettings")
            .and_then(|s| s.get("sockopt"))
            .and_then(|k| k.get("dialerProxy"))
            .map(|v| v == "fragment-out")
            .unwrap_or(false)));
    }

    // A private-domain airport declares its own resolvers for node servers.
    // Xray resolves an outbound's server address through its built-in DNS
    // only when the outbound asks (`sockopt.domainStrategy`), and the
    // built-in DNS must then carry a server for that name.
    #[test]
    fn hinted_node_resolves_its_server_through_the_builtin_dns() {
        use crate::domain::ServerDns;
        let mut hinted = vless_node("hinted", None);
        hinted.server = "edge.node".into();
        hinted.server_dns = ServerDns::new(
            vec![
                "https://pb-dns.example.com:8443/dns-query/t0ken#DIRECT".into(),
                "tcp://192.0.2.10:39321".into(),
            ],
            None,
        );
        let mut pinned = vless_node("pinned", None);
        pinned.server = "pinned.edge.node".into();
        pinned.server_dns = ServerDns::new(
            vec!["tcp://192.0.2.10:39321".into()],
            Some("192.0.2.11".into()),
        );
        let plain = vless_node("plain", None);
        let mut bare_tcp = vless_node("bare-tcp", None);
        bare_tcp.tls = None;
        let baseline =
            build_xray_config(&[plain.clone(), bare_tcp.clone()], &default_opts()).unwrap();
        let built = build_xray_config(&[hinted, pinned, plain, bare_tcp], &default_opts()).unwrap();

        let servers = built.value["dns"]["servers"].as_array().unwrap();
        let private: Vec<&Value> = servers
            .iter()
            .filter(|server| server["tag"] == "direct-dns" && server.get("domains").is_some())
            .collect();
        // Rank by rank: the first choice of every node before any second
        // choice (Xray tries matching servers in order).
        assert_eq!(
            private
                .iter()
                .map(|server| server["address"].clone())
                .collect::<Vec<_>>(),
            vec![
                json!("tcp://192.0.2.10:39321"),
                json!("https://pb-dns.example.com:8443/dns-query/t0ken"),
            ]
        );
        for server in &private {
            assert_eq!(server["domains"], json!(["edge.node"]));
            assert_eq!(
                server["skipFallback"],
                json!(true),
                "never a fallback for other names"
            );
        }
        assert_eq!(
            servers.len(),
            baseline.value["dns"]["servers"].as_array().unwrap().len() + 2
        );
        assert_eq!(
            built.value["dns"]["hosts"]["pinned.edge.node"],
            json!("192.0.2.11")
        );

        // Outbounds are told apart by the server they dial: the fixture
        // nodes share no id, so tags are only meaningful inside the build.
        fn outbound_for<'a>(built: &'a BuiltConfig, server: &str) -> &'a Value {
            built.value["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|outbound| {
                    outbound["protocol"] == "vless"
                        && outbound["settings"]["vnext"][0]["address"] == server
                })
                .unwrap_or_else(|| panic!("outbound dialing {server} emitted"))
        }
        assert_eq!(
            outbound_for(&built, "edge.node")["streamSettings"]["sockopt"]["domainStrategy"],
            json!("UseIP")
        );
        // A pinned address resolves through the built-in DNS as well.
        assert_eq!(
            outbound_for(&built, "pinned.edge.node")["streamSettings"]["sockopt"]["domainStrategy"],
            json!("UseIP")
        );
        // Nodes without a hint are untouched.
        assert_eq!(
            outbound_for(&built, "example.com")
                .get("streamSettings")
                .and_then(|stream| stream.get("sockopt")),
            None
        );

        // A plain TCP node without TLS has no streamSettings object at all —
        // the strategy creates one when the node carries a hint, and only
        // then.
        let mut bare_hinted = vless_node("bare-hinted", None);
        bare_hinted.tls = None;
        bare_hinted.server = "bare.edge.node".into();
        bare_hinted.server_dns = ServerDns::new(vec!["tcp://192.0.2.10:39321".into()], None);
        let built = build_xray_config(&[bare_hinted], &default_opts()).unwrap();
        assert_eq!(
            built.value["outbounds"][0]["streamSettings"],
            json!({ "sockopt": { "domainStrategy": "UseIP" } })
        );
        let mut bare_plain = vless_node("bare-plain", None);
        bare_plain.tls = None;
        let built = build_xray_config(&[bare_plain], &default_opts()).unwrap();
        assert!(built.value["outbounds"][0].get("streamSettings").is_none());
    }

    #[test]
    fn sidecar_gains_a_minimal_dns_module_only_when_needed() {
        use crate::domain::ServerDns;
        let plain = vless_node("plain", None);
        let bare = build_xray_sidecar_config(&[(plain, 20890u16)], false).unwrap();
        assert!(bare.value.get("dns").is_none());
        assert!(!bare.value["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|outbound| outbound["tag"] == "direct"));

        let mut hinted = vless_node("hinted", None);
        hinted.server = "edge.node".into();
        hinted.server_dns = ServerDns::new(vec!["tcp://192.0.2.10:39321".into()], None);
        let tag = outbound_tag(&hinted);
        let built = build_xray_sidecar_config(&[(hinted, 20890u16)], false).unwrap();
        let dns = &built.value["dns"];
        assert_eq!(dns["tag"], json!("dns-module"));
        assert_eq!(
            dns["servers"],
            json!([{
                "address": "tcp://192.0.2.10:39321",
                "domains": ["edge.node"],
                "skipFallback": true,
                "tag": "direct-dns",
            }])
        );
        let outbounds = built.value["outbounds"].as_array().unwrap();
        // The freedom outbound goes last: the first node stays the default.
        assert_eq!(outbounds.last().unwrap()["tag"], json!("direct"));
        assert_eq!(outbounds.last().unwrap()["protocol"], json!("freedom"));
        assert_eq!(outbounds[0]["tag"], json!(tag));
        assert_eq!(
            outbounds[0]["streamSettings"]["sockopt"]["domainStrategy"],
            json!("UseIP")
        );
        let rules = built.value["routing"]["rules"].as_array().unwrap();
        // Resolver traffic egresses direct, ahead of the catch-all rule.
        assert_eq!(rules[rules.len() - 2]["inboundTag"], json!(["direct-dns"]));
        assert_eq!(rules[rules.len() - 2]["outboundTag"], json!("direct"));
        assert_eq!(rules[rules.len() - 1]["outboundTag"], json!(tag));
    }

    /// Real Xray must accept the emitted DNS server addresses (every
    // transport we can emit) in both configs.
    /// `cargo test --lib config::xray::tests::live_server_dns_validates -- --ignored`
    #[test]
    #[ignore = "needs the bundled dev xray binary"]
    fn live_server_dns_validates() {
        use crate::domain::ServerDns;
        let bin = crate::core::find_bundled_core(None, CoreKind::Xray)
            .expect("bundled xray binary — run the fetch-bundled-xray script");
        // Valid-format x25519 key so the REALITY parser accepts it — same
        // fixture discipline as the other live tests.
        let live_node = |name: &str| {
            let mut node = vless_node(name, None);
            if let Some(tls) = node.tls.as_mut() {
                tls.reality_public_key = Some("a".repeat(43));
            }
            node
        };
        let mut hinted = live_node("hinted");
        hinted.server = "edge.node".into();
        hinted = hinted.with_computed_id();
        hinted.server_dns = ServerDns::new(
            vec![
                "https://pb-dns.example.com:8443/dns-query/t0ken#DIRECT".into(),
                "tcp://192.0.2.10:39321".into(),
                "1.1.1.1:5353".into(),
                "tls://dot.example.com".into(),
                "quic://doq.example.com:853".into(),
            ],
            None,
        );
        let mut pinned = live_node("pinned");
        pinned.server = "pinned.edge.node".into();
        pinned = pinned.with_computed_id();
        pinned.server_dns = ServerDns::new(Vec::new(), Some("192.0.2.11".into()));
        let main = build_xray_config(&[hinted.clone(), pinned.clone()], &default_opts())
            .expect("main build");
        if let Err(core_err) = xray_test_accepts(&bin, &main.value) {
            panic!("xray run -test rejected the main config:\n{core_err}");
        }
        let side = build_xray_sidecar_config(&[(hinted, 20890u16), (pinned, 20891u16)], false)
            .expect("sidecar build");
        if let Err(core_err) = xray_test_accepts(&bin, &side.value) {
            panic!("xray run -test rejected the sidecar config:\n{core_err}");
        }
    }
}
