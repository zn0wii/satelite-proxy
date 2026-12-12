//! Build sing-box 1.12+ `dns` object from [`DnsSettings`].
//!
//! Each unified rule set chooses its own resolver. This module defines the
//! resolver pool, unmatched-query default, Hosts, and FakeIP behavior.

use crate::config::punycode::to_ascii_domain;
use crate::domain::{
    read_system_hosts_pairs, DnsAction, DnsRule, DnsSettings, DomainMatcher, FakeIpConfig,
    HostsConfig, Rule, DOMESTIC_DNS_POOL,
};
use serde_json::{json, Value};

/// Fixed server tags (servers are no longer user-editable).
const TAG_LOCAL: &str = "dns-local";
const TAG_CN: &str = "dns-cn";
const TAG_REMOTE: &str = "dns-remote";
const TAG_FAKEIP: &str = "dns-fakeip";
/// Tag for the static hosts `predefined` server (highest-priority DNS answers).
const TAG_HOSTS: &str = "dns-hosts";

/// Result of DNS section build for injection into full config.
pub struct BuiltDns {
    pub dns: Value,
    /// Tag for `route.default_domain_resolver`.
    pub default_resolver: String,
    /// Whether route should include `hijack-dns` (TUN or settings.hijack).
    pub want_hijack: bool,
}

/// Build DNS config. Always produces a valid 1.12+ DNS block.
///
pub fn build_dns_section(
    settings: &DnsSettings,
    tun_enabled: bool,
    _route_rules: &[Rule],
) -> BuiltDns {
    let mut effective = settings.clone();
    effective.rules = settings.enabled_dns_rules();
    effective.rules_enabled = settings.has_enabled_dns_sets();
    effective.hosts = settings.effective_hosts();
    let settings = &effective;
    let hijack = tun_enabled || settings.hijack;
    // DNS final is configured independently on the DNS page (local/domestic/remote);
    // it no longer follows the routing `final`.
    let final_tag = dns_final_tag(settings.normalize_dns_final());

    build_default(settings, hijack, final_tag, tun_enabled)
}

/// Map the DNS `final` strategy to a server tag.
/// `local` → dns-local · `domestic` → dns-cn · otherwise → dns-remote.
fn dns_final_tag(dns_final: &str) -> &'static str {
    match dns_final {
        "local" => TAG_LOCAL,
        "domestic" => TAG_CN,
        _ => TAG_REMOTE,
    }
}

/// Split a DoH pool URL into `(host, port, path)`. sing-box's https server
/// takes discrete `server` / `server_port` / `path` fields, so pool URLs
/// (the built-in IP-literal entries and user-configured ones with domains,
/// ports and custom paths alike) must be decomposed. Port/path are returned
/// only when the URL carries them; the default path (`/dns-query`) is
/// normalized away to keep the built-in pool's output unchanged.
fn doh_parts(url: &str) -> (&str, Option<u16>, Option<String>) {
    let rest = url.strip_prefix("https://").unwrap_or(url);
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, Some(format!("/{p}"))),
        None => (rest, None),
    };
    // `[ipv6]:port` keeps the bracketed host; `host:port` splits when the
    // tail is all digits.
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p))
            if !h.ends_with(']') && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) =>
        {
            (h, p.parse().ok())
        }
        _ => (authority, None),
    };
    // Default path → emit nothing (matches the built-in pool's output).
    let path = match path {
        Some(p) if p != "/dns-query" => Some(p),
        _ => None,
    };
    (host, port, path)
}

/// sing-box server definitions (local + the shared pools).
///
/// Note: only `pool[0]` of each pool is emitted — sing-box rules address one
/// server tag per rule and have no racing/fallback between servers, so
/// second entries would be dead config. mihomo/Xray consume the whole
/// pool with their native redundancy; see `domain::REMOTE_DNS_POOL`.
///
/// `dns-remote` detours through the `proxy` group: DoH endpoints such as
/// 1.1.1.1 are commonly blocked on direct connections, and with TUN +
/// hijack-dns every system query funnels into this server — a dead direct
/// DoH therefore takes down name resolution for the whole machine.
/// Domain-based user endpoints resolve through `route.default_domain_resolver`
/// (sing-box's implicit bootstrap for https servers without `domain_resolver`).
fn builtin_servers(settings: &DnsSettings, fake_ip: &FakeIpConfig) -> Vec<Value> {
    let remote = settings.effective_remote_pool();
    let (remote_host, remote_port, remote_path) =
        doh_parts(remote.first().map(String::as_str).unwrap_or(""));
    let mut dns_remote = json!({
        "type": "https",
        "tag": TAG_REMOTE,
        "server": remote_host,
        "detour": "proxy"
    });
    if let Some(port) = remote_port {
        dns_remote["server_port"] = json!(port);
    }
    if let Some(path) = remote_path {
        dns_remote["path"] = json!(path);
    }
    let mut servers = vec![
        json!({ "type": "local", "tag": TAG_LOCAL }),
        json!({ "type": "udp", "tag": TAG_CN, "server": DOMESTIC_DNS_POOL[0] }),
        dns_remote,
    ];
    if fake_ip.enabled {
        let mut fi = json!({
            "type": "fakeip",
            "tag": TAG_FAKEIP,
            "inet4_range": fake_ip.inet4_range,
        });
        if fake_ip.inet6_enabled {
            fi["inet6_range"] = json!(fake_ip.inet6_range);
        }
        servers.push(fi);
    }
    servers
}

/// FakeIP rules: bypass suffixes → local, then A/AAAA → fakeip. Empty if FakeIP off.
fn fakeip_rules(fake_ip: &FakeIpConfig, tag_local: &str) -> Vec<Value> {
    if !fake_ip.enabled {
        return Vec::new();
    }
    let mut out = Vec::new();
    let suffixes: Vec<String> = fake_ip
        .bypass
        .iter()
        .map(|s| normalize_suffix(s))
        .filter(|s| !s.is_empty())
        .collect();
    if !suffixes.is_empty() {
        out.push(json!({ "domain_suffix": suffixes, "server": tag_local }));
    }
    out.push(json!({ "query_type": ["A", "AAAA"], "server": TAG_FAKEIP }));
    out
}

/// Collect enabled hosts entries (user + optionally system) into `(domain, ip)` pairs.
///
/// User entries take precedence (first wins on duplicate domain); system entries are
/// only appended when `include_system` is on and the domain isn't already mapped.
fn collect_hosts(hosts: &HostsConfig) -> Vec<(String, String)> {
    let mut map: Vec<(String, String)> = Vec::new();
    for entry in hosts.entries.iter().filter(|e| e.enabled) {
        // Hosts entries are always exact matches (no keyword semantics), so
        // Punycode-encoding is safe and necessary — sing-box's `predefined`
        // map and route-options overrides match against wire-format ASCII.
        let domain = to_ascii_domain(
            entry
                .domain
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase()
                .as_str(),
        );
        let addr = entry.addr.trim();
        if domain.is_empty()
            || addr.parse::<std::net::IpAddr>().is_err()
            || map.iter().any(|(d, _)| d == &domain)
        {
            continue;
        }
        map.push((domain, addr.to_string()));
    }
    if hosts.include_system {
        for (domain, ip) in read_system_hosts_pairs() {
            if !map.iter().any(|(d, _)| d.eq_ignore_ascii_case(&domain)) {
                map.push((domain, ip));
            }
        }
    }
    map
}

/// Return the configured static addresses for an exact host name.
///
/// This is also used by the UI diagnostic so it follows the same precedence and
/// validation rules as the generated sing-box configuration.
pub fn lookup_hosts(hosts: &HostsConfig, host: &str) -> Vec<String> {
    if !hosts.enabled {
        return Vec::new();
    }
    let host = host.trim().trim_end_matches('.');
    collect_hosts(hosts)
        .into_iter()
        .filter_map(|(domain, addr)| domain.eq_ignore_ascii_case(host).then_some(addr))
        .collect()
}

/// Build route-stage destination overrides for Hosts entries.
///
/// Mixed/system-proxy traffic can carry a domain straight to a proxy outbound,
/// without issuing a DNS query. DNS rules alone therefore cannot implement Hosts
/// semantics for that traffic. `route-options.override_address` makes the static
/// mapping apply to both proxied domain connections and ordinary DNS lookups.
pub fn build_hosts_route_rules(hosts: &HostsConfig) -> Vec<Value> {
    if !hosts.enabled {
        return Vec::new();
    }
    collect_hosts(hosts)
        .into_iter()
        .map(|(domain, addr)| {
            json!({
                "domain": [domain],
                "action": "route-options",
                "override_address": addr
            })
        })
        .collect()
}

/// Build the hosts layer: a `predefined` server + a single domain rule pointing at it.
///
/// Returns `None` when hosts are disabled or produce no mappings. When `Some`, the
/// caller must push the server into `servers` and **prepend** the rule to `rules`
/// (index 0) so hosts answers beat every other DNS rule.
fn hosts_layer(hosts: &HostsConfig) -> Option<(Value, Value)> {
    if !hosts.enabled {
        return None;
    }
    let pairs = collect_hosts(hosts);
    if pairs.is_empty() {
        return None;
    }
    // sing-box `hosts` server: `predefined` maps domain → [ip].
    let predefined: serde_json::Map<String, Value> = pairs
        .iter()
        .map(|(d, ip)| (d.clone(), json!([ip])))
        .collect();
    let server = json!({
        "type": "hosts",
        "tag": TAG_HOSTS,
        "predefined": serde_json::Value::Object(predefined),
    });
    let domains: Vec<String> = pairs.into_iter().map(|(d, _)| d).collect();
    let rule = json!({ "domain": domains, "server": TAG_HOSTS });
    Some((server, rule))
}

/// Add static `domain → address` rows to the hosts layer of an already built
/// `dns` object — the subscription-pinned addresses of node servers (see
/// `domain::ServerDns`). The user's own Hosts entries win on a collision,
/// and the server + rule are created when the user has no hosts at all
/// (same shape [`hosts_layer`] produces). The route-stage overrides are
/// deliberately not extended: a node server address is resolved by its own
/// outbound, never seen as a connection destination.
pub fn extend_hosts_layer(dns: &mut Value, rows: impl IntoIterator<Item = (String, String)>) {
    let mut rows: Vec<(String, String)> = rows.into_iter().collect();
    rows.dedup();
    if rows.is_empty() {
        return;
    }
    // Domain list of the hosts rule, creating the rule (index 0 — hosts
    // answers must beat every other DNS rule) when the user has no hosts.
    let Some(rule_domains) = hosts_rule_domains(dns) else {
        return;
    };
    // Taken out of `dns` so the servers array can be borrowed alongside.
    let mut rule_domains = std::mem::take(rule_domains);
    let servers = dns
        .get_mut("servers")
        .and_then(Value::as_array_mut)
        .expect("built dns object always has a servers array");
    if !servers.iter().any(|server| server["type"] == "hosts") {
        servers.push(json!({ "type": "hosts", "tag": TAG_HOSTS, "predefined": {} }));
    }
    let predefined = servers
        .iter_mut()
        .find(|server| server["type"] == "hosts")
        .and_then(|server| server.get_mut("predefined"))
        .and_then(Value::as_object_mut)
        .expect("hosts server predefined map");
    for (domain, address) in rows {
        if predefined.contains_key(&domain) {
            continue;
        }
        predefined.insert(domain.clone(), json!([address]));
        rule_domains.push(json!(domain));
    }
    *hosts_rule_domains(dns).expect("hosts rule just located") = rule_domains;
}

/// Mutable domain list of the hosts DNS rule.
fn hosts_rule_domains(dns: &mut Value) -> Option<&mut Vec<Value>> {
    let rules = dns.get_mut("rules")?.as_array_mut()?;
    let index = match rules.iter().position(|rule| rule["server"] == TAG_HOSTS) {
        Some(index) => index,
        None => {
            rules.insert(0, json!({ "domain": [], "server": TAG_HOSTS }));
            0
        }
    };
    rules[index].get_mut("domain")?.as_array_mut()
}

/// Global DNS baseline. Unified rule-set DNS rules are prepended later by the
/// top-level builder and therefore override FakeIP and the unmatched default.
fn build_default(
    settings: &DnsSettings,
    hijack: bool,
    final_tag: &str,
    tun_enabled: bool,
) -> BuiltDns {
    let mut servers = builtin_servers(settings, &settings.fake_ip);
    let mut rules: Vec<Value> = Vec::new();

    if let Some((host_srv, host_rule)) = hosts_layer(&settings.hosts) {
        servers.push(host_srv);
        rules.push(host_rule);
    }
    rules.extend(
        settings
            .rules
            .iter()
            .filter(|r| r.enabled)
            .filter_map(user_rule_to_json),
    );
    rules.extend(fakeip_rules(&settings.fake_ip, TAG_LOCAL));

    // `independent_cache` was removed in sing-box 1.14 with no replacement —
    // the cache is now always keyed by transport name, making the field
    // unnecessary. Omitted unconditionally: on pre-1.14 cores this is
    // exactly the "independent cache" behavior (the field's default), so
    // dropping it is a no-op there too.
    let dns = json!({
        "servers": servers,
        "rules": rules,
        "final": final_tag,
        "strategy": "prefer_ipv4"
    });
    BuiltDns {
        dns,
        // `route.default_domain_resolver` resolves outbound server domains
        // (i.e. the user's node addresses). With TUN + auto_route the system
        // resolver's queries are routed into the tunnel and hijacked, so
        // `dns-local` becomes a loop (and on Windows, strict_route's firewall
        // rules can block them outright) — node dialing then fails entirely.
        // `dns-cn` is dialed by sing-box itself, bound to the physical
        // interface via auto_detect_interface, so it always bypasses the
        // tunnel. Without TUN the system resolver remains the fastest and
        // most environment-faithful choice.
        default_resolver: if tun_enabled {
            TAG_CN.into()
        } else {
            TAG_LOCAL.into()
        },
        want_hijack: hijack,
    }
}

/// One DNS-page rule → sing-box rule. Servers are the builtin tags.
fn user_rule_to_json(r: &DnsRule) -> Option<Value> {
    let payload = r.payload.trim();
    if payload.is_empty() {
        return None;
    }
    let payload = match r.matcher {
        DomainMatcher::DomainSuffix => normalize_suffix(payload),
        _ => payload.trim_start_matches('.').to_string(),
    };
    if payload.is_empty() {
        return None;
    }

    // sing-box matches wire-format QNAME, which is always ASCII. Keyword is a
    // substring match — Punycode-encoding it would break that semantic.
    let mut rule = match r.matcher {
        DomainMatcher::Domain => json!({ "domain": [to_ascii_domain(&payload)] }),
        DomainMatcher::DomainSuffix => json!({ "domain_suffix": [to_ascii_domain(&payload)] }),
        DomainMatcher::DomainKeyword => json!({ "domain_keyword": [payload] }),
    };
    if r.action == DnsAction::Block {
        rule.as_object_mut()?
            .insert("action".into(), json!("reject"));
    } else {
        let server = match r.action {
            DnsAction::Local => TAG_LOCAL,
            DnsAction::Domestic => TAG_CN,
            DnsAction::Remote => TAG_REMOTE,
            DnsAction::Block => unreachable!(),
        };
        rule.as_object_mut()?.insert("server".into(), json!(server));
    }
    Some(rule)
}

fn normalize_suffix(s: &str) -> String {
    s.trim()
        .trim_start_matches('*')
        .trim_start_matches('.')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{DnsSettings, REMOTE_DNS_POOL};

    #[test]
    fn dns_remote_detours_through_proxy() {
        // DoH 1.1.1.1 is unreachable on direct connections in censored
        // networks; with TUN + hijack-dns a dead remote server kills name
        // resolution for the whole machine (Windows: "no internet").
        let b = build_dns_section(&DnsSettings::default(), true, &[]);
        let remote = b.dns["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == TAG_REMOTE)
            .unwrap();
        assert_eq!(remote["detour"], json!("proxy"));
    }

    #[test]
    fn independent_cache_is_never_emitted() {
        // Removed in sing-box 1.14 with no replacement — the cache is now
        // always keyed by transport name, so omitting the field matches the
        // old default (`cache: true`, independent caching) on every core.
        let b = build_dns_section(&DnsSettings::default(), false, &[]);
        assert!(b.dns.get("independent_cache").is_none());
    }

    #[test]
    fn builtin_servers_follow_the_shared_pools() {
        // Pool unification guard: sing-box must resolve from the same
        // addresses the other two cores use (domain::REMOTE/DOMESTIC_DNS_POOL).
        let b = build_dns_section(&DnsSettings::default(), false, &[]);
        let servers = b.dns["servers"].as_array().unwrap();
        let by_tag = |t: &str| servers.iter().find(|s| s["tag"] == t).unwrap();
        assert_eq!(by_tag(TAG_CN)["server"], json!(DOMESTIC_DNS_POOL[0]));
        assert_eq!(
            by_tag(TAG_REMOTE)["server"],
            json!(doh_parts(REMOTE_DNS_POOL[0]).0)
        );
        // sing-box addresses one server tag per rule (no racing/fallback),
        // so only pool[0] of each pool is emitted — no dead second tags.
        let mut s = DnsSettings::default();
        s.fake_ip.enabled = false;
        let b = build_dns_section(&s, false, &[]);
        assert_eq!(b.dns["servers"].as_array().unwrap().len(), 3);
        // The shared pool must stay IP-literal so no bootstrap lookup is
        // ever needed (see doh_parts).
        assert!(REMOTE_DNS_POOL
            .iter()
            .all(|u| doh_parts(u).0.parse::<std::net::IpAddr>().is_ok()));
    }

    #[test]
    fn custom_remote_dns_overrides_the_builtin_pool() {
        // User pool wins when non-empty; the emitted server follows the
        // URL's host/port/path fields, and the proxy detour is preserved.
        let mut s = DnsSettings::default();
        s.remote_dns = vec!["https://9.9.9.9/dns-query".into()];
        let b = build_dns_section(&s, true, &[]);
        let remote = b.dns["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == TAG_REMOTE)
            .unwrap();
        assert_eq!(remote["server"], json!("9.9.9.9"));
        assert_eq!(remote["detour"], json!("proxy"));
        assert!(remote.get("path").is_none());

        // Domain + port + custom path entry (NextDNS-style profile URL).
        let mut s = DnsSettings::default();
        s.remote_dns = vec!["https://dns.example.com:8443/profile".into()];
        let b = build_dns_section(&s, false, &[]);
        let remote = b.dns["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == TAG_REMOTE)
            .unwrap();
        assert_eq!(remote["server"], json!("dns.example.com"));
        assert_eq!(remote["server_port"], json!(8443));
        assert_eq!(remote["path"], json!("/profile"));
        assert_eq!(remote["detour"], json!("proxy"));
    }

    #[test]
    fn default_domain_resolver_avoids_system_dns_loop_under_tun() {
        let b = build_dns_section(&DnsSettings::default(), true, &[]);
        assert_eq!(b.default_resolver, TAG_CN);
        let b = build_dns_section(&DnsSettings::default(), false, &[]);
        assert_eq!(b.default_resolver, TAG_LOCAL);
    }

    #[test]
    fn dns_final_follows_dns_final_setting() {
        let mut s = DnsSettings::default();
        s.dns_final = "local".into();
        let b = build_dns_section(&s, false, &[]);
        assert_eq!(b.dns["final"].as_str().unwrap(), "dns-local");

        let mut s = DnsSettings::default();
        s.dns_final = "domestic".into();
        let b = build_dns_section(&s, false, &[]);
        assert_eq!(b.dns["final"].as_str().unwrap(), "dns-cn");
    }

    #[test]
    fn legacy_resolution_mode_no_longer_changes_dns_output() {
        let mut local = DnsSettings::default();
        local.mode = crate::domain::DnsMode::Local;
        let mut old_smart = local.clone();
        old_smart.mode = crate::domain::DnsMode::SmartCn;

        let local_dns = build_dns_section(&local, false, &[]).dns;
        let old_smart_dns = build_dns_section(&old_smart, false, &[]).dns;
        assert_eq!(local_dns, old_smart_dns);
    }

    #[test]
    fn enabled_legacy_dns_rules_are_preserved() {
        use crate::domain::{DnsAction, DnsRule, DomainMatcher, Rule, RuleTarget, RuleType};
        let s = DnsSettings {
            rules_enabled: true,
            rules: vec![DnsRule {
                id: "force-remote".into(),
                enabled: true,
                matcher: DomainMatcher::DomainSuffix,
                payload: "x.com".into(),
                action: DnsAction::Remote,
            }],
            fake_ip: FakeIpConfig {
                enabled: false,
                ..FakeIpConfig::default()
            },
            ..DnsSettings::default()
        };
        // Route rule says x.com → direct (which would project to local).
        let route = vec![Rule::new(
            RuleType::DomainSuffix,
            "x.com".into(),
            RuleTarget::Direct,
            1,
        )];
        let b = build_dns_section(&s, false, &route);
        let dns_rules = b.dns["rules"].as_array().unwrap();
        // First matching rule for x.com must be the user DNS rule → remote.
        let first_for_x = dns_rules
            .iter()
            .find(|x| {
                x.get("domain_suffix").is_some_and(|a| {
                    a.as_array()
                        .is_some_and(|v| v.iter().any(|v| v.as_str() == Some("x.com")))
                })
            })
            .expect("a rule for x.com");
        assert_eq!(first_for_x["server"].as_str().unwrap(), "dns-remote");
    }

    #[test]
    fn enabled_legacy_dns_rules_layer_onto_default() {
        use crate::domain::{DnsAction, DnsRule, DomainMatcher};
        let s = DnsSettings {
            rules_enabled: true,
            dns_final: "local".into(),
            rules: vec![DnsRule {
                id: "force-remote".into(),
                enabled: true,
                matcher: DomainMatcher::Domain,
                payload: "remote.example".into(),
                action: DnsAction::Remote,
            }],
            ..DnsSettings::default()
        };
        let b = build_dns_section(&s, false, &[]);
        assert_eq!(b.dns["final"], TAG_LOCAL);
        let rules = b.dns["rules"].as_array().unwrap();
        assert_eq!(rules[0]["domain"], json!(["remote.example"]));
        assert_eq!(rules[0]["server"], TAG_REMOTE);
    }

    #[test]
    fn disabled_legacy_dns_rules_do_not_affect_default() {
        use crate::domain::{DnsAction, DnsRule, DomainMatcher};
        let s = DnsSettings {
            rules_enabled: false,
            rules: vec![DnsRule {
                id: "disabled-layer".into(),
                enabled: true,
                matcher: DomainMatcher::Domain,
                payload: "not-projected.example".into(),
                action: DnsAction::Remote,
            }],
            fake_ip: FakeIpConfig {
                enabled: false,
                ..FakeIpConfig::default()
            },
            ..DnsSettings::default()
        };
        let b = build_dns_section(&s, false, &[]);
        let rules = b.dns["rules"].as_array().unwrap();
        assert!(rules
            .iter()
            .all(|r| r["domain"] != json!(["not-projected.example"])));
    }

    #[test]
    fn hosts_layer_emits_predefined_server_and_rule() {
        use crate::domain::{HostsConfig, HostsEntry};
        let s = DnsSettings {
            hosts: HostsConfig {
                enabled: true,
                include_system: false,
                entries: vec![
                    HostsEntry {
                        id: "h1".into(),
                        enabled: true,
                        domain: "my.host".into(),
                        addr: "10.0.0.5".into(),
                    },
                    HostsEntry {
                        id: "h2".into(),
                        enabled: false, // disabled — must be skipped
                        domain: "skip.me".into(),
                        addr: "1.2.3.4".into(),
                    },
                ],
            },
            fake_ip: FakeIpConfig {
                enabled: false,
                ..FakeIpConfig::default()
            },
            ..DnsSettings::default()
        };
        let b = build_dns_section(&s, false, &[]);
        let servers = b.dns["servers"].as_array().unwrap();
        // hosts server present
        let host_srv = servers
            .iter()
            .find(|x| x["type"] == "hosts")
            .expect("hosts server emitted");
        assert_eq!(host_srv["tag"].as_str().unwrap(), "dns-hosts");
        assert_eq!(
            host_srv["predefined"]["my.host"][0].as_str().unwrap(),
            "10.0.0.5"
        );
        assert!(host_srv["predefined"]
            .as_object()
            .unwrap()
            .get("skip.me")
            .is_none());

        // hosts rule is first, points at dns-hosts, only contains enabled domain
        let rules = b.dns["rules"].as_array().unwrap();
        assert_eq!(rules[0]["server"].as_str().unwrap(), "dns-hosts");
        let domains = rules[0]["domain"].as_array().unwrap();
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].as_str().unwrap(), "my.host");
    }

    #[test]
    fn hosts_route_override_applies_to_system_proxy_domains() {
        use crate::domain::{HostsConfig, HostsEntry};
        let hosts = HostsConfig {
            enabled: true,
            include_system: false,
            entries: vec![HostsEntry {
                id: "baidu".into(),
                enabled: true,
                domain: "Baidu.com.".into(),
                addr: "192.168.1.1".into(),
            }],
        };

        assert_eq!(lookup_hosts(&hosts, "baidu.com"), vec!["192.168.1.1"]);
        let rules = build_hosts_route_rules(&hosts);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["domain"], json!(["baidu.com"]));
        assert_eq!(rules[0]["action"], "route-options");
        assert_eq!(rules[0]["override_address"], "192.168.1.1");
    }

    #[test]
    fn hosts_disabled_emits_nothing() {
        use crate::domain::{HostsConfig, HostsEntry};
        let s = DnsSettings {
            hosts: HostsConfig {
                enabled: false,
                include_system: false,
                entries: vec![HostsEntry {
                    id: "h1".into(),
                    enabled: true,
                    domain: "my.host".into(),
                    addr: "10.0.0.5".into(),
                }],
            },
            ..DnsSettings::default()
        };
        let b = build_dns_section(&s, false, &[]);
        let servers = b.dns["servers"].as_array().unwrap();
        assert!(servers.iter().all(|x| x["type"] != "hosts"));
    }

    #[test]
    fn hosts_work_with_default_resolver() {
        use crate::domain::{HostsConfig, HostsEntry};
        let s = DnsSettings {
            hosts: HostsConfig {
                enabled: true,
                include_system: false,
                entries: vec![HostsEntry {
                    id: "h1".into(),
                    enabled: true,
                    domain: "local.host".into(),
                    addr: "127.0.0.1".into(),
                }],
            },
            ..DnsSettings::default()
        };
        let b = build_dns_section(&s, false, &[]);
        let servers = b.dns["servers"].as_array().unwrap();
        assert!(servers.iter().any(|x| x["type"] == "hosts"));
        let rules = b.dns["rules"].as_array().unwrap();
        assert!(!rules.is_empty());
        assert_eq!(rules[0]["server"].as_str().unwrap(), "dns-hosts");
    }

    #[test]
    fn user_dns_rule_converts_domain_and_suffix_to_punycode_but_not_keyword() {
        use crate::domain::{DnsAction, DnsRule, DomainMatcher};
        let domain_rule = DnsRule {
            id: "d1".into(),
            enabled: true,
            matcher: DomainMatcher::Domain,
            payload: "中文.com".into(),
            action: DnsAction::Remote,
        };
        let suffix_rule = DnsRule {
            id: "d2".into(),
            enabled: true,
            matcher: DomainMatcher::DomainSuffix,
            payload: "中国.com".into(),
            action: DnsAction::Remote,
        };
        let keyword_rule = DnsRule {
            id: "d3".into(),
            enabled: true,
            matcher: DomainMatcher::DomainKeyword,
            payload: "中文".into(),
            action: DnsAction::Remote,
        };
        assert_eq!(
            user_rule_to_json(&domain_rule).unwrap()["domain"],
            json!(["xn--fiq228c.com"])
        );
        assert_eq!(
            user_rule_to_json(&suffix_rule).unwrap()["domain_suffix"],
            json!(["xn--fiqs8s.com"])
        );
        assert_eq!(
            user_rule_to_json(&keyword_rule).unwrap()["domain_keyword"],
            json!(["中文"])
        );
    }

    #[test]
    fn hosts_domain_is_converted_to_punycode_in_predefined_and_dns_rule() {
        use crate::domain::{HostsConfig, HostsEntry};
        let s = DnsSettings {
            hosts: HostsConfig {
                enabled: true,
                include_system: false,
                entries: vec![HostsEntry {
                    id: "h1".into(),
                    enabled: true,
                    domain: "中文.com".into(),
                    addr: "10.0.0.5".into(),
                }],
            },
            fake_ip: FakeIpConfig {
                enabled: false,
                ..FakeIpConfig::default()
            },
            ..DnsSettings::default()
        };
        let b = build_dns_section(&s, false, &[]);
        let servers = b.dns["servers"].as_array().unwrap();
        let host_srv = servers
            .iter()
            .find(|x| x["type"] == "hosts")
            .expect("hosts server emitted");
        assert_eq!(
            host_srv["predefined"]["xn--fiq228c.com"],
            json!(["10.0.0.5"])
        );
        let rules = b.dns["rules"].as_array().unwrap();
        assert_eq!(rules[0]["domain"], json!(["xn--fiq228c.com"]));

        let route_rules = build_hosts_route_rules(&s.hosts);
        assert_eq!(route_rules[0]["domain"], json!(["xn--fiq228c.com"]));
        assert_eq!(route_rules[0]["override_address"], json!("10.0.0.5"));
    }

    fn hosts_server_of(dns: &Value) -> Option<&Value> {
        dns["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|server| server["type"] == "hosts")
    }

    // Subscription-pinned node server addresses (see `domain::ServerDns`)
    // join the hosts layer; the user has no hosts of their own here, so the
    // layer is created in the same shape `hosts_layer` produces.
    #[test]
    fn extend_hosts_layer_creates_the_layer_when_the_user_has_none() {
        let mut built = build_dns_section(&DnsSettings::default(), false, &[]);
        assert!(hosts_server_of(&built.dns).is_none());
        let server_count = built.dns["servers"].as_array().unwrap().len();

        extend_hosts_layer(
            &mut built.dns,
            vec![
                ("edge.node".to_string(), "192.0.2.11".to_string()),
                ("a.example".to_string(), "1.1.1.1".to_string()),
            ],
        );
        let hosts = hosts_server_of(&built.dns).expect("hosts server created");
        assert_eq!(hosts["tag"], json!(TAG_HOSTS));
        assert_eq!(hosts["predefined"]["edge.node"], json!(["192.0.2.11"]));
        assert_eq!(hosts["predefined"]["a.example"], json!(["1.1.1.1"]));
        // One new server, and the rule that routes names to it comes first.
        assert_eq!(
            built.dns["servers"].as_array().unwrap().len(),
            server_count + 1
        );
        assert_eq!(built.dns["rules"][0]["server"], json!(TAG_HOSTS));
        assert_eq!(
            built.dns["rules"][0]["domain"],
            json!(["edge.node", "a.example"])
        );
    }

    #[test]
    fn extend_hosts_layer_merges_into_user_hosts_and_keeps_their_rows() {
        use crate::domain::{HostsConfig, HostsEntry};
        let settings = DnsSettings {
            hosts: HostsConfig {
                enabled: true,
                include_system: false,
                entries: vec![
                    HostsEntry {
                        id: "h1".into(),
                        enabled: true,
                        domain: "corp.example".into(),
                        addr: "10.0.0.9".into(),
                    },
                    HostsEntry {
                        id: "h2".into(),
                        enabled: true,
                        domain: "shared.example".into(),
                        addr: "10.0.0.1".into(),
                    },
                ],
            },
            ..DnsSettings::default()
        };
        let mut built = build_dns_section(&settings, false, &[]);
        let rule_count = built.dns["rules"].as_array().unwrap().len();
        let server_count = built.dns["servers"].as_array().unwrap().len();

        extend_hosts_layer(
            &mut built.dns,
            vec![
                ("shared.example".to_string(), "9.9.9.9".to_string()),
                ("edge.node".to_string(), "192.0.2.11".to_string()),
            ],
        );
        let hosts = hosts_server_of(&built.dns).unwrap();
        assert_eq!(hosts["predefined"]["corp.example"], json!(["10.0.0.9"]));
        assert_eq!(
            hosts["predefined"]["shared.example"],
            json!(["10.0.0.1"]),
            "the user's row wins"
        );
        assert_eq!(hosts["predefined"]["edge.node"], json!(["192.0.2.11"]));
        assert_eq!(
            built.dns["rules"].as_array().unwrap().len(),
            rule_count,
            "no second hosts rule"
        );
        assert_eq!(
            built.dns["servers"].as_array().unwrap().len(),
            server_count,
            "no second hosts server"
        );
        assert_eq!(
            built.dns["rules"][0],
            json!({ "domain": ["corp.example", "shared.example", "edge.node"], "server": TAG_HOSTS })
        );
    }

    #[test]
    fn extend_hosts_layer_ignores_empty_and_dedups_input() {
        let mut built = build_dns_section(&DnsSettings::default(), false, &[]);
        let before = built.dns.clone();
        extend_hosts_layer(&mut built.dns, Vec::new());
        assert_eq!(built.dns, before, "nothing to add → nothing changes");

        extend_hosts_layer(
            &mut built.dns,
            vec![
                ("edge.node".to_string(), "192.0.2.11".to_string()),
                ("edge.node".to_string(), "192.0.2.11".to_string()),
            ],
        );
        let hosts = hosts_server_of(&built.dns).unwrap();
        assert_eq!(hosts["predefined"].as_object().unwrap().len(), 1);
        assert_eq!(built.dns["rules"][0]["domain"], json!(["edge.node"]));
    }
}
