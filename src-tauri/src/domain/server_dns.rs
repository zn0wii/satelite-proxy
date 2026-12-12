//! Subscription-declared resolvers for proxy **server** addresses.
//!
//! Some airports hand out node hostnames public DNS cannot answer — private
//! domains served only by the airport's own DNS. The Clash document declares
//! how to resolve them in `dns.proxy-server-nameserver` (optionally narrowed
//! per domain by `proxy-server-nameserver-policy`), or pins them outright in
//! the top-level `hosts` map. Every Clash client that keeps the document's
//! DNS section resolves them natively; this app used to read only
//! `proxies:`, so each such node died at dial time with
//! `lookup <host>: NXDOMAIN` — which the UI shows as "timeout" on every
//! latency test. The clash parser folds the declarations into a
//! [`ServerDns`] per node (`ProxyNode::server_dns`) and the three generators
//! wire it into their core.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr};

/// Wire transport of one DNS resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsTransport {
    Udp,
    Tcp,
    Tls,
    Quic,
    Https,
}

/// One parsed DNS resolver URL (mihomo nameserver grammar).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsServerSpec {
    pub transport: DnsTransport,
    /// IPv4 address, bare IPv6 address or DNS name — never bracketed.
    pub host: String,
    /// Explicit port; `None` leaves the transport default.
    pub port: Option<u16>,
    /// Request path incl. query, with a leading `/` (HTTP transports only).
    pub path: Option<String>,
}

impl DnsServerSpec {
    /// Port on the wire — explicit or the transport default (53 plain DNS,
    /// 853 DNS over TLS / QUIC, 443 DoH).
    pub fn port_or_default(&self) -> u16 {
        self.port.unwrap_or(match self.transport {
            DnsTransport::Udp | DnsTransport::Tcp => 53,
            DnsTransport::Tls | DnsTransport::Quic => 853,
            DnsTransport::Https => 443,
        })
    }

    pub fn host_is_ip(&self) -> bool {
        self.host.parse::<IpAddr>().is_ok()
    }

    /// Transport-independent identity of this resolver (tag / dedup input).
    pub fn key(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            match self.transport {
                DnsTransport::Udp => "udp",
                DnsTransport::Tcp => "tcp",
                DnsTransport::Tls => "tls",
                DnsTransport::Quic => "quic",
                DnsTransport::Https => "https",
            },
            self.host,
            self.port_or_default(),
            self.path.as_deref().unwrap_or("")
        )
    }
}

/// How the source subscription says to resolve one node's server address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerDns {
    /// Resolver URLs (mihomo nameserver grammar, `#proxy` suffix stripped)
    /// in subscription order: the document's `proxy-server-nameserver` list,
    /// or its `proxy-server-nameserver-policy` entry when the server matches
    /// one. Entries that don't parse as a DNS server URL are dropped at
    /// parse time, so nothing here can break a core config.
    pub nameservers: Vec<String>,
    /// Static address for the server — a top-level `hosts` row naming it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

impl ServerDns {
    /// `None` when nothing usable survives validation.
    pub fn new(nameservers: Vec<String>, host: Option<String>) -> Option<Self> {
        let nameservers: Vec<String> = nameservers
            .into_iter()
            .filter(|url| parse_dns_server_url(url).is_some())
            .collect();
        let host = host.filter(|ip| ip.parse::<IpAddr>().is_ok());
        (host.is_some() || !nameservers.is_empty()).then_some(Self { nameservers, host })
    }

    pub fn is_empty(&self) -> bool {
        self.host.is_none() && self.nameservers.is_empty()
    }

    /// Parsed resolvers in subscription order.
    pub fn specs(&self) -> Vec<DnsServerSpec> {
        self.nameservers
            .iter()
            .filter_map(|url| parse_dns_server_url(url))
            .collect()
    }

    /// Resolvers ordered for cores that address one server per lookup (or
    /// query them serially), where a dead first pick means a dead node:
    /// 1. IP-literal servers first — a hostname has to be bootstrapped
    ///    through the local resolver before the server is even reachable,
    ///    and a provider's DNS hostname is exactly what gets poisoned or
    ///    blocked when an airport comes under pressure;
    /// 2. encrypted transports (DoH / DoT / DoQ) ahead of plain UDP/TCP
    ///    within the same class — tamper-proof answers.
    ///
    /// Ties keep subscription order. mihomo, which races every entry, keeps
    /// the original order instead.
    pub fn ranked_specs(&self) -> Vec<DnsServerSpec> {
        let mut specs = self.specs();
        specs.sort_by_key(|spec| {
            let needs_bootstrap = u8::from(!spec.host_is_ip());
            let plaintext = u8::from(matches!(
                spec.transport,
                DnsTransport::Udp | DnsTransport::Tcp
            ));
            (needs_bootstrap, plaintext)
        });
        specs
    }

    /// The resolver cores with single-server resolution should use.
    pub fn preferred_spec(&self) -> Option<DnsServerSpec> {
        self.ranked_specs().into_iter().next()
    }
}

/// Whether `host` is an IP literal (optionally bracketed IPv6) — nothing to
/// resolve, so server-DNS hints never apply to it.
pub fn is_ip_literal(host: &str) -> bool {
    let host = host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    host.parse::<IpAddr>().is_ok()
}

/// Parse one DNS server URL in mihomo's nameserver grammar.
///
/// Accepted shapes: `host[:port]` (UDP), and `udp://` / `tcp://` / `tls://`
/// (also `tcp+tls://`) / `quic://` / `https://` / `h3://` over
/// `host[:port][/path]`. A trailing `#proxy` (the adapter mihomo would send
/// the query through) is dropped: resolving a node's server bootstraps that
/// node, so it can ever only be dialed direct. Everything else — `system`,
/// `dhcp://`, `rcode://`, other schemes, garbage — yields `None`.
pub fn parse_dns_server_url(raw: &str) -> Option<DnsServerSpec> {
    let raw = raw.split('#').next()?.trim();
    if raw.is_empty() {
        return None;
    }
    // mihomo's `system` keyword names the OS resolver, not a host.
    if raw.eq_ignore_ascii_case("system") {
        return None;
    }
    let (transport, rest) = match raw.find("://") {
        Some(idx) => {
            let rest = &raw[idx + 3..];
            match raw[..idx].to_ascii_lowercase().as_str() {
                "udp" => (DnsTransport::Udp, rest),
                "tcp" => (DnsTransport::Tcp, rest),
                "tls" | "tcp+tls" => (DnsTransport::Tls, rest),
                "quic" => (DnsTransport::Quic, rest),
                "https" => (DnsTransport::Https, rest),
                // DoH over HTTP/3: served by the same URL over plain HTTPS
                // everywhere DoH3 isn't a distinct server type.
                "h3" => (DnsTransport::Https, rest),
                _ => return None,
            }
        }
        None => (DnsTransport::Udp, raw),
    };
    let (authority, path) = if transport == DnsTransport::Https {
        match rest.find(['/', '?']) {
            Some(idx) => (&rest[..idx], Some(&rest[idx..])),
            None => (rest, None),
        }
    } else {
        (rest, None)
    };
    let path = path.map(|path| {
        if path.starts_with('?') {
            format!("/{path}")
        } else {
            path.to_string()
        }
    });
    if path
        .as_deref()
        .is_some_and(|path| path[1..].contains(char::is_whitespace))
    {
        return None;
    }
    let (host, port) = split_host_port(authority)?;
    if !is_valid_host(&host) {
        return None;
    }
    Some(DnsServerSpec {
        transport,
        host,
        port,
        path,
    })
}

fn split_host_port(authority: &str) -> Option<(String, Option<u16>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        // `[ipv6]` / `[ipv6]:port`
        let end = rest.find(']')?;
        let host = &rest[..end];
        if host.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        let tail = &rest[end + 1..];
        if tail.is_empty() {
            return Some((host.to_string(), None));
        }
        let port = tail.strip_prefix(':')?;
        // A port that is present but unusable rejects the whole entry —
        // it must not silently fall back to the default port.
        return Some((host.to_string(), Some(parse_port(port)?)));
    }
    match authority.rsplit_once(':') {
        // `host:port`; a second colon means a bare IPv6 address instead.
        Some((host, port)) if !host.contains(':') && !port.is_empty() => {
            Some((host.to_string(), Some(parse_port(port)?)))
        }
        _ => Some((authority.to_string(), None)),
    }
}

fn parse_port(port: &str) -> Option<u16> {
    port.parse::<u16>().ok().filter(|port| *port > 0)
}

fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.parse::<IpAddr>().is_ok()
        || host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(url: &str) -> DnsServerSpec {
        parse_dns_server_url(url).unwrap_or_else(|| panic!("must parse: {url}"))
    }

    #[test]
    fn parses_mihomo_nameserver_grammar() {
        // The shapes airports actually publish in proxy-server-nameserver.
        let doh = parse("https://pb-dns.example.com:8443/dns-query/t0ken#DIRECT");
        assert_eq!(doh.transport, DnsTransport::Https);
        assert_eq!(doh.host, "pb-dns.example.com");
        assert_eq!(doh.port, Some(8443));
        assert_eq!(doh.path.as_deref(), Some("/dns-query/t0ken"));

        let tcp = parse("tcp://192.0.2.10:39321");
        assert_eq!(tcp.transport, DnsTransport::Tcp);
        assert_eq!(tcp.host, "192.0.2.10");
        assert_eq!(tcp.port, Some(39321));
        assert_eq!(tcp.port_or_default(), 39321);

        // Bare IP is plain UDP on the default port; the port field is absent.
        let udp = parse(" 223.5.5.5 ");
        assert_eq!(udp.transport, DnsTransport::Udp);
        assert_eq!(udp.host, "223.5.5.5");
        assert_eq!(udp.port, None);
        assert_eq!(udp.port_or_default(), 53);

        let https_default = parse("https://dns.alidns.com/dns-query");
        assert_eq!(https_default.port, None);
        assert_eq!(https_default.port_or_default(), 443);
        let https_bare = parse("https://1.1.1.1");
        assert_eq!(https_bare.path, None);
        let h3 = parse("h3://dns.quic.example/dns-query");
        assert_eq!(h3.transport, DnsTransport::Https);
        assert_eq!(h3.path.as_deref(), Some("/dns-query"));
        assert_eq!(parse("tls://1.1.1.1:853").transport, DnsTransport::Tls);
        assert_eq!(parse("tcp+tls://dot.example").transport, DnsTransport::Tls);
        assert_eq!(parse("quic://doq.example").transport, DnsTransport::Quic);
        assert_eq!(parse("udp://dns.example:5353").transport, DnsTransport::Udp);
        // Transport defaults: 53 plain DNS, 853 DoT / DoQ, 443 DoH.
        assert_eq!(parse("tls://dot.example").port_or_default(), 853);
        assert_eq!(parse("quic://doq.example").port_or_default(), 853);
        assert_eq!(parse("tcp://dns.example").port_or_default(), 53);
    }

    #[test]
    fn parses_ipv6_servers() {
        let bracketed = parse("tcp://[2001:db8::1]:5353");
        assert_eq!(bracketed.host, "2001:db8::1");
        assert_eq!(bracketed.port, Some(5353));
        // Unbracketed IPv6 has several colons: all of it is the address.
        let bare = parse("udp://2001:db8::2");
        assert_eq!(bare.host, "2001:db8::2");
        assert_eq!(bare.port, None);
    }

    #[test]
    fn rejects_non_server_entries() {
        for url in [
            "",
            "   ",
            "#DIRECT",
            "system",
            "system://",
            "dhcp://en0",
            "rcode://success",
            "https://",
            "tcp://1.2.3.4:0",
            "tcp://1.2.3.4:70000",
            "tcp://1.2.3.4:notaport",
            "tcp://[not-ipv6]:53",
            "tcp://[2001:db8::1",
            "tcp://a b",
            "tcp://host/path",
            "https://dns.example/a b",
            "System",
            "tcp://",
        ] {
            assert!(parse_dns_server_url(url).is_none(), "must reject: {url:?}");
        }
    }

    #[test]
    fn drops_the_proxy_suffix() {
        // `#adapter` names the proxy mihomo would send the query through —
        // a node-server lookup can only ever be dialed direct.
        let spec = parse("tcp://1.2.3.4:53#PROXY GROUP NAME");
        assert_eq!(spec.host, "1.2.3.4");
        assert_eq!(spec.port, Some(53));
    }

    #[test]
    fn ranking_prefers_ip_literal_then_encrypted() {
        let dns = ServerDns::new(
            vec![
                "https://pb-dns.example.com:8443/dns-query/t0ken".into(),
                "tcp://192.0.2.10:39321".into(),
                "223.5.5.5".into(),
            ],
            None,
        )
        .unwrap();
        let ranked: Vec<String> = dns
            .ranked_specs()
            .iter()
            .map(|spec| spec.host.clone())
            .collect();
        // IP-literal first (no bootstrap hostname to poison); within that
        // class the encrypted transport would win, here both are plaintext
        // so subscription order decides (tcp before bare UDP).
        assert_eq!(
            ranked,
            vec!["192.0.2.10", "223.5.5.5", "pb-dns.example.com"]
        );
        // Original order is untouched for cores that race every entry.
        assert_eq!(
            dns.specs()
                .iter()
                .map(|spec| spec.host.as_str())
                .collect::<Vec<_>>(),
            vec!["pb-dns.example.com", "192.0.2.10", "223.5.5.5"]
        );
    }

    #[test]
    fn ranking_puts_encrypted_ahead_of_plaintext_in_the_same_class() {
        let dns = ServerDns::new(
            vec![
                "tcp://1.2.3.4:53".into(),
                "tls://1.2.3.4:853".into(),
                "tls://dot.example.com".into(),
            ],
            None,
        )
        .unwrap();
        assert_eq!(
            dns.ranked_specs()
                .iter()
                .map(|spec| spec.key())
                .collect::<Vec<_>>(),
            vec![
                "tls|1.2.3.4|853|",
                "tcp|1.2.3.4|53|",
                "tls|dot.example.com|853|"
            ]
        );
        assert_eq!(
            dns.preferred_spec().map(|spec| spec.key()),
            Some("tls|1.2.3.4|853|".into())
        );
    }

    #[test]
    fn constructor_drops_unusable_input() {
        assert!(ServerDns::new(vec![], None).is_none());
        assert!(ServerDns::new(
            vec!["system".into(), "garbage://x".into()],
            Some("not-an-ip".into())
        )
        .is_none());
        let dns = ServerDns::new(
            vec!["system".into(), "tcp://1.2.3.4:53".into()],
            Some("192.0.2.11".into()),
        )
        .unwrap();
        assert_eq!(dns.nameservers, vec!["tcp://1.2.3.4:53"]);
        assert_eq!(dns.host.as_deref(), Some("192.0.2.11"));
        assert!(!dns.is_empty());
    }

    #[test]
    fn ip_literal_detection_tolerates_bracketed_ipv6() {
        assert!(is_ip_literal("1.2.3.4"));
        assert!(is_ip_literal("2001:db8::1"));
        assert!(is_ip_literal("[2001:db8::1]"));
        assert!(!is_ip_literal("edge.node"));
        assert!(!is_ip_literal(""));
    }

    #[test]
    fn serde_roundtrip_omits_absent_host() {
        let dns = ServerDns::new(vec!["tcp://1.2.3.4:53".into()], None).unwrap();
        let json = serde_json::to_string(&dns).unwrap();
        assert_eq!(json, r#"{"nameservers":["tcp://1.2.3.4:53"]}"#);
        assert_eq!(serde_json::from_str::<ServerDns>(&json).unwrap(), dns);
    }
}
