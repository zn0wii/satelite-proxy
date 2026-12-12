//! Core-specific shapes of subscription-declared proxy-server resolvers
//! (see `domain::ServerDns`).
//!
//! The three generators are otherwise independent; this is the one place
//! they share, because all three need the same translation of one resolver
//! URL into their core's DNS server shape.

use crate::domain::{DnsServerSpec, DnsTransport};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Tag prefix of the sing-box DNS servers generated for node-server
/// resolvers. Distinct from every other DNS tag (`dns-local` / `dns-cn` /
/// `dns-remote` / `dns-fakeip` / `dns-hosts`).
const SINGBOX_TAG_PREFIX: &str = "dns-node-";

fn scheme(transport: DnsTransport) -> &'static str {
    match transport {
        DnsTransport::Udp => "udp",
        DnsTransport::Tcp => "tcp",
        DnsTransport::Tls => "tls",
        DnsTransport::Quic => "quic",
        DnsTransport::Https => "https",
    }
}

/// `host[:port]` for a URL authority — IPv6 hosts are bracketed.
fn authority(host: &str, port: Option<u16>) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    match port {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

/// Stable sing-box DNS server tag for one resolver — nodes sharing a
/// resolver share the server definition.
pub(crate) fn singbox_resolver_tag(spec: &DnsServerSpec) -> String {
    let digest = Sha256::digest(spec.key().as_bytes());
    format!("{SINGBOX_TAG_PREFIX}{}", hex::encode(&digest[..6]))
}

/// Canonical form of a node server hostname for DNS keys — trimmed, without
/// the root dot, lowercased.
pub(crate) fn server_hostname(server: &str) -> String {
    server.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// sing-box 1.12+ DNS server object for one resolver.
///
/// No `detour` is emitted: an absent detour is already a direct dial, and
/// sing-box refuses an explicit one at start (`detour to an empty direct
/// outbound makes no sense`, v1.14.0 — `check` passes, `run` dies).
///
/// A hostname server needs `bootstrap` (the tag of
/// `route.default_domain_resolver`) as its own `domain_resolver`: since 1.14
/// a domain-addressed DNS server is rejected at start unless exactly one
/// DNS server exists (`missing domain resolver for domain server address`).
pub(crate) fn singbox_resolver_server(spec: &DnsServerSpec, tag: &str, bootstrap: &str) -> Value {
    let mut server = json!({
        "type": scheme(spec.transport),
        "tag": tag,
        "server": spec.host,
    });
    if let Some(port) = spec.port {
        server["server_port"] = json!(port);
    }
    if let Some(path) = &spec.path {
        server["path"] = json!(path);
    }
    if !spec.host_is_ip() {
        server["domain_resolver"] = json!(bootstrap);
    }
    server
}

/// mihomo nameserver URL. Always carries an explicit scheme and never the
/// `#proxy` adapter suffix the subscription may have had — that names an
/// adapter of the subscription's own config, which the generated config
/// doesn't define (mihomo refuses to load over an unknown one).
pub(crate) fn mihomo_resolver_url(spec: &DnsServerSpec) -> String {
    format!(
        "{}://{}{}",
        scheme(spec.transport),
        authority(&spec.host, spec.port),
        spec.path.as_deref().unwrap_or("")
    )
}

/// Xray `dns.servers` entry for one resolver (`address`, plus `port` where
/// the address form has no place for it).
pub(crate) fn xray_resolver_address(spec: &DnsServerSpec) -> Value {
    if spec.transport == DnsTransport::Udp {
        // A bare address is UDP in Xray; its port goes in the `port` field.
        let mut server = json!({ "address": spec.host });
        if let Some(port) = spec.port {
            server["port"] = json!(port);
        }
        server
    } else {
        json!({ "address": mihomo_resolver_url(spec) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::parse_dns_server_url;

    fn spec(url: &str) -> DnsServerSpec {
        parse_dns_server_url(url).expect("url")
    }

    #[test]
    fn singbox_server_shapes() {
        let tcp = spec("tcp://192.0.2.10:39321");
        assert_eq!(
            singbox_resolver_server(&tcp, "t", "dns-local"),
            json!({
                "type": "tcp",
                "tag": "t",
                "server": "192.0.2.10",
                "server_port": 39321,
            })
        );
        // IP-literal servers need no bootstrap resolver.
        assert!(singbox_resolver_server(&tcp, "t", "dns-local")
            .get("domain_resolver")
            .is_none());

        let doh = spec("https://pb-dns.example.com:8443/dns-query/t0ken#DIRECT");
        assert_eq!(
            singbox_resolver_server(&doh, "t", "dns-cn"),
            json!({
                "type": "https",
                "tag": "t",
                "server": "pb-dns.example.com",
                "server_port": 8443,
                "path": "/dns-query/t0ken",
                "domain_resolver": "dns-cn",
            })
        );
        // No detour — sing-box rejects an explicit direct one at start.
        for url in [
            "tcp://1.2.3.4:53",
            "https://doh.example/dns-query",
            "223.5.5.5",
        ] {
            let server = singbox_resolver_server(&spec(url), "t", "dns-local");
            assert!(server.get("detour").is_none(), "{url}");
        }
        // Defaults are left to the core rather than spelled out.
        let udp = singbox_resolver_server(&spec("223.5.5.5"), "t", "dns-local");
        assert!(udp.get("server_port").is_none());
        assert_eq!(udp["type"], json!("udp"));
    }

    #[test]
    fn tags_are_stable_and_shared() {
        let a = singbox_resolver_tag(&spec("tcp://192.0.2.10:39321"));
        let b = singbox_resolver_tag(&spec("tcp://192.0.2.10:39321#DIRECT"));
        let c = singbox_resolver_tag(&spec("tcp://192.0.2.10:39322"));
        assert_eq!(a, b, "proxy suffix and spelling must not change the tag");
        assert_ne!(a, c);
        assert!(a.starts_with("dns-node-"));
        assert_eq!(a.len(), "dns-node-".len() + 12);
    }

    #[test]
    fn mihomo_urls_carry_scheme_and_no_adapter_suffix() {
        assert_eq!(
            mihomo_resolver_url(&spec("tcp://192.0.2.10:39321#DIRECT")),
            "tcp://192.0.2.10:39321"
        );
        assert_eq!(
            mihomo_resolver_url(&spec(
                "https://pb-dns.example.com:8443/dns-query/t0ken#DIRECT"
            )),
            "https://pb-dns.example.com:8443/dns-query/t0ken"
        );
        assert_eq!(mihomo_resolver_url(&spec("223.5.5.5")), "udp://223.5.5.5");
        assert_eq!(
            mihomo_resolver_url(&spec("udp://[2001:db8::1]:5353")),
            "udp://[2001:db8::1]:5353"
        );
    }

    #[test]
    fn xray_addresses() {
        // Verified against Xray v26.3.27: a `tcp://host:port` address honors
        // the port, a bare address is UDP and takes it from the `port` field.
        assert_eq!(
            xray_resolver_address(&spec("tcp://192.0.2.10:39321")),
            json!({ "address": "tcp://192.0.2.10:39321" })
        );
        assert_eq!(
            xray_resolver_address(&spec("192.0.2.10:39321")),
            json!({ "address": "192.0.2.10", "port": 39321 })
        );
        assert_eq!(
            xray_resolver_address(&spec("223.5.5.5")),
            json!({ "address": "223.5.5.5" })
        );
        assert_eq!(
            xray_resolver_address(&spec("https://pb-dns.example.com:8443/dns-query/t0ken")),
            json!({ "address": "https://pb-dns.example.com:8443/dns-query/t0ken" })
        );
    }
}
