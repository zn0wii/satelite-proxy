//! Resolving node server hostnames the way their subscription says to —
//! outside any core.
//!
//! The cores resolve these names themselves (see `ProxyNode::server_dns`);
//! the app needs the same answers for the work it does with its own sockets —
//! the Nodes page TCP ping and smart switch's ranking pre-filter — where the
//! system resolver answers NXDOMAIN for an airport's private hostnames and
//! every such node looks dead.

use crate::domain::{DnsServerSpec, DnsTransport, ServerDns};
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::UdpSocket;
use tokio::time::timeout;

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
/// A DNS answer larger than this is not a response to an A/AAAA question.
const MAX_RESPONSE_BYTES: u64 = 64 * 1024;
/// Upper bound on labels + pointers followed while skipping one name.
const MAX_NAME_STEPS: usize = 128;
const CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_CACHE_ENTRIES: usize = 1024;

type ResolveCache = HashMap<String, (Instant, Vec<IpAddr>)>;

static RESOLVE_CACHE: LazyLock<Mutex<ResolveCache>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Addresses of `host` as `hint`'s resolvers answer it, IPv4 first — the
/// resolvers are tried in [`ServerDns::ranked_specs`] order and each gets at
/// most `budget` in total. `None` when none of them answered. Answers are
/// remembered briefly: one ping run usually names the same server many times.
pub async fn resolve_with_hint(
    hint: &ServerDns,
    host: &str,
    budget: Duration,
) -> Option<Vec<IpAddr>> {
    // A pinned address needs no lookup.
    if let Some(pinned) = hint
        .host
        .as_deref()
        .and_then(|addr| addr.parse::<IpAddr>().ok())
    {
        return Some(vec![pinned]);
    }
    let specs = hint.ranked_specs();
    let cache_key = format!(
        "{host}|{}",
        specs
            .iter()
            .map(DnsServerSpec::key)
            .collect::<Vec<_>>()
            .join(",")
    );
    if let Some(addresses) = cached(&cache_key) {
        return Some(addresses);
    }

    let deadline = Instant::now() + budget;
    for spec in &specs {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let query_id = next_query_id();
        if let Some(addresses) = query_spec(spec, host, query_id, remaining).await {
            if !addresses.is_empty() {
                remember(cache_key, addresses.clone());
                return Some(addresses);
            }
        }
    }
    None
}

async fn query_spec(
    spec: &DnsServerSpec,
    host: &str,
    query_id: u16,
    budget: Duration,
) -> Option<Vec<IpAddr>> {
    match spec.transport {
        DnsTransport::Udp => {
            let resolver = resolver_addr(spec).await?;
            timeout(
                budget,
                ask(|qtype| send_udp(resolver, host, query_id, qtype)),
            )
            .await
            .ok()?
        }
        DnsTransport::Tcp => {
            let resolver = resolver_addr(spec).await?;
            timeout(
                budget,
                ask(|qtype| send_tcp(resolver, host, query_id, qtype)),
            )
            .await
            .ok()?
        }
        DnsTransport::Https => timeout(
            budget,
            ask(|qtype| send_https(spec, host, query_id, qtype, budget)),
        )
        .await
        .ok()?,
        // No DNS-over-TLS / QUIC client in this app: such a resolver is
        // skipped and the next one tried.
        DnsTransport::Tls | DnsTransport::Quic => None,
    }
}

/// Asks for A, and for AAAA only when A came back empty (an IPv6-only server).
async fn ask<F, Fut>(ask_one: F) -> Option<Vec<IpAddr>>
where
    F: Fn(u16) -> Fut,
    Fut: std::future::Future<Output = Option<Vec<IpAddr>>>,
{
    let v4 = ask_one(QTYPE_A).await?;
    if !v4.is_empty() {
        return Some(v4);
    }
    let v6 = ask_one(QTYPE_AAAA).await.unwrap_or_default();
    Some(v6)
}

/// Where to reach a resolver: its address when it is an IP literal, else the
/// system resolver's answer for its name.
async fn resolver_addr(spec: &DnsServerSpec) -> Option<SocketAddr> {
    let port = spec.port_or_default();
    if let Ok(ip) = spec.host.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    tokio::net::lookup_host((spec.host.as_str(), port))
        .await
        .ok()?
        .next()
}

async fn send_udp(
    resolver: SocketAddr,
    host: &str,
    query_id: u16,
    qtype: u16,
) -> Option<Vec<IpAddr>> {
    let query = build_query(query_id, host, qtype)?;
    let bind = if resolver.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    // A fresh socket per question: the reply has to land on the port that
    // asked, so stray answers elsewhere can't be mistaken for it.
    let socket = UdpSocket::bind(bind).await.ok()?;
    socket.connect(resolver).await.ok()?;
    socket.send(&query).await.ok()?;
    let mut buffer = vec![0u8; 1500];
    let (len, _) = socket.recv_from(&mut buffer).await.ok()?;
    parse_addresses(&buffer[..len], query_id)
}

async fn send_tcp(
    resolver: SocketAddr,
    host: &str,
    query_id: u16,
    qtype: u16,
) -> Option<Vec<IpAddr>> {
    let query = build_query(query_id, host, qtype)?;
    let mut stream = TcpStream::connect(resolver).await.ok()?;
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&query);
    stream.write_all(&framed).await.ok()?;
    let mut len_bytes = [0u8; 2];
    stream.read_exact(&mut len_bytes).await.ok()?;
    let mut response = vec![0u8; u16::from_be_bytes(len_bytes) as usize];
    stream.read_exact(&mut response).await.ok()?;
    parse_addresses(&response, query_id)
}

/// DNS-over-HTTPS (`application/dns-message`). ureq is a blocking client, so
/// the exchange runs off the runtime, bounded by the caller's budget.
async fn send_https(
    spec: &DnsServerSpec,
    host: &str,
    query_id: u16,
    qtype: u16,
    budget: Duration,
) -> Option<Vec<IpAddr>> {
    let query = build_query(query_id, host, qtype)?;
    let url = https_url(spec);
    tokio::task::spawn_blocking(move || {
        let response = ureq::post(&url)
            .set("Content-Type", "application/dns-message")
            .timeout(budget)
            .send_bytes(&query)
            .ok()?;
        let mut body = Vec::new();
        response
            .into_reader()
            .take(MAX_RESPONSE_BYTES)
            .read_to_end(&mut body)
            .ok()?;
        parse_addresses(&body, query_id)
    })
    .await
    .ok()?
}

fn https_url(spec: &DnsServerSpec) -> String {
    let host = if spec.host.contains(':') {
        format!("[{}]", spec.host)
    } else {
        spec.host.clone()
    };
    let port = spec.port.map(|port| format!(":{port}")).unwrap_or_default();
    format!("https://{host}{port}{}", spec.path.as_deref().unwrap_or(""))
}

fn next_query_id() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.subsec_nanos() as u16)
        .unwrap_or(0);
    // An odd stride keeps consecutive questions apart; the time seed keeps
    // the sequence from being guessable across runs.
    seed.wrapping_add(NEXT.fetch_add(0x9E37, Ordering::Relaxed))
}

/// DNS query packet for `host`: one question, recursion desired.
fn build_query(query_id: u16, host: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut packet = Vec::with_capacity(host.len() + 18);
    packet.extend_from_slice(&query_id.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    // DNS names are case-insensitive; send the form every resolver echoes back.
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&[0, 1]);
    Some(packet)
}

/// A and AAAA records of a response to our question `query_id`. `None` when
/// the packet isn't such a response — another question's ID, an error rcode
/// (NXDOMAIN, REFUSED, …) or a truncated body; an empty `Vec` is a valid
/// "no such records".
fn parse_addresses(response: &[u8], query_id: u16) -> Option<Vec<IpAddr>> {
    let header = response.get(..12)?;
    if header[0..2] != query_id.to_be_bytes() || header[3] & 0x0F != 0 {
        return None;
    }
    let questions = u16::from_be_bytes([header[4], header[5]]) as usize;
    let answers = u16::from_be_bytes([header[6], header[7]]) as usize;

    let mut offset = 12;
    for _ in 0..questions {
        // Name, then the fixed QTYPE + QCLASS.
        offset = skip_name(response, offset)? + 4;
    }
    let mut addresses = Vec::new();
    for _ in 0..answers {
        offset = skip_name(response, offset)?;
        let fixed = response.get(offset..offset + 10)?;
        let record_type = u16::from_be_bytes([fixed[0], fixed[1]]);
        let data_len = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        offset += 10;
        let data = response.get(offset..offset + data_len)?;
        match (record_type, data) {
            (QTYPE_A, [a, b, c, d]) => addresses.push(IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d))),
            (QTYPE_AAAA, bytes) if bytes.len() == 16 => {
                addresses.push(IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(bytes).ok()?,
                )));
            }
            _ => {}
        }
        offset += data_len;
    }
    Some(addresses)
}

/// Offset just past the domain name at `offset`, following compression
/// pointers.
fn skip_name(packet: &[u8], offset: usize) -> Option<usize> {
    let (mut offset, mut resume) = (offset, None);
    for _ in 0..MAX_NAME_STEPS {
        let length = *packet.get(offset)? as usize;
        match length {
            0 => return Some(resume.unwrap_or(offset + 1)),
            0xC0..=0xFF => {
                // The name continues at the pointer's target; where the
                // reader resumes is fixed by the first pointer alone.
                if resume.is_some() {
                    return resume;
                }
                resume = Some(offset + 2);
                let low = *packet.get(offset + 1)? as usize;
                offset = ((length & 0x3F) << 8) | low;
            }
            0x41..=0xBF => return None,
            _ => offset += 1 + length,
        }
    }
    None
}

fn cached(key: &str) -> Option<Vec<IpAddr>> {
    let mut cache = RESOLVE_CACHE.lock().unwrap_or_else(|p| p.into_inner());
    match cache.get(key) {
        Some((at, addresses)) if at.elapsed() < CACHE_TTL => Some(addresses.clone()),
        Some(_) => {
            cache.remove(key);
            None
        }
        None => None,
    }
}

fn remember(key: String, addresses: Vec<IpAddr>) {
    let mut cache = RESOLVE_CACHE.lock().unwrap_or_else(|p| p.into_inner());
    if cache.len() >= MAX_CACHE_ENTRIES {
        cache.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
    }
    if cache.len() >= MAX_CACHE_ENTRIES {
        cache.clear();
    }
    cache.insert(key, (Instant::now(), addresses));
}

/// Test support shared with the ping tests in `latency`.
#[cfg(test)]
pub(crate) use tests::fake_resolver;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    const V4: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    const V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));

    fn octets(address: IpAddr) -> Vec<u8> {
        match address {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        }
    }

    /// The question `build_query` emits for `edge.node`.
    fn question(qtype: u16) -> Vec<u8> {
        let mut packet =
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04edge\x04node\x00".to_vec();
        packet.extend_from_slice(&qtype.to_be_bytes());
        packet.extend_from_slice(&[0, 1]);
        packet
    }

    fn push_record_body(packet: &mut Vec<u8>, record_type: u16, data: &[u8]) {
        packet.extend_from_slice(&record_type.to_be_bytes());
        packet.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        packet.extend_from_slice(&(data.len() as u16).to_be_bytes());
        packet.extend_from_slice(data);
    }

    fn push_record(packet: &mut Vec<u8>, record_type: u16, data: &[u8]) {
        packet.extend_from_slice(&[0xC0, 0x0C]);
        push_record_body(packet, record_type, data);
    }

    /// A resolver's reply to `query`: the same question, then records whose
    /// names are compressed to the question's.
    fn response(query: &[u8], rcode: u8, records: &[(u16, IpAddr)]) -> Vec<u8> {
        let mut packet = query.to_vec();
        packet[2] = 0x81;
        packet[3] = rcode;
        packet[7] = records.len() as u8;
        for (record_type, address) in records {
            push_record(&mut packet, *record_type, &octets(*address));
        }
        packet
    }

    #[test]
    fn build_query_encodes_one_question() {
        assert_eq!(
            build_query(0x1234, "edge.node", QTYPE_A).unwrap(),
            question(QTYPE_A)
        );
        assert_eq!(
            build_query(0x1234, "Edge.Node.", QTYPE_A).unwrap(),
            question(QTYPE_A),
            "case and the root dot don't change the wire name"
        );
        let long = "a".repeat(64);
        for host in ["", "a..b", "müjika.node", long.as_str()] {
            assert!(build_query(1, host, QTYPE_A).is_none(), "{host:?}");
        }
    }

    #[test]
    fn parse_addresses_reads_answers_behind_compressed_names() {
        let query = question(QTYPE_A);
        let packet = response(&query, 0, &[(QTYPE_A, V4), (QTYPE_AAAA, V6)]);
        assert_eq!(parse_addresses(&packet, 0x1234), Some(vec![V4, V6]));

        // A CNAME first: its target is a name we don't follow, the address
        // records after it still count.
        let mut packet = response(&query, 0, &[]);
        packet[7] = 2;
        push_record(&mut packet, 5, &[0xC0, 0x0C]);
        push_record(&mut packet, QTYPE_A, &octets(V4));
        assert_eq!(parse_addresses(&packet, 0x1234), Some(vec![V4]));

        // "No such records" is a valid, empty answer.
        assert_eq!(
            parse_addresses(&response(&query, 0, &[]), 0x1234),
            Some(vec![])
        );
    }

    #[test]
    fn parse_addresses_follows_pointer_chains_in_record_names() {
        let query = question(QTYPE_A);
        let mut packet = response(&query, 0, &[]);
        packet[7] = 2;
        // "a.edge.node", spelled as a label plus a pointer to the
        // question's name …
        packet.extend_from_slice(b"\x01a\xC0\x0C");
        push_record_body(&mut packet, QTYPE_A, &octets(V4));
        // … then a record whose name is a pointer to that pointer.
        let pointer_at = query.len() + 2;
        packet.extend_from_slice(&[0xC0, pointer_at as u8]);
        push_record_body(&mut packet, QTYPE_A, &octets(V4));
        assert_eq!(parse_addresses(&packet, 0x1234), Some(vec![V4, V4]));
    }

    #[test]
    fn parse_addresses_rejects_foreign_and_failed_answers() {
        let query = question(QTYPE_A);
        let good = response(&query, 0, &[(QTYPE_A, V4)]);
        assert_eq!(parse_addresses(&good, 0x1234), Some(vec![V4]));
        assert_eq!(
            parse_addresses(&good, 0x4321),
            None,
            "another question's reply"
        );
        assert_eq!(
            parse_addresses(&response(&query, 3, &[]), 0x1234),
            None,
            "NXDOMAIN"
        );
        assert_eq!(
            parse_addresses(&response(&query, 5, &[]), 0x1234),
            None,
            "REFUSED"
        );
        assert_eq!(
            parse_addresses(&good[..8], 0x1234),
            None,
            "truncated header"
        );
        assert_eq!(
            parse_addresses(&good[..good.len() - 2], 0x1234),
            None,
            "truncated record"
        );

        // A name that points at itself must still end: one pointer is
        // followed, a second one ends the name.
        let mut looping = response(&query, 0, &[]);
        looping[7] = 1;
        looping.extend_from_slice(&[0xC0, 0x0C]);
        push_record_body(&mut looping, QTYPE_A, &octets(V4));
        let name_at = query.len() as u8;
        looping[name_at as usize] = 0xC0;
        looping[name_at as usize + 1] = name_at;
        assert_eq!(parse_addresses(&looping, 0x1234), Some(vec![V4]));
    }

    /// A DNS server on the loopback interface that answers every A question
    /// with `answer` and counts what it was asked.
    pub(crate) async fn fake_resolver(asked: Arc<AtomicU32>, answer: IpAddr) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let asked = Arc::clone(&asked);
                tokio::spawn(async move {
                    let mut len_bytes = [0u8; 2];
                    if socket.read_exact(&mut len_bytes).await.is_err() {
                        return;
                    }
                    let mut query = vec![0u8; u16::from_be_bytes(len_bytes) as usize];
                    if socket.read_exact(&mut query).await.is_err() {
                        return;
                    }
                    asked.fetch_add(1, Ordering::SeqCst);
                    let is_v4_question = query[query.len() - 4..] == [0, 1, 0, 1];
                    let records: &[(u16, IpAddr)] = if is_v4_question {
                        &[(QTYPE_A, answer)]
                    } else {
                        &[]
                    };
                    let reply = response(&query, 0, records);
                    let mut framed = (reply.len() as u16).to_be_bytes().to_vec();
                    framed.extend_from_slice(&reply);
                    let _ = socket.write_all(&framed).await;
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn resolves_through_the_declared_tcp_resolver_and_remembers_it() {
        let asked = Arc::new(AtomicU32::new(0));
        let port = fake_resolver(Arc::clone(&asked), V4).await;
        let hint = ServerDns::new(vec![format!("tcp://127.0.0.1:{port}")], None).unwrap();
        let budget = Duration::from_secs(3);

        assert_eq!(
            resolve_with_hint(&hint, "edge.node", budget).await,
            Some(vec![V4])
        );
        assert_eq!(
            resolve_with_hint(&hint, "edge.node", budget).await,
            Some(vec![V4]),
            "the second lookup is served from memory"
        );
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn moves_on_from_a_resolver_it_cannot_ask() {
        let asked = Arc::new(AtomicU32::new(0));
        let port = fake_resolver(Arc::clone(&asked), V4).await;
        // DNS-over-TLS has no client here; the next resolver gets asked.
        let hint = ServerDns::new(
            vec![
                format!("tls://127.0.0.1:{port}"),
                format!("tcp://127.0.0.1:{port}"),
            ],
            None,
        )
        .unwrap();
        assert_eq!(
            resolve_with_hint(&hint, "edge.node", Duration::from_secs(3)).await,
            Some(vec![V4])
        );
    }

    // Real resolvers, real wire format. `cargo test --lib live_resolves -- --ignored`
    #[tokio::test]
    #[ignore]
    async fn live_resolves_over_udp_tcp_and_https() {
        for url in [
            "udp://223.5.5.5",
            "tcp://223.5.5.5",
            "https://223.5.5.5/dns-query",
            "https://dns.alidns.com/dns-query",
            "https://doh.pub/dns-query",
        ] {
            let hint = ServerDns::new(vec![url.into()], None).unwrap();
            let addresses =
                resolve_with_hint(&hint, "www.example.com", Duration::from_secs(6)).await;
            assert!(addresses.is_some_and(|list| !list.is_empty()), "{url}");
        }
        // An airport's private hostname through the resolver its
        // subscription declares — public DNS answers NXDOMAIN for it.
        let hint = ServerDns::new(vec!["tcp://192.0.2.10:39321".into()], None).unwrap();
        let addresses = resolve_with_hint(&hint, "edge.node", Duration::from_secs(6)).await;
        assert!(addresses.is_some_and(|list| !list.is_empty()));
    }

    #[tokio::test]
    async fn a_pinned_address_needs_no_lookup() {
        let hint = ServerDns::new(
            vec!["tcp://127.0.0.1:1".into()],
            Some("203.0.113.99".into()),
        )
        .unwrap();
        assert_eq!(
            resolve_with_hint(&hint, "edge.node", Duration::from_secs(3)).await,
            Some(vec!["203.0.113.99".parse().unwrap()])
        );
    }
}
