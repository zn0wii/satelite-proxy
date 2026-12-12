//! Latency probe helpers.
//!
//! - **UI 测速** (`test_nodes_latency`): through-kernel clash delay API for
//!   every protocol when the core is running — a TCP-connect probe measures
//!   raw reachability, which lies about proxy health (e.g. mihomo/other-core
//!   nodes pass TCP handshakes with flying colors and die mid-proxy). Direct
//!   TCP is the fallback when the core is stopped or the caller has no
//!   mapping into the running config (custom sing-box profiles). UDP-only
//!   protocols (hysteria/hysteria2/tuic) have no TCP fallback at all —
//!   without the core they report an explicit "start the proxy" error.
//! - **Smart switch**: `probe_nodes_ranked` (TCP ping for TCP-capable
//!   nodes, kernel URL probe for QUIC-only) is the cheap ORDERING
//!   pre-filter; every pick that matters — exit patrol, candidate
//!   verification, the current-node comparison baseline — is a
//!   `probe_nodes` through-kernel URL probe, so no switch is ever made on
//!   ping alone (see smart_switch).
//!
//! Clash path uses **unified delay** (like mihomo / FlClash): probe twice and
//! report the second RTT so handshake / cold-connect bias is reduced.

use crate::api::{ClashApi, UnifiedDelay};
use crate::config::outbound_tag;
use crate::domain::{is_ip_literal, ProxyNode, ServerDns};
use crate::error::AppResult;
use crate::services::node_dns;
use crate::services::unified_delay;
use serde::Serialize;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;

const DEFAULT_TIMEOUT_MS: u64 = 5000;
const DEFAULT_CONCURRENCY: usize = 30;
const GLOBAL_CONCURRENCY: usize = 30;
/// Shared probe-result TTL (successes; failures use [`FAILURE_CACHE_TTL`]).
/// This is also what smart_switch's background ranking/health probes read —
/// kept short (30s) so a "cached" number never lingers long.
const CACHE_TTL: Duration = Duration::from_secs(30);
const FAILURE_CACHE_TTL: Duration = Duration::from_secs(15);
const MAX_CACHE_ENTRIES: usize = 4096;
const CACHE_TRIM_TO: usize = 3072;

static GLOBAL_SEMAPHORE: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(GLOBAL_CONCURRENCY)));
struct ProbeCache {
    entries: HashMap<String, (Instant, LatencyResult)>,
    last_prune: Instant,
}

static PROBE_CACHE: LazyLock<Mutex<ProbeCache>> = LazyLock::new(|| {
    Mutex::new(ProbeCache {
        entries: HashMap::new(),
        last_prune: Instant::now(),
    })
});
static PROBE_LOCKS: LazyLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Debug, Clone, Serialize)]
pub struct LatencyResult {
    pub id: String,
    pub name: String,
    /// None means timeout / unreachable
    pub latency_ms: Option<u32>,
    pub error: Option<String>,
    pub tested_at: i64,
    /// `clash_api` | `tcp`
    pub method: String,
}

pub async fn probe_nodes(
    nodes: &[ProxyNode],
    timeout_ms: Option<u64>,
    concurrency: Option<usize>,
    clash: Option<ClashApi>,
    probe_url: String,
) -> AppResult<Vec<LatencyResult>> {
    probe_nodes_streaming(
        nodes,
        timeout_ms,
        concurrency,
        clash,
        probe_url,
        |_| {},
        true,
    )
    .await
}

/// Same as [`probe_nodes`], but invokes `on_result` the moment each probe
/// completes (completion order, which trails the input order since tasks
/// launch front-to-back) so the UI can render results one node at a time
/// instead of waiting for the whole batch. The returned Vec is still
/// re-sorted into the caller's input order.
///
/// `use_cache = false` (user-triggered runs) skips reading cached results —
/// every node is really probed — while the fresh result is still written
/// back for background consumers (smart_switch).
pub async fn probe_nodes_streaming(
    nodes: &[ProxyNode],
    timeout_ms: Option<u64>,
    concurrency: Option<usize>,
    clash: Option<ClashApi>,
    probe_url: String,
    on_result: impl Fn(&LatencyResult) + Send,
    use_cache: bool,
) -> AppResult<Vec<LatencyResult>> {
    let timeout_ms = timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
    let concurrency = concurrency.unwrap_or(DEFAULT_CONCURRENCY).max(1);
    let mut pending = nodes.iter().cloned().enumerate();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..concurrency.min(nodes.len()) {
        if let Some((index, node)) = pending.next() {
            spawn_probe_task(
                &mut tasks,
                index,
                node,
                timeout_ms,
                clash.clone(),
                probe_url.clone(),
                use_cache,
            );
        }
    }

    let mut indexed_results = Vec::with_capacity(nodes.len());
    let mut task_errors = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((index, result)) => {
                on_result(&result);
                indexed_results.push((index, result));
            }
            Err(e) => task_errors.push(LatencyResult {
                id: String::new(),
                name: String::new(),
                latency_ms: None,
                error: Some(format!("join error: {e}")),
                tested_at: now_secs(),
                method: "error".into(),
            }),
        }
        if let Some((index, node)) = pending.next() {
            spawn_probe_task(
                &mut tasks,
                index,
                node,
                timeout_ms,
                clash.clone(),
                probe_url.clone(),
                use_cache,
            );
        }
    }
    indexed_results.sort_unstable_by_key(|(index, _)| *index);
    let mut results: Vec<_> = indexed_results
        .into_iter()
        .map(|(_, result)| result)
        .collect();
    results.append(&mut task_errors);
    Ok(results)
}

/// Pure-TCP fast ping for the Nodes page "Ping 测试" button: direct TCP
/// reachability, never routed through the kernel even when the core is
/// running — that's the point (the through-kernel path is accurate but
/// slow). Reuses the probe pool (caller-set concurrency, per-key coalescing
/// and the shared `tcp|` cache). QUIC-only protocols have no TCP port to
/// ping at all, so their `unsupported` note is rewritten from the
/// "core not running" wording into a ping-appropriate one.
pub async fn ping_nodes(
    nodes: &[ProxyNode],
    timeout_ms: Option<u64>,
    concurrency: Option<usize>,
) -> AppResult<Vec<LatencyResult>> {
    ping_nodes_streaming(nodes, timeout_ms, concurrency, |_| {}, true).await
}

/// [`ping_nodes`] with per-node completion callbacks — see
/// [`probe_nodes_streaming`] (also for the `use_cache` semantics).
pub async fn ping_nodes_streaming(
    nodes: &[ProxyNode],
    timeout_ms: Option<u64>,
    concurrency: Option<usize>,
    on_result: impl Fn(&LatencyResult) + Send,
    use_cache: bool,
) -> AppResult<Vec<LatencyResult>> {
    let mut results = probe_nodes_streaming(
        nodes,
        timeout_ms,
        concurrency,
        None,
        String::new(),
        on_result,
        use_cache,
    )
    .await?;
    for r in &mut results {
        if r.method == "unsupported" {
            r.error =
                Some("QUIC-only protocol: no TCP port to ping — use the real-latency test with the core running".into());
        }
    }
    Ok(results)
}

/// Ranking probe for smart switch: TCP ping for every TCP-capable node —
/// empirically a better speed correlate than through-kernel URL probes,
/// whose numbers are dominated by probe-server and TLS variance — and the
/// kernel URL probe only for QUIC-only protocols, which have no TCP port
/// to ping. Keeps candidate ranking and the current-node comparison
/// like-for-like (see smart_switch). `clash` serves the QUIC fallback;
/// without it those nodes come back `unsupported`. Results keep the
/// caller's node order.
pub async fn probe_nodes_ranked(
    nodes: &[ProxyNode],
    timeout_ms: u64,
    concurrency: usize,
    clash: Option<ClashApi>,
    probe_url: &str,
) -> AppResult<Vec<LatencyResult>> {
    if nodes.is_empty() {
        return Ok(vec![]);
    }
    let mut tcp_nodes = Vec::new();
    let mut udp_nodes = Vec::new();
    for node in nodes {
        if node.protocol.is_udp_only() {
            udp_nodes.push(node.clone());
        } else {
            tcp_nodes.push(node.clone());
        }
    }
    let tcp_results = if tcp_nodes.is_empty() {
        Vec::new()
    } else {
        ping_nodes(&tcp_nodes, Some(timeout_ms), Some(concurrency)).await?
    };
    let udp_results = if udp_nodes.is_empty() {
        Vec::new()
    } else {
        probe_nodes(
            &udp_nodes,
            Some(timeout_ms),
            Some(concurrency),
            clash,
            probe_url.to_string(),
        )
        .await?
    };
    // Merge back into the caller's order so index-based consumers are stable.
    let by_id: HashMap<String, LatencyResult> = tcp_results
        .into_iter()
        .chain(udp_results)
        .map(|r| (r.id.clone(), r))
        .collect();
    Ok(nodes
        .iter()
        .map(|n| {
            by_id.get(&n.id).cloned().unwrap_or(LatencyResult {
                id: n.id.clone(),
                name: n.name.clone(),
                latency_ms: None,
                error: Some("missing probe result".into()),
                tested_at: now_secs(),
                method: "error".into(),
            })
        })
        .collect())
}

fn spawn_probe_task(
    tasks: &mut tokio::task::JoinSet<(usize, LatencyResult)>,
    index: usize,
    node: ProxyNode,
    timeout_ms: u64,
    clash: Option<ClashApi>,
    probe_url: String,
    use_cache: bool,
) {
    tasks.spawn(async move {
        let id = node.id.clone();
        let name = node.name.clone();
        let server = node.server.clone();
        let server_dns = node.server_dns.clone();
        let port = node.port;
        let tag = outbound_tag(&node);
        // Through-kernel delay is the only meaningful health signal for TCP
        // protocols too: a plain TCP connect succeeds for nodes whose proxy
        // path is broken (e.g. mihomo/other-core nodes ace TCP handshakes and
        // then die mid-proxy). Whenever the core is up, ask the kernel to
        // dial the probe URL through the node; direct TCP remains the
        // fallback for a stopped core and for callers without a mapping
        // into the running config (custom sing-box profiles, Xray metrics
        // mode). UDP-only protocols cannot fall back at all — report that
        // explicitly instead of a TCP probe that can only ever time out.
        let use_clash = clash.is_some();
        if node.protocol.is_udp_only() && clash.is_none() {
            return (
                index,
                LatencyResult {
                    id,
                    name,
                    latency_ms: None,
                    error: Some("core not running: start the proxy to test this protocol".into()),
                    tested_at: now_secs(),
                    method: "unsupported".into(),
                },
            );
        }
        let key = if use_clash {
            let api = clash.as_ref().expect("checked by use_clash");
            format!(
                "clash|{}|{}|{id}|{tag}|{probe_url}|{timeout_ms}",
                api.base, api.secret
            )
        } else {
            format!("tcp|{id}|{server}|{port}|{timeout_ms}")
        };
        let result = probe_coalesced(key, use_cache, move || async move {
            if use_clash {
                probe_clash(
                    clash.expect("checked by use_clash"),
                    id,
                    name,
                    tag,
                    probe_url,
                    timeout_ms,
                )
                .await
            } else {
                probe_tcp(id, name, &server, port, server_dns, timeout_ms).await
            }
        })
        .await;
        (index, result)
    });
}

/// Shared probe entry: in-flight coalescing (per-key lock) + result cache.
/// `use_cache = false` skips both cache reads — the caller always wants a
/// real measurement — but the fresh result is still written back so
/// background consumers (smart_switch) can reuse it.
async fn probe_coalesced<F, Fut>(key: String, use_cache: bool, probe: F) -> LatencyResult
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = LatencyResult>,
{
    if use_cache {
        if let Some(result) = cached_result(&key) {
            return result;
        }
    }

    let probe_lock = {
        let mut map = PROBE_LOCKS.lock().unwrap_or_else(|p| p.into_inner());
        Arc::clone(
            map.entry(key.clone())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    };
    let key_wait_started = Instant::now();
    let _key_guard = probe_lock.lock().await;
    let key_wait = key_wait_started.elapsed();
    // Double-check behind the lock — but only when reading cache is allowed
    // at all; a bypass run must really probe even if another caller just
    // finished one.
    if use_cache {
        if let Some(result) = cached_result(&key) {
            return result;
        }
    }

    let permit_started = Instant::now();
    let _global_permit = Arc::clone(&GLOBAL_SEMAPHORE)
        .acquire_owned()
        .await
        .expect("global probe semaphore");
    let permit_wait = permit_started.elapsed();
    let probe_started = Instant::now();
    let result = probe().await;
    let probe_took = probe_started.elapsed();
    // Slow-probe diagnostics: with per-key merging and a global concurrency
    // cap, a probe's wall time far above its own budget means queueing —
    // these lines pinpoint which layer ate the wait (2026-09-13 incident).
    let total = key_wait_started.elapsed();
    if total > Duration::from_secs(5) {
        crate::app_log::debug(
            "probe",
            format!(
                "slow probe: key_wait={key_wait:?} permit_wait={permit_wait:?} probe={probe_took:?} total={total:?}"
            ),
        );
    }
    cache_result(key.clone(), result.clone());
    let mut locks = PROBE_LOCKS.lock().unwrap_or_else(|p| p.into_inner());
    if locks
        .get(&key)
        .map(|current| Arc::ptr_eq(current, &probe_lock))
        .unwrap_or(false)
    {
        locks.remove(&key);
    }
    result
}

fn cached_result(key: &str) -> Option<LatencyResult> {
    let mut cache = PROBE_CACHE.lock().unwrap_or_else(|p| p.into_inner());
    match cache.entries.get(key) {
        Some((at, result)) if at.elapsed() < cache_ttl(result) => Some(result.clone()),
        Some(_) => {
            cache.entries.remove(key);
            None
        }
        None => None,
    }
}

fn cache_result(key: String, result: LatencyResult) {
    let mut cache = PROBE_CACHE.lock().unwrap_or_else(|p| p.into_inner());
    let now = Instant::now();
    if cache.last_prune.elapsed() >= FAILURE_CACHE_TTL
        || (cache.entries.len() >= MAX_CACHE_ENTRIES && !cache.entries.contains_key(&key))
    {
        cache
            .entries
            .retain(|_, (at, cached)| at.elapsed() < cache_ttl(cached));
        cache.last_prune = now;
    }
    if cache.entries.len() >= MAX_CACHE_ENTRIES && !cache.entries.contains_key(&key) {
        let remove_count = cache.entries.len().saturating_sub(CACHE_TRIM_TO) + 1;
        let mut oldest: Vec<_> = cache
            .entries
            .iter()
            .map(|(entry_key, (at, _))| (entry_key.clone(), *at))
            .collect();
        oldest.sort_unstable_by_key(|(_, at)| *at);
        for (entry_key, _) in oldest.into_iter().take(remove_count) {
            cache.entries.remove(&entry_key);
        }
    }
    cache.entries.insert(key, (now, result));
}

fn cache_ttl(result: &LatencyResult) -> Duration {
    if result.latency_ms.is_some() {
        CACHE_TTL
    } else {
        FAILURE_CACHE_TTL
    }
}

async fn probe_clash(
    api: ClashApi,
    id: String,
    name: String,
    tag: String,
    probe_url: String,
    timeout_ms: u64,
) -> LatencyResult {
    let tested_at = now_secs();
    let measured = match &api.unified {
        // sing-box: every delay-API call opens a fresh connection, so the
        // app sends the two requests over one itself, through the lane.
        Some(UnifiedDelay::Lane(lane)) => {
            unified_delay::measure(lane, &tag, &probe_url, Duration::from_millis(timeout_ms)).await
        }
        // mihomo with `unified-delay`: its API already answers with the
        // warm request, one call is the whole measurement.
        Some(UnifiedDelay::Core) => tokio::task::spawn_blocking(move || {
            api.delay(&tag, &probe_url, timeout_ms)
                .map_err(|error| error.to_string())
        })
        .await
        .unwrap_or_else(|e| Err(format!("join: {e}"))),
        // Custom profile — whether the core reports unified delay is not
        // known: two URL tests, the second preferred, as before.
        None => tokio::task::spawn_blocking(move || {
            let first = api.delay(&tag, &probe_url, timeout_ms);
            let second = api.delay(&tag, &probe_url, timeout_ms);
            match (first, second) {
                (_, Ok(ms2)) => Ok(ms2),
                (Ok(ms1), Err(_)) => Ok(ms1),
                (Err(e1), Err(e2)) => Err(format!("{e1}; retry: {e2}")),
            }
        })
        .await
        .unwrap_or_else(|e| Err(format!("join: {e}"))),
    };

    let (latency_ms, error) = match measured {
        Ok(ms) => (Some(ms), None),
        Err(e) => (None, Some(e)),
    };
    LatencyResult {
        id,
        name,
        latency_ms,
        error,
        tested_at,
        method: "clash_api".into(),
    }
}

/// Direct TCP handshake with the node's server. A server named by a hostname
/// its subscription declares resolvers for (`ProxyNode::server_dns`) is
/// resolved through those first — the system resolver has never heard of an
/// airport's private names — and through the system resolver only when they
/// don't answer. The reported time is the handshake alone, never the lookup.
async fn probe_tcp(
    id: String,
    name: String,
    server: &str,
    port: u16,
    server_dns: Option<ServerDns>,
    timeout_ms: u64,
) -> LatencyResult {
    let tested_at = now_secs();
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);

    let mut lookup_note: Option<String> = None;
    let addresses = match &server_dns {
        Some(hint) if !is_ip_literal(server) => {
            // The rest of the budget stays for the handshake and, should the
            // resolvers stay silent, the system-resolver fallback.
            let budget = deadline
                .saturating_duration_since(Instant::now())
                .mul_f64(0.6);
            match node_dns::resolve_with_hint(hint, server, budget).await {
                Some(addresses) => Some(addresses),
                None => {
                    lookup_note = Some("subscription resolvers gave no address".into());
                    None
                }
            }
        }
        _ => None,
    };

    let start = Instant::now();
    let connected = match addresses {
        Some(addresses) => connect_each(&addresses, port, deadline).await,
        None => {
            let addr = format!("{server}:{port}");
            let remaining = deadline.saturating_duration_since(Instant::now());
            match timeout(remaining, TcpStream::connect(addr.as_str())).await {
                Ok(Ok(stream)) => Ok(stream),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err("timeout".into()),
            }
        }
    };
    match connected {
        Ok(_stream) => {
            let ms = start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
            LatencyResult {
                id,
                name,
                latency_ms: Some(ms),
                error: None,
                tested_at,
                method: "tcp".into(),
            }
        }
        Err(mut error) => {
            if let Some(note) = lookup_note {
                error = format!("{error} ({note})");
            }
            LatencyResult {
                id,
                name,
                latency_ms: None,
                error: Some(error),
                tested_at,
                method: "tcp".into(),
            }
        }
    }
}

/// Handshake with the first of `addresses` that accepts. Each gets an equal
/// share of what is left of `deadline`, so one black-holing address can't
/// starve the others.
async fn connect_each(
    addresses: &[IpAddr],
    port: u16,
    deadline: Instant,
) -> Result<TcpStream, String> {
    let mut last = "no address".to_string();
    for (index, address) in addresses.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let share = remaining / u32::try_from(addresses.len() - index).unwrap_or(1);
        let attempt = TcpStream::connect(SocketAddr::new(*address, port));
        match timeout(share, attempt).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last = e.to_string(),
            Err(_) => last = "timeout".into(),
        }
    }
    Err(last)
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn result(ms: Option<u32>) -> LatencyResult {
        LatencyResult {
            id: "test-node".into(),
            name: "test".into(),
            latency_ms: ms,
            error: ms.is_none().then(|| "failed".into()),
            tested_at: now_secs(),
            method: "test".into(),
        }
    }

    fn unique_key(label: &str) -> String {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        format!("test|{label}|{}", NEXT.fetch_add(1, Ordering::Relaxed))
    }

    fn node(protocol: crate::domain::Protocol) -> ProxyNode {
        use crate::domain::ProtocolConfig;
        ProxyNode {
            id: unique_key("node"),
            name: "test-node".into(),
            protocol,
            server: "127.0.0.1".into(),
            // Nothing listens here; TCP connect fails fast (connection refused)
            // instead of waiting out the timeout.
            port: 1,
            tls: None,
            transport: None,
            udp: None,
            config: ProtocolConfig::Hysteria2 {
                password: "x".into(),
                up_mbps: None,
                down_mbps: None,
                obfs: None,
                obfs_password: None,
            },
            source: None,
            raw: None,
            latency_ms: None,
            latency_at: None,
            server_dns: None,
        }
    }

    // Hysteria2/Hysteria/Tuic are QUIC-only: a plain TCP connect to their port
    // always fails regardless of node health, so probe_nodes must route them
    // through the clash delay API (when available) instead of TCP. This is
    // the behavior the UI "测速" bug report depended on — without it, every
    // hy2 node reports a spurious timeout even when the node is reachable.
    #[tokio::test]
    async fn udp_only_protocols_use_clash_api_when_available_not_tcp() {
        use crate::domain::Protocol;

        // Nothing is listening on this port; ClashApi::delay will fail, but
        // the point under test is *which* probe path ran, recorded in
        // LatencyResult::method regardless of success.
        let clash = crate::api::ClashApi::new("127.0.0.1", 1, "secret");

        for protocol in [Protocol::Hysteria2, Protocol::Hysteria, Protocol::Tuic] {
            let nodes = vec![node(protocol)];
            let results = probe_nodes(
                &nodes,
                Some(200),
                Some(1),
                Some(clash.clone()),
                String::new(),
            )
            .await
            .unwrap();
            assert_eq!(
                results[0].method, "clash_api",
                "{protocol:?} must probe via clash_api, not raw TCP"
            );
        }

        // A TCP-based protocol also probes through the kernel when the
        // clash API is available — raw TCP reachability lies about proxy
        // health (e.g. mihomo/other-core nodes ace TCP and die mid-proxy).
        // The delay call itself fails here (nothing on port 1), but the
        // point under test is *which* probe path ran.
        let nodes = vec![node(Protocol::Shadowsocks)];
        let results = probe_nodes(&nodes, Some(200), Some(1), Some(clash), String::new())
            .await
            .unwrap();
        assert_eq!(results[0].method, "clash_api");
    }

    // With a probe lane attached (sing-box), the app measures the unified
    // delay itself through it: the warm request is the number, and the
    // result still counts as a real measurement — never as a TCP ping, which
    // the store would never let overwrite one.
    #[tokio::test]
    async fn a_probe_lane_reports_the_warm_request_as_a_real_latency() {
        use crate::api::{UnifiedDelay, UnifiedLane};
        use crate::domain::Protocol;
        use crate::services::unified_delay::test_support::fake_lane;
        use base64::Engine as _;
        use std::time::Duration;

        let (port, seen) = fake_lane(Duration::from_millis(200), Duration::from_millis(20), false);
        let clash = ClashApi::new("127.0.0.1", 1, "secret").with_unified_delay(UnifiedDelay::Lane(
            UnifiedLane {
                port,
                secret: "s3cret".into(),
            },
        ));

        let nodes = vec![node(Protocol::Shadowsocks)];
        let results = probe_nodes(
            &nodes,
            Some(2_000),
            Some(1),
            Some(clash),
            "http://probe.invalid/generate_204".into(),
        )
        .await
        .unwrap();

        let ms = results[0].latency_ms.expect("the lane answered");
        assert!(
            ms < 120,
            "the first request's wait leaked into the number: {ms}ms"
        );
        assert_eq!(results[0].method, "clash_api");
        // Both requests left through the node's own account.
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("{}:s3cret", outbound_tag(&nodes[0])))
        );
        let authorization = seen.authorization.lock().unwrap().clone();
        assert_eq!(authorization, vec![expected.clone(), expected]);
    }

    // Without the clash API (core stopped / custom profiles / Xray), TCP
    // protocols fall back to the direct-TCP probe — still the raw signal,
    // but the only one available.
    #[tokio::test]
    async fn tcp_protocols_fall_back_to_direct_probe_without_clash_api() {
        use crate::domain::Protocol;
        let nodes = vec![node(Protocol::Shadowsocks)];
        let results = probe_nodes(&nodes, Some(200), Some(1), None, String::new())
            .await
            .unwrap();
        assert_eq!(results[0].method, "tcp");
    }

    // A server named by a hostname only the subscription's resolvers know
    // used to fail every ping: the system resolver answers NXDOMAIN. It is
    // now resolved through them, and only the handshake is timed.
    #[tokio::test]
    async fn ping_resolves_private_server_names_through_the_subscription_resolvers() {
        use crate::domain::Protocol;
        let asked = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let resolver_port = node_dns::fake_resolver(
            Arc::clone(&asked),
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        )
        .await;
        let node_server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_port = node_server.local_addr().unwrap().port();
        tokio::spawn(async move { while (node_server.accept().await).is_ok() {} });

        let mut hinted = node(Protocol::Hysteria2);
        hinted.protocol = Protocol::Shadowsocks;
        hinted.server = "edge.node".into();
        hinted.port = node_port;
        hinted.server_dns = ServerDns::new(vec![format!("tcp://127.0.0.1:{resolver_port}")], None);

        let results = ping_nodes(&[hinted], Some(3000), Some(1)).await.unwrap();
        assert_eq!(results[0].method, "tcp");
        assert_eq!(results[0].error, None);
        let ms = results[0].latency_ms.expect("handshake measured");
        assert!(
            ms < 1000,
            "only the handshake is timed, not the lookup: {ms}ms"
        );
    }

    // When the subscription's resolvers give no address the system resolver
    // still gets its chance, and a failure names both.
    #[tokio::test]
    async fn ping_falls_back_to_the_system_resolver_and_names_both_failures() {
        use crate::domain::Protocol;
        let mut hinted = node(Protocol::Hysteria2);
        hinted.protocol = Protocol::Shadowsocks;
        hinted.server = "no-such-host.invalid".into();
        hinted.port = 1;
        hinted.server_dns = ServerDns::new(vec!["tcp://127.0.0.1:1".into()], None);

        let results = ping_nodes(&[hinted], Some(3000), Some(1)).await.unwrap();
        assert_eq!(results[0].method, "tcp");
        assert!(results[0].latency_ms.is_none());
        let error = results[0].error.clone().unwrap_or_default();
        assert!(
            error.contains("subscription resolvers gave no address"),
            "{error}"
        );
    }

    // A real node of an airport that names its servers by a private hostname
    // and resolves it only through its own resolver. No real airport belongs
    // in the repository, so the three facts come from the environment:
    // `SATELITE_LIVE_PING_HOST=<hostname> SATELITE_LIVE_PING_PORT=<port>
    //  SATELITE_LIVE_PING_RESOLVER=<dns server url>
    //  cargo test --lib live_ping -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn live_ping_reaches_a_private_domain_node() {
        use crate::domain::Protocol;
        let required = |name: &str| {
            std::env::var(name).unwrap_or_else(|_| panic!("{name} must describe the node to ping"))
        };
        let host = required("SATELITE_LIVE_PING_HOST");
        let port: u16 = required("SATELITE_LIVE_PING_PORT")
            .parse()
            .expect("SATELITE_LIVE_PING_PORT is a port number");
        let resolver = required("SATELITE_LIVE_PING_RESOLVER");

        let mut hinted = node(Protocol::Hysteria2);
        hinted.protocol = Protocol::Shadowsocks;
        hinted.server = host.clone();
        hinted.port = port;
        hinted.server_dns = ServerDns::new(vec![resolver], None);

        let results = ping_nodes(&[hinted], Some(5000), Some(1)).await.unwrap();
        assert_eq!(results[0].method, "tcp");
        let error = results[0].error.clone();
        assert_eq!(error, None);
        println!("live ping {host}:{port} -> {:?} ms", results[0].latency_ms);
    }

    // Without a running core there is no way to speak QUIC-only protocols at
    // all — a raw TCP probe would always time out and look like a dead node,
    // so probe_nodes must report "unsupported" explicitly instead of running
    // a doomed TCP probe (the bug this behavior fixes: hy2 nodes always
    // showing timeout even when perfectly reachable).
    #[tokio::test]
    async fn udp_only_protocols_report_unsupported_without_clash_api() {
        use crate::domain::Protocol;
        let nodes = vec![node(Protocol::Hysteria2)];
        let results = probe_nodes(&nodes, Some(200), Some(1), None, String::new())
            .await
            .unwrap();
        assert_eq!(results[0].method, "unsupported");
        assert!(results[0].latency_ms.is_none());
        assert!(results[0].error.is_some());
    }

    // The ping button must not tell users to "start the core" — it never
    // uses the core at all. QUIC-only protocols are simply unpingable.
    #[tokio::test]
    async fn ping_nodes_flags_quic_only_without_core_not_running_note() {
        use crate::domain::Protocol;
        let nodes = vec![node(Protocol::Hysteria2)];
        let results = ping_nodes(&nodes, Some(200), Some(1)).await.unwrap();
        assert_eq!(results[0].method, "unsupported");
        let err = results[0].error.as_deref().unwrap_or_default();
        assert!(
            !err.contains("core not running"),
            "ping note must not claim the core is stopped: {err}"
        );
    }

    // Smart-switch ranking: TCP-capable nodes ride the fast TCP ping even
    // when the clash API is available; QUIC-only nodes fall back to the
    // through-kernel URL probe. Order follows the input.
    #[tokio::test]
    async fn ranked_probes_use_tcp_for_tcp_capable_and_clash_for_quic() {
        use crate::domain::Protocol;
        let clash = crate::api::ClashApi::new("127.0.0.1", 1, "secret");
        let nodes = vec![node(Protocol::Shadowsocks), node(Protocol::Hysteria2)];
        let results = probe_nodes_ranked(&nodes, 200, 2, Some(clash), "")
            .await
            .unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].id, nodes[0].id, "caller order must be kept");
        assert_eq!(results[0].method, "tcp");
        assert_eq!(results[1].method, "clash_api");
    }

    #[tokio::test]
    async fn identical_in_flight_probes_are_coalesced_and_cached() {
        let key = unique_key("coalesce");
        let calls = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..12 {
            let key = key.clone();
            let calls = Arc::clone(&calls);
            tasks.push(tokio::spawn(async move {
                probe_coalesced(key, true, || async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    result(Some(42))
                })
                .await
            }));
        }
        for task in tasks {
            assert_eq!(task.await.unwrap().latency_ms, Some(42));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let cached = probe_coalesced(key, true, || async {
            panic!("fresh successful result must be reused");
        })
        .await;
        assert_eq!(cached.latency_ms, Some(42));
    }

    // Manual runs bypass cache reads but still refresh it: a bypass probe
    // must re-run even when a fresh cached result exists, and the new value
    // must replace the cached one for later cache-reading callers
    // (smart_switch).
    #[tokio::test]
    async fn cache_bypass_reruns_probe_and_refreshes_cache() {
        let key = unique_key("bypass");
        let calls = Arc::new(AtomicUsize::new(0));

        // Prime the cache with Some(1).
        let c = Arc::clone(&calls);
        let primed = probe_coalesced(key.clone(), true, || async move {
            c.fetch_add(1, Ordering::SeqCst);
            result(Some(1))
        })
        .await;
        assert_eq!(primed.latency_ms, Some(1));

        // Bypass run: must really probe (Some(2)) despite the fresh hit.
        let c = Arc::clone(&calls);
        let fresh = probe_coalesced(key.clone(), false, || async move {
            c.fetch_add(1, Ordering::SeqCst);
            result(Some(2))
        })
        .await;
        assert_eq!(fresh.latency_ms, Some(2));
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // The bypass run refreshed the cache: readers now get Some(2), and
        // no third probe ran.
        let cached = probe_coalesced(key, true, || async {
            panic!("bypass result must have refreshed the cache");
        })
        .await;
        assert_eq!(cached.latency_ms, Some(2));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn global_probe_concurrency_never_exceeds_thirty() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for i in 0..45 {
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            tasks.push(tokio::spawn(async move {
                probe_coalesced(unique_key(&format!("global-{i}")), true, || async move {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    active.fetch_sub(1, Ordering::SeqCst);
                    result(Some(10))
                })
                .await
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert!(peak.load(Ordering::SeqCst) <= GLOBAL_CONCURRENCY);
    }

    #[test]
    fn failures_use_shorter_cache_ttl() {
        assert_eq!(cache_ttl(&result(Some(1))), CACHE_TTL);
        assert_eq!(cache_ttl(&result(None)), FAILURE_CACHE_TTL);
    }

    // Real everything, opt-in only. `SATELITE_LIVE_DATA_DIR=<the app's data
    // dir>` is merely read — the store file is copied to a scratch dir first
    // — its nodes are generated into a sing-box config with a probe lane, the
    // bundled core is started on scratch ports (no TUN, loopback only), and
    // every node is measured both ways: the cold way (the delay API) and the
    // unified way (the lane). Both numbers are printed per node to compare
    // with a Clash client; asserted is only that the lane works and that the
    // traffic really went through it.
    // `cargo test --lib live_unified_delay -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn live_unified_delay_lane_reports_warm_numbers() {
        use crate::api::UnifiedLane;
        use crate::core::CoreKind;
        use crate::domain::Protocol;
        use std::path::PathBuf;
        use std::process::{Child, Command, Stdio};

        /// Scratch copy of the store: gone when the test ends, however it ends.
        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        struct Core(Option<Child>);
        impl Drop for Core {
            fn drop(&mut self) {
                if let Some(mut child) = self.0.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }

        let data_dir =
            PathBuf::from(std::env::var("SATELITE_LIVE_DATA_DIR").expect("SATELITE_LIVE_DATA_DIR"));
        let scratch = Scratch(std::env::temp_dir().join(format!(
            "satelite-unified-delay-live-{}",
            std::process::id()
        )));
        let _ = std::fs::remove_dir_all(&scratch.0);
        std::fs::create_dir_all(scratch.0.join("config")).unwrap();
        std::fs::copy(
            data_dir.join("data").join("store.json"),
            scratch.0.join("store.json"),
        )
        .expect("store.json in the data dir");

        let store = crate::storage::AppStore::load(&scratch.0.join("store.json"), None)
            .expect("load the store copy");
        let nodes: Vec<ProxyNode> = store
            .enabled_nodes()
            .into_iter()
            .filter(|node| CoreKind::SingBox.supports_node(node))
            .collect();
        let measured: Vec<ProxyNode> = nodes
            .iter()
            .filter(|node| node.protocol == Protocol::AnyTls)
            .take(12)
            .cloned()
            .collect();
        assert!(
            !measured.is_empty(),
            "the store has no anytls nodes to measure"
        );

        const MIXED: u16 = 2180;
        const API: u16 = 19099;
        let lane_port = loop {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = probe.local_addr().unwrap().port();
            if port != MIXED && port != API {
                break port;
            }
        };
        let bin = crate::core::find_bundled_core(None, CoreKind::SingBox)
            .expect("bundled sing-box binary — run the fetch-bundled-core script");
        let mut opts = crate::runtime::build_options(&store, "live-secret".into());
        opts.mixed_port = MIXED;
        opts.api_port = API;
        opts.allow_lan = false;
        opts.tun_enabled = false;
        opts.sidecar = None;
        opts.probe = Some(crate::config::ProbeLane {
            port: lane_port,
            secret: "lane-secret".into(),
        });
        let built = crate::config::build_singbox_config(&nodes, &opts).expect("build");
        let path = scratch.0.join("config").join("active.json");
        std::fs::write(&path, built.value.to_string()).unwrap();

        let check = Command::new(&bin)
            .args(["check", "-c"])
            .arg(&path)
            .output()
            .expect("spawn sing-box");
        assert!(
            check.status.success(),
            "sing-box check failed:\n{}",
            String::from_utf8_lossy(&check.stderr)
        );
        let mut core = Core(Some(
            Command::new(&bin)
                .args(["run", "-c"])
                .arg(&path)
                .current_dir(&scratch.0)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn sing-box run"),
        ));
        let api = ClashApi::new("127.0.0.1", API, "live-secret").with_unified_delay(
            UnifiedDelay::Lane(UnifiedLane {
                port: lane_port,
                secret: "lane-secret".into(),
            }),
        );
        let mut ready = false;
        let mut died = None;
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if let Some(status) = core.0.as_mut().unwrap().try_wait().unwrap() {
                let output = core.0.take().unwrap().wait_with_output().unwrap();
                let logs = format!(
                    "{}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                died = Some(format!("sing-box exited with {status}:\n{}", tail(&logs)));
                break;
            }
            if api.health_ok() && std::net::TcpStream::connect(("127.0.0.1", lane_port)).is_ok() {
                ready = true;
                break;
            }
        }
        assert!(
            ready,
            "{}",
            died.unwrap_or_else(|| "core not ready in 10s".into())
        );

        let probe_url = store.settings.probe_url.clone();
        let mut cold = Vec::new();
        for node in &measured {
            let tag = outbound_tag(node);
            let (api, url) = (api.clone(), probe_url.clone());
            cold.push(
                tokio::task::spawn_blocking(move || {
                    api.delay(&tag, &url, 5000)
                        .map_err(|error| error.to_string())
                })
                .await
                .unwrap()
                .ok(),
            );
        }
        // While the lane probes run, watch what the core reports. Raw
        // snapshots list each probe as an ordinary connection; what the app
        // parses must not contain any, or the connection journal would file
        // every speed test as a failed request of the node it measured.
        let raw_probes = Arc::new(AtomicUsize::new(0));
        let reported_probes = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watcher = {
            let (api, stop, raw_probes, reported_probes) = (
                api.clone(),
                Arc::clone(&stop),
                Arc::clone(&raw_probes),
                Arc::clone(&reported_probes),
            );
            std::thread::spawn(move || {
                // What the core itself says, straight off the socket.
                let fetch_raw = || -> Option<serde_json::Value> {
                    let text = ureq::get(&format!("{}/connections", api.base))
                        .set("Authorization", &format!("Bearer {}", api.secret))
                        .timeout(Duration::from_secs(2))
                        .call()
                        .ok()?
                        .into_string()
                        .ok()?;
                    serde_json::from_str(&text).ok()
                };
                while !stop.load(Ordering::SeqCst) {
                    if let Some(raw) = fetch_raw() {
                        let count = raw["connections"].as_array().map_or(0, |list| {
                            list.iter()
                                .filter(|c| {
                                    c["metadata"]["type"]
                                        .as_str()
                                        .is_some_and(|t| t.ends_with("/probe-in"))
                                })
                                .count()
                        });
                        raw_probes.fetch_add(count, Ordering::SeqCst);
                    }
                    if let Ok(snapshot) = api.list_connections() {
                        reported_probes.fetch_add(
                            snapshot
                                .connections
                                .iter()
                                .filter(|c| c.rule.starts_with("inbound=probe-in"))
                                .count(),
                            Ordering::SeqCst,
                        );
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
            })
        };
        let unified = probe_nodes(
            &measured,
            Some(5000),
            Some(4),
            Some(api.clone()),
            probe_url.clone(),
        )
        .await
        .unwrap();
        stop.store(true, Ordering::SeqCst);
        watcher.join().unwrap();
        let (raw_probes, reported_probes) = (
            raw_probes.load(Ordering::SeqCst),
            reported_probes.load(Ordering::SeqCst),
        );
        println!("unified-delay  probe connections seen while testing: core reports {raw_probes}, app reports {reported_probes}");
        assert_eq!(
            reported_probes, 0,
            "probe traffic reached the app's connection list"
        );
        assert!(
            raw_probes > 0,
            "the core listed no probe connection — the filter check proved nothing"
        );

        let show = |ms: Option<u32>| ms.map_or("-".into(), |ms| ms.to_string());
        for ((node, cold), warm) in measured.iter().zip(&cold).zip(&unified) {
            println!(
                "unified-delay  {:<24}  delay API (cold) {:>5}  lane (unified) {:>5}",
                node.name,
                show(*cold),
                show(warm.latency_ms)
            );
        }

        let mut child = core.0.take().unwrap();
        child.kill().unwrap();
        let output = child.wait_with_output().unwrap();
        let logs = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        // One `inbound connection to` line per accepted connection: exactly
        // one per node means the second request rode on the first one's.
        let lane_connections = logs
            .lines()
            .filter(|line| line.contains("probe-in") && line.contains("inbound connection to"))
            .count();
        println!("unified-delay  connections opened to the lane: {lane_connections}");
        if let Some(first) = logs
            .lines()
            .find(|line| line.contains("probe-in") && line.contains("inbound connection to"))
        {
            println!("unified-delay  first lane log line: {first}");
        }
        assert!(
            unified.iter().any(|result| result.latency_ms.is_some()),
            "the lane produced no number at all"
        );
        assert_eq!(
            lane_connections,
            measured.len(),
            "one connection per node — a second one means the warm request was measured cold"
        );
    }

    fn tail(text: &str) -> &str {
        let start = text.char_indices().rev().nth(1500).map_or(0, |(at, _)| at);
        &text[start..]
    }
}
