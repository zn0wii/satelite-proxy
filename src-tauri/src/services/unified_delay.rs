//! Unified delay — the number Clash clients show for a node.
//!
//! A URL test that times its only request also times everything that happens
//! once per connection: dialing the node, the handshake with it, the TLS
//! handshake with the test site. That leaves the number several times the
//! steady-state request latency, and noisy on top of it. Clash clients
//! (FlClash by default) report the second of two requests sent over one
//! connection instead — mihomo's `unified-delay`.
//!
//! mihomo computes it inside its delay API. sing-box's API has no such mode
//! (every call is a fresh connection), so for a sing-box core the app
//! measures it itself, through the config's probe lane
//! (`config::ProbeLane`): every account of that lane leaves through one node.
//!
//! The requests go through reqwest: it keeps the connection for the second
//! request when a proxy is configured. ureq does not — its pool files a
//! returned connection without the proxy it was made through and never finds
//! it again, so every request would open a new tunnel.

use crate::api::UnifiedLane;
use std::time::{Duration, Instant};

/// Latency in ms of a warm request through the node behind `outbound`.
///
/// Mirrors mihomo's `URLTest` under `unified-delay`: the first request
/// establishes the connection and is only checked for failure; the second,
/// sent over that same connection, is what gets timed. Both share the one
/// `timeout`. A second request that fails is ignored and the time since the
/// first one started is reported instead — as mihomo does.
pub async fn measure(
    lane: &UnifiedLane,
    outbound: &str,
    url: &str,
    timeout: Duration,
) -> Result<u32, String> {
    let started = Instant::now();
    let client = client(lane, outbound, timeout)?;
    match client.head(url).send().await {
        Ok(response) if response.status().as_u16() == 407 => {
            return Err("probe failed: the lane refused the account (407)".into());
        }
        Ok(_) => {}
        Err(error) => return Err(format!("probe failed: {error}")),
    }
    let second = Instant::now();
    // One budget for both requests: the warm one gets what is left of it.
    let remaining = timeout.saturating_sub(second.duration_since(started));
    let warm = tokio::time::timeout(remaining, client.head(url).send()).await;
    match warm {
        Ok(Ok(_)) => Ok(millis(second)),
        _ => Ok(millis(started)),
    }
}

/// One client per node: the lane's account is the proxy's login.
fn client(
    lane: &UnifiedLane,
    outbound: &str,
    timeout: Duration,
) -> Result<reqwest::Client, String> {
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{}", lane.port))
        .map_err(|error| format!("probe proxy: {error}"))?
        .basic_auth(outbound, &lane.secret);
    reqwest::Client::builder()
        // Never the system proxy — on this machine that is usually this
        // very app, and probe traffic must not loop through the user's node.
        .no_proxy()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        // What mihomo and sing-box speak for a URL test.
        .http1_only()
        .connect_timeout(timeout)
        .timeout(timeout)
        .pool_max_idle_per_host(1)
        .build()
        .map_err(|error| format!("probe client: {error}"))
}

fn millis(since: Instant) -> u32 {
    since.elapsed().as_millis().min(u128::from(u32::MAX)) as u32
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// What a fake lane was asked.
    #[derive(Debug, Default, Clone)]
    pub(crate) struct Seen {
        pub connections: Arc<AtomicUsize>,
        /// `Proxy-Authorization` value of every request, in order.
        pub authorization: Arc<Mutex<Vec<String>>>,
        pub requests: Arc<AtomicUsize>,
    }

    #[derive(Clone)]
    struct Shared {
        seen: Seen,
        first_delay: Duration,
        warm_delay: Duration,
        refuse_first: bool,
    }

    /// A loopback HTTP proxy that keeps connections open and answers every
    /// `HEAD` with `204` — `407` for the very first one when `refuse_first`
    /// is set. The first request waits `first_delay`, later ones
    /// `warm_delay`, so a test can tell which of the two was timed.
    pub(crate) fn fake_lane(
        first_delay: Duration,
        warm_delay: Duration,
        refuse_first: bool,
    ) -> (u16, Seen) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake lane");
        let port = listener.local_addr().expect("fake lane address").port();
        let seen = Seen::default();
        let shared = Shared {
            seen: seen.clone(),
            first_delay,
            warm_delay,
            refuse_first,
        };
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else {
                    return;
                };
                shared.seen.connections.fetch_add(1, Ordering::SeqCst);
                let shared = shared.clone();
                std::thread::spawn(move || serve(stream, shared));
            }
        });
        (port, seen)
    }

    fn serve(mut stream: std::net::TcpStream, shared: Shared) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let mut byte = [0u8; 1];
        let mut head: Vec<u8> = Vec::new();
        loop {
            match stream.read(&mut byte) {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    head.push(byte[0]);
                    if !head.ends_with(b"\r\n\r\n") {
                        continue;
                    }
                }
            }
            let text = String::from_utf8_lossy(&head).to_string();
            head.clear();
            if let Some(value) = text.lines().find_map(|line| {
                line.split_once(':')
                    .filter(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization"))
                    .map(|(_, value)| value.trim().to_string())
            }) {
                shared
                    .seen
                    .authorization
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(value);
            }
            let first = shared.seen.requests.fetch_add(1, Ordering::SeqCst) == 0;
            std::thread::sleep(if first {
                shared.first_delay
            } else {
                shared.warm_delay
            });
            let status = if first && shared.refuse_first {
                "HTTP/1.1 407 Proxy Authentication Required\r\n"
            } else {
                "HTTP/1.1 204 No Content\r\n"
            };
            if stream
                .write_all(format!("{status}Content-Length: 0\r\n\r\n").as_bytes())
                .is_err()
            {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::fake_lane;
    use super::*;
    use base64::Engine as _;
    use std::sync::atomic::Ordering;

    const SECRET: &str = "s3cret";
    const URL: &str = "http://probe.invalid/generate_204";
    const WARM: Duration = Duration::from_millis(20);
    const BUDGET: Duration = Duration::from_secs(5);

    fn lane(port: u16) -> UnifiedLane {
        UnifiedLane {
            port,
            secret: SECRET.into(),
        }
    }

    #[tokio::test]
    async fn times_the_second_request_over_the_same_connection() {
        let (port, seen) = fake_lane(Duration::from_millis(200), WARM, false);
        let ms = measure(&lane(port), "node-abc", URL, BUDGET)
            .await
            .expect("both requests answered");

        // The first request alone took 200ms; only the warm one is reported.
        assert!(
            ms < 120,
            "the first request's wait leaked into the number: {ms}ms"
        );
        assert_eq!(
            seen.connections.load(Ordering::SeqCst),
            1,
            "one connection carries both requests"
        );
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("node-abc:{SECRET}"))
        );
        assert_eq!(
            *seen.authorization.lock().unwrap(),
            vec![expected.clone(), expected],
            "every request carries the node's account"
        );
    }

    #[tokio::test]
    async fn a_refused_account_is_an_error() {
        let (port, seen) = fake_lane(Duration::from_millis(5), WARM, true);
        let error = measure(&lane(port), "node-abc", URL, BUDGET)
            .await
            .expect_err("the lane refused the first request");
        assert!(error.contains("refused"), "{error}");
        assert_eq!(
            seen.requests.load(Ordering::SeqCst),
            1,
            "no second request after a refusal"
        );
    }

    #[tokio::test]
    async fn a_silent_lane_is_an_error() {
        // A port nothing listens on: refused right away.
        let port = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        assert!(measure(&lane(port), "node-abc", URL, BUDGET).await.is_err());
    }

    // Both requests share one budget, as in mihomo: a warm request that
    // never answers is cut off when the budget ends, not a full timeout
    // later. The whole test would otherwise take up to twice its timeout.
    #[tokio::test]
    async fn the_warm_request_gets_what_is_left_of_the_budget() {
        let budget = Duration::from_millis(600);
        let (port, _seen) = fake_lane(Duration::from_millis(200), Duration::from_secs(10), false);
        let started = Instant::now();
        let ms = measure(&lane(port), "node-abc", URL, budget)
            .await
            .expect("the first request was answered");

        assert!(
            (590..750).contains(&ms),
            "expected the budget to run out once ({ms}ms of {:?})",
            budget
        );
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "the warm request waited past the shared budget"
        );
    }
}
