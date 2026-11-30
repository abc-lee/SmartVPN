//! Public-API regression for the watchdog's recovery path, seen from outside
//! the crate the way the CLI coordinator sees it: a confirmed reset reaches the
//! flows that were actually blamed and nobody else, and the guarded copy is what
//! keeps a live flow's record on the panel.
//!
//! The sampler and guarded copy are shared by Windows and macOS, so these
//! public-API regressions run on both.
#![cfg(any(windows, target_os = "macos"))]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sv_net::flows::{get, note, FlowStat};
use sv_net::live::LiveBytes;
use sv_net::tcpinfo::{TcpInfoSource, TcpSample};
use sv_net::tcpinfo::RawSocket;
use sv_net::watchdog::{
    cancel_scope, cancel_unhealthy_scope, copy_with_watchdog, register_flow, CopyOutcome,
    FlowMeta, Mode, ProbeIdentity, ResetScope, Trigger, Watchdog, RESET_CAP,
};

fn node_meta(target: SocketAddr, node: &str, fp: u64) -> FlowMeta {
    FlowMeta {
        id: 0,
        key: target.to_string(),
        domain: None,
        state: None,
        profile: "A".into(),
        route: None,
        node: Some(node.into()),
        endpoint_fp: fp,
        peer: Some(target),
        target,
        via: "node",
        identity: ProbeIdentity::unmanaged("A", target, Some(node.into()), fp),
    }
}

fn direct_meta(target: SocketAddr) -> FlowMeta {
    FlowMeta {
        id: 0,
        key: target.to_string(),
        domain: None,
        state: None,
        profile: "A".into(),
        route: None,
        node: None,
        endpoint_fp: 0,
        peer: None,
        target,
        via: "direct",
        identity: ProbeIdentity::unmanaged("A", target, None, 0),
    }
}

fn node_scope(node: &str, fp: u64, peer: SocketAddr) -> ResetScope {
    ResetScope::Node { node: node.into(), endpoint_fp: fp, peer, domain: None, state: None }
}

/// A reset is a reaction to a breach. Inside the confirmed scope the stalled
/// flows are closed and the healthy ones are not; outside it nothing is closed
/// at all, however stalled it is.
#[tokio::test]
async fn a_confirmed_node_reset_closes_only_the_stalled_flows_in_its_scope() {
    let peer: SocketAddr = "203.0.240.1:443".parse().unwrap();
    let other: SocketAddr = "203.0.240.2:443".parse().unwrap();

    // The flow the watchdog blamed, and a neighbour multiplexed onto the exact
    // same endpoint that is carrying bytes fine.
    let (_blamed_guard, blamed) = register_flow(node_meta(peer, "hk", 7701));
    let (_kept_guard, kept) = register_flow(node_meta(peer, "hk", 7701));
    // Same node, different endpoint: outside the confirmed scope even though it
    // is itself stalled.
    let (_stray_guard, stray) = register_flow(node_meta(other, "hk", 7702));
    blamed.mark_unhealthy();
    stray.mark_unhealthy();

    assert_eq!(
        cancel_unhealthy_scope(&node_scope("hk", 7701, peer), RESET_CAP),
        1,
        "only the flow the watchdog blamed is in the blast radius",
    );
    tokio::time::timeout(Duration::from_millis(10), blamed.cancelled())
        .await
        .expect("the stalled flow must be told to close");

    for (what, c) in [("a healthy flow in the scope", &kept), ("a flow outside the scope", &stray)] {
        assert!(
            tokio::time::timeout(Duration::from_millis(10), c.cancelled()).await.is_err(),
            "{what} must keep running",
        );
    }

    // A reset confirmed for a different node must not disturb this endpoint.
    assert_eq!(
        cancel_unhealthy_scope(&node_scope("jp", 7701, peer), RESET_CAP),
        0,
        "the scope has to name the node that was actually blamed",
    );
}

/// The target scope is the direct-flow path: two flows on one destination, only
/// the stalled one closes.
#[tokio::test]
async fn a_confirmed_target_reset_spares_the_healthy_flow_on_the_same_target() {
    let target: SocketAddr = "203.0.240.10:443".parse().unwrap();
    let (_stalled_guard, stalled) = register_flow(direct_meta(target));
    let (_kept_guard, kept) = register_flow(direct_meta(target));
    stalled.mark_unhealthy();

    assert_eq!(
        cancel_unhealthy_scope(&ResetScope::Target(target), RESET_CAP),
        1,
        "the healthy neighbour is not evidence of a breach",
    );
    tokio::time::timeout(Duration::from_millis(10), stalled.cancelled())
        .await
        .expect("the stalled flow must be told to close");
    assert!(
        tokio::time::timeout(Duration::from_millis(10), kept.cancelled()).await.is_err(),
        "a healthy flow on the same target must keep running",
    );
}

/// The shared half-dead rule: 1024 cumulative retransmitted bytes plus 60 s
/// without upstream application payload closes the blamed flow; newer payload
/// spares its neighbour even though the retransmit total remains above the line.
#[test]
fn half_dead_retransmission_rule_closes_stalled_and_spares_progress() {
    let target: SocketAddr = "203.0.241.10:443".parse().unwrap();
    let (_stalled_guard, stalled) = register_flow(direct_meta(target));
    let (_progress_guard, progress) = register_flow(direct_meta(target));
    let t0 = Instant::now();
    let sample = TcpSample {
        state: 4,
        rtt_us: 1_000,
        bytes_in_flight: 0,
        bytes_retrans: 1_024,
        timeout_episodes: None,
        bytes_in: 100,
        bytes_out: 100,
    };
    let mut stalled_watchdog = Watchdog::new(Mode::IpDirect, 300, t0);
    stalled_watchdog.note_app_bytes(10, 10, Some(t0), Some(t0));
    assert_eq!(stalled_watchdog.observe(&sample, t0), Trigger::None);
    assert_eq!(
        stalled_watchdog.observe(&sample, t0 + Duration::from_secs(60)),
        Trigger::RetransStall,
    );
    stalled.mark_breach(Trigger::RetransStall);

    let mut progress_watchdog = Watchdog::new(Mode::IpDirect, 300, t0);
    progress_watchdog.note_app_bytes(10, 10, Some(t0), Some(t0));
    progress_watchdog.observe(&sample, t0);
    progress_watchdog.note_app_bytes(
        10,
        11,
        Some(t0),
        Some(t0 + Duration::from_secs(60)),
    );
    assert_eq!(
        progress_watchdog.observe(&sample, t0 + Duration::from_secs(60)),
        Trigger::None,
        "new upstream application payload clears the half-dead verdict",
    );

    assert_eq!(
        cancel_unhealthy_scope(&ResetScope::Target(target), RESET_CAP),
        1,
        "only the flow the shared rule blamed closes",
    );
    assert!(stalled.cancel_issued());
    assert!(!progress.cancel_issued(), "the progressing flow keeps running");
}

/// Registry visibility follows the forwarding scope: cancellation can find the
/// flow while its guard lives, and cannot find it after close drops that guard.
#[test]
fn a_registered_flow_disappears_after_its_scope_closes() {
    let target: SocketAddr = "203.0.241.11:443".parse().unwrap();
    let scope = ResetScope::Target(target);
    let (guard, control) = register_flow(direct_meta(target));
    assert_eq!(cancel_scope(&scope, RESET_CAP), 1, "the live flow is registered");
    assert!(control.cancel_issued());
    drop(guard);
    assert_eq!(cancel_scope(&scope, RESET_CAP), 0, "close unregisters the flow");
}

struct StuckSource;

impl TcpInfoSource for StuckSource {
    fn sample(&self, _socket: RawSocket) -> std::io::Result<TcpSample> {
        Ok(TcpSample {
            state: 4, rtt_us: 10_000, bytes_in_flight: 8192, bytes_retrans: 3,
            timeout_episodes: None, bytes_in: 100, bytes_out: 200,
        })
    }
}

/// The relay writes a flow record twice, at dial and at the end; between those
/// two writes the sampler tick was the only producer the row had, and without
/// it a flow that outlived the five-minute window dropped off the panel with
/// its socket still open. The tick also has to carry the watchdog's verdict and
/// the last real sample, and must not rewrite what the dial path measured.
#[tokio::test]
async fn the_guarded_copy_refreshes_the_flow_record_while_the_flow_lives() {
    let target: SocketAddr = "203.0.240.50:443".parse().unwrap();
    let key = target.to_string();
    let at = Instant::now();
    note(
        key.clone(),
        FlowStat {
            dial_ms: Some(77), via: "node", ttfb_ms: None, outcome: "open", at,
            rtt_ms: None, retrans: None, in_flight: None,
            last_activity: at - Duration::from_secs(301), state: "open", reset_reason: None,
        },
    );
    assert!(get(&key).is_none(), "the dial-time row is already past the window");

    let (_guard, control) = register_flow(node_meta(target, "hk", 7799));
    let (mut client, _client_peer) = tokio::io::duplex(64);
    let (mut upstream, _upstream_peer) = tokio::io::duplex(64);

    // A frozen in-flight sample older than NO_PROGRESS, so the first tick blames
    // the flow and the row it writes says `stalled` rather than `open`.
    let t0 = Instant::now();
    let stuck = TcpSample {
        state: 4, rtt_us: 10_000, bytes_in_flight: 8192, bytes_retrans: 3,
        timeout_episodes: None, bytes_in: 100, bytes_out: 200,
    };
    let mut watchdog = Watchdog::new(Mode::Node, 500, t0 - Duration::from_secs(120));
    watchdog.observe(&stuck, t0 - Duration::from_secs(120));
    watchdog.observe(&stuck, t0 - Duration::from_secs(60));

    // The copy owns the streams and the watchdog, so the stop comes from a task
    // holding only the cancellation handle.
    let stopper = control.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        stopper.cancel();
    });

    let outcome = copy_with_watchdog(
        &mut client,
        &mut upstream,
        0 as RawSocket,
        &StuckSource,
        Arc::new(LiveBytes::default()),
        &mut watchdog,
        control,
        None,
    )
    .await;
    assert!(
        matches!(outcome, CopyOutcome::Stopped(Trigger::InFlightStall)),
        "the stop must carry the trigger that blamed the flow, got {outcome:?}",
    );

    let s = get(&key).expect("the sampler must keep a live flow inside the window");
    assert_eq!(
        (s.dial_ms, s.via, s.outcome),
        (Some(77), "node", "open"),
        "a tick says nothing about the dial or the verdict",
    );
    assert_eq!(s.state, "stalled", "the copy blamed this flow, so the row says so");
    assert_eq!(
        (s.rtt_ms, s.retrans, s.in_flight),
        (Some(10), Some(3), Some(8192)),
        "the row carries the last TCP_INFO the watchdog read",
    );
}

/// A real macOS loopback socket through the same guarded copy the forwarder
/// uses: traffic keeps the copy alive long enough for a tick to publish measured
/// RTT/retransmission/in-flight fields and application bytes into panel state.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_live_guarded_copy_publishes_real_transport_metrics() {
    use std::os::fd::AsRawFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let peer = tokio::net::TcpStream::connect(target).await.unwrap();
    let (mut upstream, _) = listener.accept().await.unwrap();
    let raw = upstream.as_raw_fd();
    let echo = tokio::spawn(async move {
        let (mut reader, mut writer) = peer.into_split();
        let mut request = [0; 32];
        while reader.read_exact(&mut request).await.is_ok() {
            if writer.write_all(&request).await.is_err() {
                break;
            }
        }
    });
    let (client, mut app) = tokio::io::duplex(1024);
    let traffic = tokio::spawn(async move {
        let request = [0x5a; 32];
        let mut response = [0; 32];
        for _ in 0..12 {
            if app.write_all(&request).await.is_err()
                || app.read_exact(&mut response).await.is_err()
            {
                break;
            }
            assert_eq!(request, response);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let (_guard, control) = register_flow(direct_meta(target));
    let live = Arc::new(LiveBytes::default());
    let mut stream = sv_net::live::Counted::new(client, live.clone());
    let stopper = control.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1_300)).await;
        stopper.cancel();
    });
    let mut watchdog = Watchdog::new(Mode::IpDirect, 300, Instant::now());
    let outcome = copy_with_watchdog(
        &mut stream,
        &mut upstream,
        raw,
        &sv_net::tcpinfo::MacTcpInfo,
        live.clone(),
        &mut watchdog,
        control,
        None,
    )
    .await;
    traffic.abort();
    echo.abort();
    assert!(matches!(outcome, CopyOutcome::Stopped(Trigger::ResetRequested)));
    let row = get(&target.to_string()).expect("the tick publishes panel state");
    assert!(row.rtt_ms.is_some_and(|rtt| rtt > 0));
    assert!(row.retrans.is_some());
    assert!(row.in_flight.is_some());
    assert_eq!(row.state, "open");
    let (bytes_in, bytes_out) = live.totals();
    assert!(bytes_in >= 32 && bytes_out >= 32, "real traffic crossed both legs: {bytes_in}/{bytes_out}");
    println!(
        "live guarded-copy panel fields: rtt_ms={:?}, retrans={:?}, in_flight={:?}, flow_state={}, bytes_in={bytes_in}, bytes_out={bytes_out}",
        row.rtt_ms,
        row.retrans,
        row.in_flight,
        row.state,
    );
}
