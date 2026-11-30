//! Public-API regression for the watchdog's recovery path, seen from outside
//! the crate the way the CLI coordinator sees it: a confirmed reset reaches the
//! flows that were actually blamed and nobody else, and the guarded copy is what
//! keeps a live flow's record on the panel.
//!
//! `tokio` and the TCP_INFO sampler are Windows-only dependencies of `sv-net`,
//! so this package only exists where the code it drives is built.
#![cfg(windows)]

use std::net::SocketAddr;
use std::os::windows::io::RawSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sv_net::flows::{get, note, FlowStat};
use sv_net::live::LiveBytes;
use sv_net::tcpinfo::{TcpInfoSource, TcpSample};
use sv_net::watchdog::{
    cancel_unhealthy_scope, copy_with_watchdog, register_flow, CopyOutcome,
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

struct StuckSource;

impl TcpInfoSource for StuckSource {
    fn sample(&self, _socket: RawSocket) -> std::io::Result<TcpSample> {
        Ok(TcpSample {
            state: 4, rtt_us: 10_000, bytes_in_flight: 8192, bytes_retrans: 3,
            timeout_episodes: Some(0), bytes_in: 100, bytes_out: 200,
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
        timeout_episodes: Some(0), bytes_in: 100, bytes_out: 200,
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
