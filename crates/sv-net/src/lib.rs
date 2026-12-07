pub mod fake;
pub mod flows;
pub mod health;
pub mod live;
pub mod groups;
pub mod probe;
pub mod routing;
pub mod resolve;
pub mod select;
pub mod hosts_file;
pub mod hosts_sync;
pub mod smart;
pub mod tick;

/// Decision helpers shared by both data paths, independent of platform state.
pub mod decision;
/// Flow identity and scope types shared by the watchdog and the prober.
pub mod flow_identity;
/// The packet interface the forwarding path reads and writes. macOS only: the
/// Windows data path reads `wintun` directly.
#[cfg(target_os = "macos")]
pub mod tun;
/// The macOS data path: utun → netstack → tunnel/direct/reject, one scoped /24
/// or the full IPv4 takeover.
#[cfg(target_os = "macos")]
pub mod relay_mac;
/// The macOS OS seam: routes, resolvers, elevation and the pinned dial.
#[cfg(target_os = "macos")]
pub mod os;
/// The routes the engine installed, recorded for the start that has to clear
/// them. macOS only: `repair` on that platform is this sweep.
#[cfg(target_os = "macos")]
pub mod route_journal;
/// Per-socket TCP telemetry: `TCP_INFO_v0` on Windows and
/// `TCP_CONNECTION_INFO` on macOS.
#[cfg(any(windows, target_os = "macos"))]
pub mod tcpinfo;
/// The fixed Rust heap arena.
pub mod alloc;
/// The shared flow registry, reset gate, reaper and guarded copy. Platforms
/// without a TCP sampler expose the prober's truthful empty-registry answers.
pub mod watchdog;
pub use routing::{install_routing, routing_snapshot, RoutingSnapshot, RoutingUpdate};
pub use smart::{route_id, smart_active, smart_snapshot, RouteId};
use serde::Serialize;
use std::sync::{Arc, OnceLock};

/// The live node list (`nodes_rev`), the learned-name table, the v6 capture and
/// the egress interface are process-wide, and so are the routing/smart snapshot
/// behind `install_routing`/`routing_snapshot`/`smart_snapshot`. A test that
/// installs or reads any of them has to run alone, whichever module it lives
/// in, so they all take this lock first — before any narrower per-module test
/// lock, which keeps one global lock order.
#[cfg(test)]
pub(crate) static TEST_STATE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// The macOS engine's live queue-pressure counters, published for the panel.
/// The pair mirrors the shape the Windows relay exposes: `rx_dropped` is the
/// bounded utun→netstack queue, and `syn_dropped` stays zero because this path
/// has no pre-stack SYN gate (its admission cap is after accept, already part
/// of the engine's `rejected` count).
#[cfg(target_os = "macos")]
static RELAY_RX_DROPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(target_os = "macos")]
static RELAY_SYN_DROPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Records one captured frame the bounded utun→netstack queue had to discard.
/// Bumped where the drop happens, not sampled from the end-of-run report.
#[cfg(target_os = "macos")]
pub(crate) fn note_rx_dropped() {
    RELAY_RX_DROPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// The counters the takeover half of `/api/state` shows. These are the
/// engine's own atomics, so the panel sees pressure while the engine runs.
#[cfg(target_os = "macos")]
pub fn relay_counters() -> (u32, u32) {
    (
        RELAY_RX_DROPPED.load(std::sync::atomic::Ordering::Relaxed) as u32,
        RELAY_SYN_DROPPED.load(std::sync::atomic::Ordering::Relaxed) as u32,
    )
}

/// Owns the published counters for one engine run. Clears them on entry and on
/// drop, so success, error and stop all leave the panel at zero rather than at
/// the previous run's totals.
#[cfg(target_os = "macos")]
pub(crate) struct RelayCountersGuard;

#[cfg(target_os = "macos")]
impl RelayCountersGuard {
    pub(crate) fn new() -> Self {
        Self::clear();
        Self
    }

    fn clear() {
        RELAY_RX_DROPPED.store(0, std::sync::atomic::Ordering::Relaxed);
        RELAY_SYN_DROPPED.store(0, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(target_os = "macos")]
impl Drop for RelayCountersGuard {
    fn drop(&mut self) {
        Self::clear();
    }
}

/// Spawn a console helper without a console window. A GUI-subsystem parent
/// otherwise gives every `route`/`netsh`/`fltmc`/`ping` a fresh console.
#[cfg(windows)]
pub(crate) fn no_window(cmd: &mut std::process::Command) {
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
}

#[cfg(not(windows))]
pub(crate) fn no_window(_cmd: &mut std::process::Command) {}

/// The `netsh` arguments for assigning the TUN's IPv4 address.
///
/// `wintun`'s `Adapter::set_network_addresses_tuple` runs this same command
/// itself, but through `std::process::Command` without `CREATE_NO_WINDOW`; on
/// Windows 11 that is the console/Windows Terminal flash seen during takeover.
/// Keep the address assignment on [`relay::run_bounded`] instead.
fn adapter_v4_address_args(
    name: &str,
    addr: std::net::Ipv4Addr,
    mask: std::net::Ipv4Addr,
) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv4".into(),
        "set".into(),
        "address".into(),
        format!("name=\"{name}\""),
        "source=static".into(),
        format!("address={addr}"),
        format!("mask={mask}"),
    ]
}

#[cfg(windows)]
pub(crate) fn set_adapter_v4_address(
    name: &str,
    addr: std::net::Ipv4Addr,
    mask: std::net::Ipv4Addr,
) -> Result<(), String> {
    let args = adapter_v4_address_args(name, addr, mask);
    let out = relay::run_bounded("netsh", &args, relay::ROUTE_CMD_BUDGET)
        .map_err(|e| format!("netsh set address: {e}"))?;
    if !out.status.success() {
        let why = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let why = if why.is_empty() {
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        } else {
            why
        };
        return Err(format!("netsh set address failed: {why}"));
    }
    Ok(())
}

#[cfg(test)]
mod address_tests {
    use super::*;

    #[test]
    fn adapter_v4_address_command_matches_the_adapter_name() {
        assert_eq!(
            adapter_v4_address_args(
                "SmartVPN",
                std::net::Ipv4Addr::new(198, 18, 0, 1),
                std::net::Ipv4Addr::new(255, 255, 255, 0),
            ),
            vec![
                "interface",
                "ipv4",
                "set",
                "address",
                "name=\"SmartVPN\"",
                "source=static",
                "address=198.18.0.1",
                "mask=255.255.255.0",
            ]
        );
    }
}

/// The forwarding path publishes its accounting here; the control plane reads
/// it. One engine per process, so a global is enough and keeps the long
/// `run_relay` signature untouched.
static RUNTIME: OnceLock<Arc<sv_rules::runtime::Runtime>> = OnceLock::new();

pub fn set_runtime(rt: Arc<sv_rules::runtime::Runtime>) {
    let _ = RUNTIME.set(rt);
}

/// Resident TCP sockets in the netstack, including half-open and draining
/// sockets. The admission gate counts 4-tuples, not sockets; this is the gauge
/// that catches a socket-lifecycle leak. Both data paths run netstack-smoltcp.
#[cfg(any(windows, target_os = "macos"))]
pub fn resident_sockets() -> usize {
    netstack_smoltcp::resident_sockets()
}

pub fn runtime() -> Option<&'static Arc<sv_rules::runtime::Runtime>> {
    RUNTIME.get()
}

/// Wall-clock budget for `repair`. Every command inside is bounded too; this is
/// the outer bound, so the recovery path always terminates and says what it
/// managed before stopping.
pub const REPAIR_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// Asks the forwarder to stop so it can undo its routing and delete the
/// adapter. Called when the panel goes away.
static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn request_stop() {
    STOP.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// True only while an adapter and the half-default routes are actually in
/// place. The panel reads this instead of guessing from a spawn.
static TAKEOVER_UP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn mark_takeover(up: bool) {
    eprintln!("takeover_up -> {up}");
    TAKEOVER_UP.store(up, std::sync::atomic::Ordering::Relaxed);
}

pub fn takeover_up() -> bool {
    TAKEOVER_UP.load(std::sync::atomic::Ordering::Relaxed)
}

/// Whether IPv6 traffic is actually captured, plus the human-readable reason
/// when it is not. Kept separate from `takeover_up`: a v4 capture can be
/// healthy while v6 was deliberately left direct (global v6 resolver) or
/// failed its canary. `note` is empty while `up` is true.
static V6_UP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static V6_NOTE: OnceLock<std::sync::Mutex<String>> = OnceLock::new();

fn v6_note() -> &'static std::sync::Mutex<String> {
    V6_NOTE.get_or_init(|| std::sync::Mutex::new("尚未接管".into()))
}

pub fn set_v6_status(up: bool, note: impl Into<String>) {
    V6_UP.store(up, std::sync::atomic::Ordering::Relaxed);
    let mut slot = v6_note().lock().unwrap_or_else(|e| e.into_inner());
    *slot = note.into();
}

pub fn v6_status() -> (bool, String) {
    let up = V6_UP.load(std::sync::atomic::Ordering::Relaxed);
    let note = v6_note()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    (up, note)
}

/// Physical interface index captured when the takeover installs its routes.
/// Dialling from this process without pinning it would go back into our own
/// TUN (and, for a probe, "succeed" in 0 ms against our own stack).
static EGRESS_IF: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

pub fn set_egress_if(idx: u32) {
    EGRESS_IF.store(idx, std::sync::atomic::Ordering::Relaxed);
}

pub fn egress_if() -> u32 {
    EGRESS_IF.load(std::sync::atomic::Ordering::Relaxed)
}

/// Nodes the forwarder is allowed to dial right now. The engine replaces this
/// after a subscription refresh; the relay reads it per flow, so a refresh does
/// not require a restart to take effect.
static LIVE_NODES: OnceLock<std::sync::RwLock<Vec<sv_model::Node>>> = OnceLock::new();

/// Bumped on every subscription install. The panel polls this so a refresh
/// that renames nodes without changing the count still triggers a reload:
/// otherwise it keeps the old names, every multiplier lookup misses, and the
/// cost ordering silently degrades to latency/insertion order.
static NODES_REV: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn nodes_rev() -> u64 {
    NODES_REV.load(std::sync::atomic::Ordering::Relaxed)
}

/// Installs a subscription. Returns true when the health reconciliation reset
/// or added evidence, which is the signal to schedule a probe round; an
/// automatic refresh with identical endpoints returns false.
pub fn set_live_nodes(nodes: Vec<sv_model::Node>) -> bool {
    // Serialized with selector snapshots: nodes, health and nodes_rev must
    // always describe the same subscription generation.
    let _install = select::install_lock();
    let changed = health::reconcile_subscription(&nodes);
    if let Ok(mut w) = LIVE_NODES.get_or_init(Default::default).write() {
        *w = nodes;
    }
    NODES_REV.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    changed
}

/// `tun-relay` / fake-node runs never install a subscription, so the selector
/// starts empty. Seeding here keeps one selection authority for every entry
/// point; the helper exists so the path has a test.
pub fn seed_selector_if_empty(nodes: &[sv_model::Node]) {
    if live_nodes().is_empty() && !nodes.is_empty() {
        set_live_nodes(nodes.to_vec());
    }
}

pub fn live_nodes() -> Vec<sv_model::Node> {
    LIVE_NODES
        .get()
        .and_then(|l| l.read().ok())
        .map(|v| v.clone())
        .unwrap_or_default()
}

/// Where an exempt host route must point: the physical gateway and its
/// interface index, captured when the takeover installed its routes.
static EXEMPT_GW: OnceLock<std::sync::RwLock<Option<String>>> = OnceLock::new();
static EXEMPT_PHY: OnceLock<std::sync::RwLock<Option<String>>> = OnceLock::new();
static EXEMPT_DONE: OnceLock<std::sync::RwLock<std::collections::HashSet<String>>> = OnceLock::new();

pub fn set_exempt_target(gw: &str, phy_idx: &str) {
    if let Ok(mut w) = EXEMPT_GW.get_or_init(Default::default).write() {
        *w = Some(gw.to_string());
    }
    if let Ok(mut w) = EXEMPT_PHY.get_or_init(Default::default).write() {
        *w = Some(phy_idx.to_string());
    }
}

/// Records an address that already has its host route, so a later refresh does
/// not add it twice.
/// Host routes added *after* the takeover (a refreshed subscription brings new
/// node servers). They point at the physical gateway, so the SmartVPN-adapter
/// sweep in `repair` never sees them; they are tracked here instead.
static EXTRA_EXEMPTS: OnceLock<std::sync::RwLock<Vec<(String, String)>>> = OnceLock::new();

pub fn note_extra_exempt(ip: &str, phy_idx: &str) {
    if let Ok(mut w) = EXTRA_EXEMPTS.get_or_init(Default::default).write() {
        if !w.iter().any(|(i, _)| i == ip) {
            w.push((ip.to_string(), phy_idx.to_string()));
        }
    }
}

/// Drains the tracked routes so the caller can delete them exactly once.
pub fn take_extra_exempts() -> Vec<(String, String)> {
    EXTRA_EXEMPTS
        .get_or_init(Default::default)
        .write()
        .map(|mut w| std::mem::take(&mut *w))
        .unwrap_or_default()
}

/// Deletes the tracked host routes. Used by `repair` and by the relay's stop
/// path; a stale /32 to a node server survives a NIC change otherwise.
#[cfg(windows)]
pub fn remove_extra_exempts() -> usize {
    remove_extra_exempts_bounded(None).0
}

/// The same sweep with a deadline. Entries the sweep did not reach, and entries
/// whose delete failed or timed out, go back on the list so the next pass (or
/// `repair`) still sees them — a bounded cleanup must never silently forget a
/// route it was asked to remove. Returns `(removed, left)`.
#[cfg(windows)]
pub fn remove_extra_exempts_bounded(deadline: Option<std::time::Instant>) -> (usize, usize) {
    let all = take_extra_exempts();
    let mut removed = 0;
    let mut stop_at = all.len();
    for (i, (ip, phy)) in all.iter().enumerate() {
        let remaining = match deadline {
            Some(at) => at.saturating_duration_since(std::time::Instant::now()),
            None => std::time::Duration::MAX,
        };
        if remaining.is_zero() {
            // This entry and everything after it were never attempted: they go
            // back on the list untouched.
            stop_at = i;
            break;
        }
        let budget = remaining.min(crate::relay::ROUTE_CMD_BUDGET);
        // Bounded: this runs on the exit path, where an unbounded `route` is a
        // hang, not a cleanup.
        let ok = crate::relay::run_bounded(
            "route",
            &[
                "delete".into(),
                ip.clone(),
                "mask".into(),
                "255.255.255.255".into(),
                "if".into(),
                phy.clone(),
            ],
            budget,
        )
        .map(|o| o.status.success())
        .unwrap_or(false);
        if ok {
            removed += 1;
            if let Ok(mut w) = EXEMPT_DONE.get_or_init(Default::default).write() {
                w.remove(ip);
            }
        } else {
            // A failed delete leaves the route on the machine: keep it tracked.
            note_extra_exempt(ip, phy);
            if let Ok(mut w) = EXEMPT_DONE.get_or_init(Default::default).write() {
                w.insert(ip.clone());
            }
        }
        stop_at = i + 1;
    }
    // The tail the deadline cut off: back on the list, unchanged.
    for (ip, phy) in &all[stop_at..] {
        note_extra_exempt(ip, phy);
    }
    (removed, all.len() - removed)
}

pub fn note_exempt(ip: &str) {
    if let Ok(mut w) = EXEMPT_DONE.get_or_init(Default::default).write() {
        w.insert(ip.to_string());
    }
}

/// Host routes for node servers that appeared after the takeover. Without
/// this, our own dial to a new node would be captured by our own TUN.
#[cfg(windows)]
pub fn refresh_node_exempts(nodes: &[sv_model::Node]) -> usize {
    let Some(gw) = EXEMPT_GW.get().and_then(|l| l.read().ok()).and_then(|v| v.clone()) else {
        return 0;
    };
    let Some(phy) = EXEMPT_PHY.get().and_then(|l| l.read().ok()).and_then(|v| v.clone()) else {
        return 0;
    };
    let mut added = 0;
    for n in nodes.iter().take(64) {
        let mut ips: Vec<String> = Vec::new();
        if n.server.parse::<std::net::Ipv4Addr>().is_ok() {
            ips.push(n.server.clone());
        } else if let Ok(addrs) =
            std::net::ToSocketAddrs::to_socket_addrs(&(n.server.as_str(), n.port))
        {
            for a in addrs.filter(|a| a.is_ipv4()).take(4) {
                ips.push(a.ip().to_string());
            }
        }
        for ip in ips {
            let fresh = EXEMPT_DONE
                .get_or_init(Default::default)
                .read()
                .map(|s| !s.contains(&ip))
                .unwrap_or(false);
            if !fresh || ip.starts_with("127.") {
                continue;
            }
            let ok = crate::relay::run_bounded(
                "route",
                &[
                    "add".into(),
                    ip.clone(),
                    "mask".into(),
                    "255.255.255.255".into(),
                    gw.clone(),
                    "if".into(),
                    phy.clone(),
                    "metric".into(),
                    "1".into(),
                ],
                crate::relay::ROUTE_CMD_BUDGET,
            )
            .map(|o| o.status.success())
            .unwrap_or(false);
            if ok {
                note_exempt(&ip);
                note_extra_exempt(&ip, &phy);
                added += 1;
            }
        }
    }
    added
}

/// True when a host route for `ip` is already in the table. `route.exe print
/// <dest>` is the cheapest bounded way to ask; the answer decides whether an add
/// is needed at all.
#[cfg(windows)]
fn host_route_present(ip: &str, budget: std::time::Duration) -> bool {
    crate::relay::run_bounded("route", &["print".into(), ip.to_string()], budget)
        .map(|o| String::from_utf8_lossy(&o.stdout).contains(ip))
        .unwrap_or(false)
}

/// Picks the one address a node dial may use, out of the A records the caller
/// resolved, and returns it with the caller's guarantee that `exempt` succeeded
/// for exactly that address. Tried in resolver order; the first address that is
/// already exempt, or that `exempt` can make exempt, wins. A loopback address is
/// exempt by definition (it can never reach the TUN) and is pinned without a
/// route. `Err` means no address is safe to dial, and the caller must not dial.
///
/// The address comes back rather than just a yes/no: dialing the *name* again is
/// how a multi-A or TTL-rotating node ends up sending its SYN to an address
/// nobody exempted, i.e. into our own TUN.
fn pick_exempt_addr(
    ips: &[std::net::Ipv4Addr],
    port: u16,
    deadline: std::time::Instant,
    exempt: &dyn Fn(std::net::Ipv4Addr, std::time::Duration) -> Result<(), String>,
) -> Result<Option<std::net::SocketAddr>, String> {
    let mut why = String::new();
    for ip in ips {
        let addr = std::net::SocketAddr::from((*ip, port));
        if ip.is_loopback() {
            return Ok(Some(addr));
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(format!("exempt budget exhausted before {ip}"));
        }
        match exempt(*ip, remaining) {
            Ok(()) => return Ok(Some(addr)),
            Err(e) => why = e,
        }
    }
    Err(if why.is_empty() {
        "no resolved address to try".to_string()
    } else {
        why
    })
}

/// Resolves the node **once**, makes sure the address we would dial has its /32
/// host route on the physical NIC, and returns *that* address so the dialer
/// cannot pick a different one. `Ok(None)` means there is nothing to pin (no
/// takeover installed, or a v6 node handled by the capture gate); `Err` means
/// **do not dial**: with the half-defaults in place, a node address without a /32
/// host route on the physical NIC sends its SYN back into our own TUN, where our
/// netstack completes the handshake and the flow dies while the node looks
/// healthy.
///
/// A route that already exists but was never recorded (a previous run) is still
/// recorded, so the dial is safe *and* the teardown knows to remove it. Every
/// resolved A record is tried in order: the first one that is or becomes exempt
/// is the one returned, which is what keeps a multi-A / TTL-rotating node from
/// dialing an address nobody exempted.
#[cfg(windows)]
pub fn ensure_node_addr(
    node: &sv_model::Node,
    budget: std::time::Duration,
) -> Result<Option<std::net::SocketAddr>, String> {
    let Some(gw) = EXEMPT_GW
        .get()
        .and_then(|l| l.read().ok())
        .and_then(|v| v.clone())
    else {
        return Ok(None);
    };
    let Some(phy) = EXEMPT_PHY
        .get()
        .and_then(|l| l.read().ok())
        .and_then(|v| v.clone())
    else {
        return Ok(None);
    };
    let deadline = std::time::Instant::now() + budget;
    // One lookup for the whole decision. The dialer gets the address back, so it
    // never resolves again and never lands on a record we did not exempt.
    let ips: Vec<std::net::Ipv4Addr> = if let Ok(v4) = node.server.parse::<std::net::Ipv4Addr>() {
        vec![v4]
    } else if node.server.parse::<std::net::Ipv6Addr>().is_ok() {
        // v6 node addresses are handled by the capture gate, not by a host route.
        return Ok(None);
    } else {
        std::net::ToSocketAddrs::to_socket_addrs(&(node.server.as_str(), node.port))
            .map_err(|e| format!("resolve {}: {e}", node.server))?
            .filter_map(|a| match a {
                std::net::SocketAddr::V4(v4) => Some(*v4.ip()),
                _ => None,
            })
            .take(4)
            .collect()
    };
    if ips.is_empty() {
        return Err(format!("{} resolved to no IPv4 address", node.server));
    }
    // The choice of *which* address to dial and the guarantee that it is exempt
    // are one decision, made once, and the chosen address is handed back to the
    // dialer. Split out so the multi-A logic is testable without a route table.
    pick_exempt_addr(&ips, node.port, deadline, &|ip, remaining| {
        if crate::stop_requested() {
            return Err("stop requested".into());
        }
        let ip = ip.to_string();
        let recorded = EXEMPT_DONE
            .get_or_init(Default::default)
            .read()
            .map(|s| s.contains(&ip))
            .unwrap_or(false);
        if recorded {
            return Ok(());
        }
        if !host_route_present(&ip, remaining.min(crate::relay::ROUTE_CMD_BUDGET)) {
            let out = crate::relay::run_bounded(
                "route",
                &[
                    "add".into(),
                    ip.clone(),
                    "mask".into(),
                    "255.255.255.255".into(),
                    gw.clone(),
                    "if".into(),
                    phy.clone(),
                    "metric".into(),
                    "1".into(),
                ],
                remaining.min(crate::relay::ROUTE_CMD_BUDGET),
            )?;
            if !out.status.success() {
                // The add failed: only a route that is really there makes the dial
                // safe, so this address is not dialable and the next A record gets
                // its turn.
                let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!(
                    "no /32 host route for {ip} (route add failed: {})",
                    if detail.is_empty() { "route add refused".to_string() } else { detail }
                ));
            }
        }
        note_exempt(&ip);
        note_extra_exempt(&ip, &phy);
        Ok(())
    })
    .map_err(|e| format!("{}: {e}", node.server))
}

/// A connect that leaves through the physical NIC when a takeover is active.
#[cfg(windows)]
pub fn dial_out(addr: std::net::SocketAddr, timeout: std::time::Duration) -> std::io::Result<std::net::TcpStream> {
    let idx = egress_if();
    if idx > 0 {
        // No plain-connect fallback here: with the half-defaults installed a
        // plain connect of either family goes into our own TUN, whose netstack
        // completes the handshake — a dead node would look alive and be
        // un-parked.
        return relay::connect_via_if(idx, addr, timeout);
    }
    std::net::TcpStream::connect_timeout(&addr, timeout)
}

/// A connect that leaves through the physical NIC when a takeover is active.
#[cfg(target_os = "macos")]
pub fn dial_out(addr: std::net::SocketAddr, timeout: std::time::Duration) -> std::io::Result<std::net::TcpStream> {
    let idx = egress_if();
    if idx > 0 {
        // No plain-connect fallback, for the same reason as the Windows arm:
        // with the capture routes installed, an unpinned connect enters our own
        // utun and the netstack answers it — a dead destination looks alive.
        return os::connect_via_if(idx, addr, timeout);
    }
    std::net::TcpStream::connect_timeout(&addr, timeout)
}

pub fn stop_requested() -> bool {
    STOP.load(std::sync::atomic::Ordering::Relaxed)
}

/// IP -> hostname learned from TLS ClientHello SNI while forwarding. The
/// connection table only carries addresses, so this is the only way the panel
/// can show a name without asking anyone: we are in the path and we read it.
static NAMES: OnceLock<std::sync::RwLock<std::collections::HashMap<String, (String, std::time::Instant)>>> =
    OnceLock::new();

static NAME_IPS: OnceLock<std::sync::RwLock<std::collections::HashMap<String, (Vec<String>, std::time::Instant)>>> =
    OnceLock::new();
/// Learned name→addresses older than this are ignored, so a stale CDN mapping
/// can never decide traffic on its own.
const NAME_TTL: std::time::Duration = std::time::Duration::from_secs(30 * 60);
/// A resident engine can see millions of distinct destinations. Both learned
/// maps are hints for the panel/smart hit, not authoritative state, so they
/// must be bounded: an unbounded map here is a memory leak over uptime.
const LEARNED_CAP: usize = 16_384;

fn prune_names(
    map: &mut std::collections::HashMap<String, (String, std::time::Instant)>,
    now: std::time::Instant,
) {
    map.retain(|_, (_, at)| now.duration_since(*at) < NAME_TTL);
    if map.len() >= LEARNED_CAP {
        // A burst of unique destinations must not grow the resident set. The
        // next flows will learn them again; dropping the hint is safe.
        map.clear();
    }
}

fn prune_name_ips(
    map: &mut std::collections::HashMap<String, (Vec<String>, std::time::Instant)>,
    now: std::time::Instant,
) {
    map.retain(|_, (_, at)| now.duration_since(*at) < NAME_TTL);
    if map.len() >= LEARNED_CAP {
        map.clear();
    }
}

pub fn note_name(ip: &str, name: &str) {
    let now = std::time::Instant::now();
    let map = NAMES.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()));
    if let Ok(mut m) = map.write() {
        if m.len() >= LEARNED_CAP {
            prune_names(&mut m, now);
        }
        m.insert(ip.to_string(), (name.to_string(), now));
    }
    let rev = NAME_IPS.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()));
    if let Ok(mut r) = rev.write() {
        if r.len() >= LEARNED_CAP {
            prune_name_ips(&mut r, now);
        }
        let e = r
            .entry(name.to_ascii_lowercase())
            .or_insert_with(|| (Vec::new(), now));
        e.1 = now;
        if !e.0.iter().any(|x| x == ip) {
            if e.0.len() >= 16 {
                e.0.remove(0);
            }
            e.0.push(ip.to_string());
        }
    }
}

/// Names this address has answered for, recently enough to trust.
pub fn names_for_ip(ip: &str) -> Vec<String> {
    let Some(rev) = NAME_IPS.get() else { return Vec::new() };
    let Ok(mut r) = rev.write() else { return Vec::new() };
    let now = std::time::Instant::now();
    r.iter()
        .filter(|(_, (ips, at))| {
            now.duration_since(*at) < NAME_TTL && ips.iter().any(|x| x == ip)
        })
        .map(|(n, _)| n.clone())
        .collect()
}

pub fn learned_name(ip: &str) -> Option<String> {
    let now = std::time::Instant::now();
    NAMES.get().and_then(|m| {
        m.read().ok().and_then(|r| {
            r.get(ip)
                .filter(|(_, at)| now.duration_since(*at) < NAME_TTL)
                .map(|(name, _)| name.clone())
        })
    })
}

/// Names the managed hosts block has fed into the name tables, so the next feed
/// can take back the ones the block dropped.
#[cfg(target_os = "macos")]
static PINNED_NAMES: std::sync::LazyLock<std::sync::RwLock<std::collections::HashSet<String>>> =
    std::sync::LazyLock::new(|| std::sync::RwLock::new(std::collections::HashSet::new()));

/// Publishes the managed block's names in **both** name tables and removes the
/// names the block no longer holds.
///
/// A pin is not a learned observation with a TTL: it is the exact record the
/// resolver answers from right now. So every name this feed owns — what it
/// installed last round plus what it installs now — is written from scratch:
/// its previous addresses are dropped first, which is what stops the old
/// address answering after a re-pin, and a name that left the block disappears
/// from both maps on the next feed instead of lingering for the TTL. Names that
/// were only ever learned from SNI belong to [`note_name`] and are never
/// touched.
///
/// The forward table (`NAMES`, read by `learned_name`) is fed because it is the
/// only name source the panel has on this platform: `enrich`/`name_of` consult
/// `learned_name` and a resolver cache that cannot run here. The prune is what
/// makes that safe — without it a cleared pin would label a row forever.
#[cfg(target_os = "macos")]
pub fn set_pinned_names(pins: &[hosts_file::WrittenPin]) {
    let current: std::collections::HashSet<String> = pins
        .iter()
        .map(|pin| pin.domain.to_ascii_lowercase())
        .collect();
    let forward = NAMES.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()));
    let reverse = NAME_IPS.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()));
    let Ok(mut fed) = PINNED_NAMES.write() else {
        return;
    };
    let owned: std::collections::HashSet<String> = fed.union(&current).cloned().collect();
    let now = std::time::Instant::now();
    if let Ok(mut m) = forward.write() {
        // Pins are authoritative records, not learned hints: a re-pin replaces
        // the forward entry, and a name the block dropped leaves the table with
        // the reverse entry below. `LEARNED_CAP` pruning still governs names
        // that arrive from SNI; a cap reset can drop pins until the next hosts
        // publish, which re-installs them.
        m.retain(|_, (name, _)| !owned.contains(&name.to_ascii_lowercase()));
    }
    if let Ok(mut r) = reverse.write() {
        r.retain(|name, _| !owned.contains(name));
        for pin in pins {
            let name = pin.domain.to_ascii_lowercase();
            let e = r
                .entry(name)
                .or_insert_with(|| (Vec::new(), std::time::Instant::now()));
            e.1 = std::time::Instant::now();
            if !e.0.iter().any(|x| *x == pin.ip) {
                if e.0.len() >= 16 {
                    e.0.remove(0);
                }
                e.0.push(pin.ip.clone());
            }
        }
    }
    if let Ok(mut m) = forward.write() {
        for pin in pins {
            m.insert(pin.ip.clone(), (pin.domain.clone(), now));
        }
    }
    *fed = current;
}

/// Sockets the netstack may hold at once. Four buffers per socket, so this is
/// also the socket-memory ceiling for both data paths. The 4-tuple flow gate
/// runs this many live flows; the extra 32 covers FIN/TIME_WAIT sockets that
/// outlive their gate entry.
pub(crate) const MAX_RESIDENT_SOCKETS: usize = crate::decision::MAX_CONCURRENT_FLOWS + 32;

#[cfg(windows)]
pub mod relay;

/// The Windows relay re-exports these helpers; the prober on macOS reaches the
/// same definitions through the same name.
/// The macOS repair: the journal is the only record of the exemption `/32`s a
/// dead run left on the physical NIC, so the sweep is the repair. Windows keeps
/// its own adapter/route sweep in `relay`.
#[cfg(target_os = "macos")]
pub fn repair() -> Vec<String> {
    repair_bounded(REPAIR_BUDGET)
}

/// [`repair`] with an explicit wall-clock bound. The watchdog uses a tighter one
/// than the CLI because it runs on the exit path of a wedged process.
#[cfg(target_os = "macos")]
pub fn repair_bounded(budget: std::time::Duration) -> Vec<String> {
    set_v6_status(false, "未接管");
    // A stranded managed hosts section is part of the damage a repair fixes;
    // the engine rebuilds it from the pinned snapshot on the next install.
    let hosts = hosts_sync::clear_now();
    if let Some(error) = &hosts.error {
        tracing::warn!("repair: hosts cleanup: {error}");
    }
    route_journal::sweep(Some(std::time::Instant::now() + budget))
}

/// No capture engine is installed by this build, so there is nothing to repair.
#[cfg(not(any(windows, target_os = "macos")))]
pub fn repair() -> Vec<String> {
    vec!["repair: no capture engine in this build".into()]
}

/// Host routes for node servers exist so the tunnel's own dials do not fall
/// into the capture. Without capture nothing needs pinning.
#[cfg(not(windows))]
pub fn ensure_node_addr(
    _node: &sv_model::Node,
    _budget: std::time::Duration,
) -> Result<Option<std::net::SocketAddr>, String> {
    Ok(None)
}

/// The macOS takeover owns its own exempt set (a live `RwLock` plus the `/32`s
/// it installed), so the answer comes from the engine: a node a subscription
/// refresh added has no exemption until this runs, and every flow to it then
/// fails with "no exemption from the takeover's IPv4 capture".
#[cfg(target_os = "macos")]
pub fn refresh_node_exempts(nodes: &[sv_model::Node]) -> usize {
    relay_mac::refresh_exempts(nodes)
}

/// Without capture nothing needs pinning.
#[cfg(not(any(windows, target_os = "macos")))]
pub fn refresh_node_exempts(_nodes: &[sv_model::Node]) -> usize {
    0
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn resident_sockets() -> usize {
    0
}

/// Result of the scoped TUN smoke test. Deliberately narrow: it proves that the
/// Wintun adapter captures traffic addressed to a *test-only* range, that normal
/// egress survives, and that cleanup leaves nothing behind.
#[derive(Debug, Clone, Serialize)]
pub struct SmokeReport {
    pub ok: bool,
    pub admin: bool,
    pub adapter_created: bool,
    pub captured_packets: u64,
    pub captured_to_dest: u64,
    pub ping_spawned: bool,
    pub ping_succeeded: bool,
    pub external_ok: bool,
    pub cleanup_ok: bool,
    pub notes: Vec<String>,
}

#[cfg(not(windows))]
pub fn run(_dest: &str, _seconds: u64) -> SmokeReport {
    SmokeReport {
        ok: false,
        admin: false,
        adapter_created: false,
        captured_packets: 0,
        captured_to_dest: 0,
        ping_spawned: false,
        ping_succeeded: false,
        external_ok: false,
        cleanup_ok: true,
        notes: vec!["TUN smoke test is Windows-only".into()],
    }
}

/// Undoes whatever a crashed or killed run may have left behind: routes into a
/// dead adapter, the adapter itself, and a wedged IPv4 loopback binding.
/// Works with no engine running — that is the whole point: it is the command a
/// user runs after a force-kill left the machine captured.
#[cfg(windows)]
pub fn repair() -> Vec<String> {
    repair_bounded(REPAIR_BUDGET)
}

/// `repair` with an explicit wall-clock bound. The watchdog uses a tighter one
/// than the CLI because it runs on the exit path of a wedged process.
#[cfg(windows)]
pub fn repair_bounded(budget: std::time::Duration) -> Vec<String> {
    set_v6_status(false, "未接管");
    // A stranded managed hosts section is part of the damage a repair fixes;
    // the engine rebuilds it from the pinned snapshot on the next install.
    let hosts = hosts_sync::clear_now();
    if let Some(error) = &hosts.error {
        tracing::warn!("repair: hosts cleanup: {error}");
    }
    #[cfg(not(windows))]
    {
        return vec!["repair is Windows-only".into()];
    }
    #[cfg(windows)]
    {
        let mut notes = Vec::new();
        // `repair` is what a user runs when the stack is already wedged, so it
        // may not wait on a wedged command: every process inside gets a bounded
        // budget, and the whole sweep gets a wall-clock one. Steps past the
        // deadline are counted and reported, never silently dropped.
        let deadline = std::time::Instant::now() + budget;
        let left = || deadline.saturating_duration_since(std::time::Instant::now());
        let skipped = std::cell::Cell::new(0usize);
        // Exempt host routes added after the takeover: they live on the
        // physical NIC, so the SmartVPN-adapter sweep below cannot see them.
        // Inside the same deadline: an unbounded list of /32 deletes at 3 s each
        // would eat the whole repair budget before the adapter sweep ran.
        let (extra, extra_left) = remove_extra_exempts_bounded(Some(deadline));
        if extra > 0 {
            notes.push(format!("exempt node routes: {extra} removed"));
        }
        if extra_left > 0 {
            notes.push(format!(
                "exempt node routes: {extra_left} left (deadline or failed delete); they stay tracked"
            ));
        }
        let run = |args: &[&str]| -> bool {
            let head = args[0].to_string();
            let rest: Vec<String> = args[1..].iter().map(|s| s.to_string()).collect();
            if left().is_zero() {
                skipped.set(skipped.get() + 1);
                return false;
            }
            match crate::relay::run_bounded(&head, &rest, left()) {
                Ok(o) => o.status.success(),
                Err(_) => {
                    skipped.set(skipped.get() + 1);
                    false
                }
            }
        };

        // Only routes sitting on our own adapter are ours to delete. Deleting
        // 0.0.0.0/1 by destination would also take down a Clash/mihomo TUN,
        // which installs exactly the same two prefixes.
        let ps = |script: &str| -> String {
            if left().is_zero() {
                skipped.set(skipped.get() + 1);
                return String::new();
            }
            match crate::relay::run_bounded(
                "powershell",
                &[
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    script.to_string(),
                ],
                left(),
            ) {
                Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_string(),
                Err(_) => {
                    skipped.set(skipped.get() + 1);
                    String::new()
                }
            }
        };
        let ours = ps("(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -like 'SmartVPN*' } | Measure-Object).Count");
        let ours: u32 = ours.parse().unwrap_or(0);
        if ours > 0 {
            ps("Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -like 'SmartVPN*' } | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue | Out-Null");
        }
        // The IPv6 blackhole routes live on the same adapter, and a *persistent*
        // one can outlive the device: a route whose interface index no longer
        // exists is dead weight that turns into a machine-wide v6 blackhole the
        // moment Windows reuses that index. Both cases are swept, and the
        // leftover count is reported because the design makes "zero ::/1 and
        // 8000::/1 routes" a hard acceptance gate. `$alive.Count -gt 0` keeps a
        // failing Get-NetAdapter from turning this into a destination-only
        // delete that would knock a rival TUN's half-defaults off.
        let swept6 = ps(r#"$alive = @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object { $_.ifIndex })
$mine = @(Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in @('::/1','8000::/1') -and ($_.InterfaceAlias -like 'SmartVPN*' -or ($alive.Count -gt 0 -and $alive -notcontains $_.InterfaceIndex)) })
if ($mine.Count -gt 0) { $mine | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }
$mine.Count
"#);
        let swept6: u32 = swept6.parse().unwrap_or(0);
        let left6 = ps("(Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in @('::/1','8000::/1') } | Measure-Object).Count");
        let left6: u32 = left6.parse().unwrap_or(0);
        // A tentative (DAD-pending) v6 address on a stranded adapter is the
        // other half of a crashed run: delete it before the device goes, or a
        // restart finds an interface that looks v6-capable and half configured.
        let addr6 = ps(r#"$a = @(Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -like 'SmartVPN*' })
if ($a.Count -gt 0) { $a | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }
$a.Count
"#);
        let addr6: u32 = addr6.parse().unwrap_or(0);
        notes.push(format!(
            "routes on SmartVPN adapters: {ours} v4 removed, ipv6 blackhole: {swept6} removed ({left6} left)"
        ));
        if addr6 > 0 {
            notes.push(format!("adapter ipv6 addresses: {addr6} removed"));
        }

        // The adapter only exists while a run is live; delete a stranded one.
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let dll = std::path::PathBuf::from(local).join("SmartVPN").join("wintun.dll");
            let dll = if dll.exists() {
                dll
            } else {
                std::path::PathBuf::from(
                    std::env::var("PROGRAMDATA").unwrap_or_else(|_| "C:\\ProgramData".into()),
                )
                .join("SmartVPN")
                .join("wintun.dll")
            };
            if dll.exists() {
                if let Ok(wintun) = unsafe { wintun::load_from_path(&dll) } {
                    if let Ok(adapter) = wintun::Adapter::open(&wintun, "SmartVPN-Smoke") {
                        let ok = match std::sync::Arc::try_unwrap(adapter) {
                            Ok(a) => a.delete().is_ok(),
                            Err(_) => false,
                        };
                        notes.push(format!("adapter deleted={ok}"));
                    }
                }
            }
        }

        // A route takeover can wedge the loopback binding; re-register it.
        let loopback_ok = std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], 135)),
            std::time::Duration::from_millis(300),
        )
        .is_ok();
        if !loopback_ok {
            let _ = run(&["netsh", "int", "ipv4", "delete", "address", "Loopback Pseudo-Interface 1", "127.0.0.1"]);
            let _ = run(&["netsh", "int", "ipv4", "add", "address", "Loopback Pseudo-Interface 1", "127.0.0.1", "255.0.0.0"]);
            std::thread::sleep(std::time::Duration::from_millis(1200));
            let now = std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], 135)),
                std::time::Duration::from_millis(300),
            )
            .is_ok();
            notes.push(format!("loopback was wedged; re-registered={now}"));
        } else {
            notes.push("loopback healthy".into());
        }
        let skipped = skipped.into_inner();
        if skipped > 0 {
            notes.push(format!(
                "repair: {skipped} step(s) timed out or were skipped past the {}s budget; run `smartvpn repair` again",
                budget.as_secs()
            ));
        }
        notes
    }
}

#[cfg(windows)]
pub fn run(dest: &str, seconds: u64) -> SmokeReport {
    imp::run(dest, seconds)
}

#[cfg(windows)]
mod imp {
    use super::SmokeReport;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const ADAPTER_NAME: &str = "SmartVPN-Smoke";
    const TUNNEL_TYPE: &str = "SmartVPN";
    const TEST_ADDR: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
    const TEST_MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
    const RING_CAPACITY: u32 = 4 * 1024 * 1024;

    /// Deletes the adapter on every exit path, including panics, so a failed run
    /// never leaves a stale SmartVPN-Smoke device behind.
    struct Cleanup(Option<Arc<wintun::Adapter>>);

    impl Cleanup {
        fn delete(mut self) -> bool {
            match self.0.take() {
                Some(arc) => match Arc::try_unwrap(arc) {
                    Ok(adapter) => adapter.delete().is_ok(),
                    Err(_) => false,
                },
                None => false,
            }
        }
    }

    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Some(arc) = self.0.take() {
                if let Ok(adapter) = Arc::try_unwrap(arc) {
                    let _ = adapter.delete();
                }
            }
        }
    }

    fn is_admin() -> bool {
        // `fltmc` only succeeds for elevated processes and does not depend on
        // any optional service (unlike `net session`, which needs the Server
        // service and yields false negatives when it is stopped).
        let mut command = std::process::Command::new("fltmc");
        crate::no_window(&mut command);
        command
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    pub(crate) fn dll_candidates() -> Vec<PathBuf> {
        let mut out = Vec::new();
        // The embedded copy is extracted here and verified by the exe. Put it
        // first so a stale `wintun.dll` left beside an old exe cannot shadow it.
        if let Ok(pd) = std::env::var("PROGRAMDATA") {
            out.push(PathBuf::from(pd).join("SmartVPN").join("wintun.dll"));
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                out.push(dir.join("wintun.dll"));
            }
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            out.push(PathBuf::from(local).join("SmartVPN").join("wintun.dll"));
        }
        out
    }

    /// The driver Wintun will load, or nothing. The exe carries its own copy
    /// and `main` extracts it to `%ProgramData%\SmartVPN` at every start, so a
    /// machine with no candidate has a broken install — there is nothing here
    /// to fetch over the network, and nothing is.
    pub(crate) fn ensure_dll(notes: &mut Vec<String>) -> Option<PathBuf> {
        existing_dll(&dll_candidates(), notes)
    }

    pub(crate) fn existing_dll(
        candidates: &[PathBuf],
        notes: &mut Vec<String>,
    ) -> Option<PathBuf> {
        candidates.iter().find(|p| p.exists()).cloned().or_else(|| {
            notes.push(
                "wintun.dll was not found next to the exe, in LOCALAPPDATA or in PROGRAMDATA; \
                 start `smartvpn` once to extract the copy the exe carries"
                    .into(),
            );
            None
        })
    }

    fn external_ok() -> bool {
        TcpStream::connect_timeout(
            &SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
            Duration::from_secs(3),
        )
        .is_ok()
    }

    pub fn run(dest: &str, seconds: u64) -> SmokeReport {
        let mut report = SmokeReport {
            ok: false,
            admin: is_admin(),
            adapter_created: false,
            captured_packets: 0,
            captured_to_dest: 0,
            ping_spawned: false,
            ping_succeeded: false,
            external_ok: false,
            cleanup_ok: false,
            notes: Vec::new(),
        };
        if !report.admin {
            report.notes.push("needs an elevated process (UAC)".into());
            return report;
        }
        let Some(dll) = ensure_dll(&mut report.notes) else {
            report.notes.push("wintun.dll unavailable".into());
            return report;
        };
        let Ok(wintun) = (unsafe { wintun::load_from_path(&dll) }) else {
            report.notes.push(format!("load_from_path failed: {}", dll.display()));
            return report;
        };

        let adapter = match wintun::Adapter::open(&wintun, ADAPTER_NAME) {
            Ok(a) => a,
            Err(_) => match wintun::Adapter::create(&wintun, ADAPTER_NAME, TUNNEL_TYPE, None) {
                Ok(a) => a,
                Err(e) => {
                    report.notes.push(format!("Adapter::create failed: {e:?}"));
                    return report;
                }
            },
        };
        report.adapter_created = true;
        // The guard owns the only long-lived Arc; everything below borrows it so
        // that `try_unwrap` can succeed on every exit path.
        let cleanup = Cleanup(Some(adapter));
        let adapter = cleanup.0.as_ref().expect("adapter just installed");

        let adapter_name = adapter
            .get_name()
            .unwrap_or_else(|_| ADAPTER_NAME.to_string());
        if let Err(e) = crate::set_adapter_v4_address(&adapter_name, TEST_ADDR, TEST_MASK) {
            report.notes.push(format!("set address failed: {e}"));
            return report;
        }

        let Ok(session) = adapter.start_session(RING_CAPACITY).map(Arc::new) else {
            report.notes.push("start_session failed".into());
            return report;
        };

        let stop = Arc::new(AtomicBool::new(false));
        let packets = Arc::new(AtomicU64::new(0));
        let to_dest = Arc::new(AtomicU64::new(0));
        let want: Ipv4Addr = dest.parse().unwrap_or(Ipv4Addr::new(203, 0, 113, 9));

        let reader = {
            let session = session.clone();
            let stop = stop.clone();
            let packets = packets.clone();
            let to_dest = to_dest.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match session.try_receive() {
                        Ok(Some(pkt)) => {
                            packets.fetch_add(1, Ordering::Relaxed);
                            let bytes = pkt.bytes();
                            // IPv4 header: dst address at bytes 16..20.
                            if bytes.len() >= 20 && bytes[0] >> 4 == 4 {
                                let dst = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
                                if dst == want {
                                    to_dest.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        Ok(None) => std::thread::sleep(Duration::from_millis(2)),
                        Err(_) => break,
                    }
                }
            })
        };

        // Let the interface come up before traffic arrives.
        std::thread::sleep(Duration::from_millis(1200));
        report.external_ok = external_ok();

        let deadline = Instant::now() + Duration::from_secs(seconds.min(30));
        report.ping_spawned = true;
        while Instant::now() < deadline {
            let mut ping = std::process::Command::new("ping");
            crate::no_window(&mut ping);
            let st = ping
                .args(["-n", "1", "-w", "800", dest])
                .status();
            report.ping_succeeded |= st.map(|s| s.success()).unwrap_or(false);
            std::thread::sleep(Duration::from_millis(500));
        }

        stop.store(true, Ordering::Relaxed);
        let _ = session.shutdown();
        let _ = reader.join();

        report.captured_packets = packets.load(Ordering::Relaxed);
        report.captured_to_dest = to_dest.load(Ordering::Relaxed);

        drop(session);
        report.cleanup_ok = cleanup.delete();
        report.ok = report.captured_to_dest > 0 && report.external_ok && report.cleanup_ok;
        report
    }
}

/// The driver comes from the exe now, so a run whose candidate list is empty is
/// a broken install: it is reported, and no archive is fetched or unpacked.
#[cfg(all(test, windows))]
mod wintun_dll_tests {
    use super::imp;

    #[test]
    fn a_missing_wintun_is_reported_and_never_fetched() {
        use std::path::PathBuf;

        let scratch =
            std::env::temp_dir().join(format!("smartvpn-no-wintun-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).unwrap();
        let absent = scratch.join("SmartVPN").join("wintun.dll");

        let mut notes = Vec::new();
        assert_eq!(imp::existing_dll(std::slice::from_ref(&absent), &mut notes), None);
        assert!(notes.iter().any(|n| n.contains("wintun.dll")), "{notes:?}");
        assert!(!absent.exists(), "no driver appeared");
        assert!(
            std::fs::read_dir(&scratch).unwrap().next().is_none(),
            "and nothing was fetched or unpacked into the profile directory"
        );

        // The first candidate that exists wins, in the order the loader scans.
        let live = scratch.join("live.dll");
        std::fs::write(&live, b"MZ not really wintun").unwrap();
        let candidates = [absent.clone(), live.clone()];
        assert_eq!(imp::existing_dll(&candidates, &mut notes), Some(live));

        // ProgramData is one of the places it looks, so the copy `main` extracts
        // is found by a run whose own profile directory never had a driver.
        if let Ok(pd) = std::env::var("PROGRAMDATA") {
            let shared = PathBuf::from(pd).join("SmartVPN").join("wintun.dll");
            assert!(imp::dll_candidates().contains(&shared), "{:?}", imp::dll_candidates());
        }
        let _ = std::fs::remove_dir_all(&scratch);
    }
}

#[cfg(test)]
mod exempt_sweep_tests {
    use super::*;

    fn node(server: &str) -> sv_model::Node {
        sv_model::Node::new(
            0,
            "n".into(),
            server.into(),
            443,
            "p".into(),
            "s".into(),
            true,
        )
    }

    /// A bounded sweep may not forget what it did not do. With a deadline that
    /// has already passed, every tracked route has to come back on the list —
    /// otherwise the next `repair` finds nothing to remove and the machine keeps
    /// a /32 that points at a gateway that no longer exists.
    #[cfg(windows)]
    #[test]
    fn a_bounded_exempt_sweep_keeps_every_route_it_never_reached() {
        let a = "203.0.113.201";
        let b = "203.0.113.202";
        note_extra_exempt(a, "11");
        note_extra_exempt(b, "11");
        let (removed, left) = remove_extra_exempts_bounded(Some(std::time::Instant::now()));
        assert_eq!((removed, left), (0, 2), "no time, no deletes");
        let still = take_extra_exempts();
        assert!(
            still.iter().any(|(ip, _)| ip == a) && still.iter().any(|(ip, _)| ip == b),
            "both routes stay tracked for the next pass: {still:?}"
        );
    }

    /// Without a takeover there is nothing to exempt, and the dial must not be
    /// blocked: the caller only refuses a node when the route really is missing.
    /// `Ok(None)` also means "no address to pin", so `sv_out` may resolve.
    #[test]
    fn no_takeover_means_nothing_to_exempt() {
        let pinned = ensure_node_addr(&node("203.0.113.203"), std::time::Duration::from_secs(1))
            .expect("with no capture installed, a node dial is never blocked");
        assert_eq!(pinned, None, "no capture, no host route to pin");
    }

    /// A node with several A records is dialled at the address the host route was
    /// installed for, not at whichever record a later lookup happens to return.
    #[test]
    fn a_multi_a_node_is_pinned_to_the_address_that_got_the_route() {
        let ips: Vec<std::net::Ipv4Addr> = ["203.0.113.1", "203.0.113.2", "203.0.113.3"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let tried = std::cell::RefCell::new(Vec::new());
        let picked = pick_exempt_addr(
            &ips,
            443,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
            &|ip, _| {
                tried.borrow_mut().push(ip);
                if ip.to_string() == "203.0.113.2" {
                    Ok(())
                } else {
                    Err(format!("{ip} refused"))
                }
            },
        )
        .expect("the second record can be made exempt");
        assert_eq!(
            picked,
            Some(std::net::SocketAddr::from((
                std::net::Ipv4Addr::new(203, 0, 113, 2),
                443
            ))),
            "the dial must be pinned to the exempt address"
        );
        assert_eq!(
            *tried.borrow(),
            vec![
                std::net::Ipv4Addr::new(203, 0, 113, 1),
                std::net::Ipv4Addr::new(203, 0, 113, 2)
            ],
            "records are tried in order and the search stops at the first success"
        );
    }

    /// No exemptible address means no dial. Falling back to the name would put
    /// the SYN into our own TUN, where our netstack would answer it and the node
    /// would look healthy while carrying nothing.
    #[test]
    fn a_node_with_no_exemptible_address_is_not_dialled() {
        let ips: Vec<std::net::Ipv4Addr> = ["203.0.113.1", "203.0.113.3"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let err = pick_exempt_addr(
            &ips,
            443,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
            &|ip, _| Err(format!("{ip} refused")),
        )
        .expect_err("nothing is safe to dial");
        assert!(
            err.contains("203.0.113.3"),
            "the last reason must reach the caller: {err}"
        );
    }

    /// Loopback can never reach the TUN, so it needs no route — but it is still
    /// returned as the pinned address, so the dialer does not resolve again.
    #[test]
    fn a_loopback_node_is_pinned_without_touching_the_route_table() {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let picked = pick_exempt_addr(
            &[std::net::Ipv4Addr::LOCALHOST],
            8443,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
            &|_, _| {
                calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            picked,
            Some(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                8443
            )))
        );
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "loopback needs no route work"
        );
    }

    /// A hung `route.exe` must not turn into an indefinitely delayed dial: once
    /// the budget is gone the address is refused without another command.
    #[test]
    fn an_expired_budget_refuses_the_dial_without_calling_route() {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let err = pick_exempt_addr(
            &[std::net::Ipv4Addr::new(203, 0, 113, 9)],
            443,
            std::time::Instant::now() - std::time::Duration::from_secs(1),
            &|_, _| {
                calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            },
        )
        .expect_err("an exhausted budget refuses the address");
        assert!(err.contains("budget"), "the reason must say why: {err}");
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 0);
    }
}

#[cfg(test)]
mod nodes_rev_tests {
    use super::*;

    /// The panel watches `nodes_rev` to refetch after a rename that keeps the
    /// same node count. The selector tests cover what happens to evidence.
    #[test]
    fn installing_a_subscription_bumps_the_revision_even_with_the_same_count() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _g = select::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let before = nodes_rev();
        set_live_nodes(Vec::new());
        assert!(nodes_rev() > before, "the panel watches this to refetch on rename");
    }
}

#[cfg(test)]
mod learned_name_tests {
    use super::*;

    #[test]
    fn learned_names_are_bounded_and_keep_the_latest_entry() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for i in 0..LEARNED_CAP + 16 {
            note_name(
                &format!("198.18.{}.{}", i / 256, i % 256),
                &format!("n{i}.example"),
            );
        }
        let last = format!("198.18.{}.{}", (LEARNED_CAP + 15) / 256, (LEARNED_CAP + 15) % 256);
        assert_eq!(
            learned_name(&last).as_deref(),
            Some(format!("n{}.example", LEARNED_CAP + 15).as_str())
        );
        assert!(names_for_ip(&last).iter().any(|n| n == &format!("n{}.example", LEARNED_CAP + 15)));
    }

    #[test]
    fn learned_names_without_a_read_do_not_grow_past_the_cap() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for i in 0..LEARNED_CAP + 16 {
            note_name(&format!("203.0.113.{}", i % 256), &format!("m{i}.example"));
        }
        let names = NAMES.get().expect("map exists").read().unwrap();
        let ips = NAME_IPS.get().expect("map exists").read().unwrap();
        assert!(names.len() <= LEARNED_CAP, "{}", names.len());
        assert!(ips.len() <= LEARNED_CAP, "{}", ips.len());
    }
}
#[cfg(all(test, target_os = "macos"))]
mod relay_counter_tests {
    use super::*;

    #[test]
    fn live_drop_counters_clear_when_the_engine_stops() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let run = RelayCountersGuard::new();
        assert_eq!(relay_counters(), (0, 0), "a new run starts at zero");
        note_rx_dropped();
        note_rx_dropped();
        assert_eq!(relay_counters(), (2, 0), "the panel sees drops as they happen");
        drop(run);
        assert_eq!(relay_counters(), (0, 0), "a stopped engine reports no stale drops");
    }
}
