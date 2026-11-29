//! The macOS data path: utun → netstack → (tunnel | direct | reject), scoped to
//! one /24 or taking over the whole IPv4 space and, on a machine that has one,
//! its IPv6 half.
//!
//! M0b-2 Task 5b built the scoped path: capture one /24 into a utun, terminate
//! TCP in `netstack_smoltcp`, evaluate the same three-stage pipeline the Windows
//! relay evaluates, and forward a flow through the egress policy names — its
//! tunnel (trojan) node, direct, or a refusal.
//!
//! Task 8a adds the full takeover (`SMARTVPN_SCOPE=all`): the capture covers the
//! whole IPv4 unicast space, the physical path stays reachable through exemption
//! routes, and every dial this process makes is pinned to the physical interface
//! so it cannot re-enter our own utun. [`install_takeover`] is where the order of
//! operations lives, and that order is the safety property.
//!
//! Every flow is decided by the same sequence the Windows relay runs: the
//! pipeline answers, `crate::decision::resolve_action` turns that answer into a
//! `Direct` / `Proxy(group)` / `Reject` against the live node list and the
//! installed groups, and a `Tunnel` the groups cannot serve degrades to
//! `Direct` with the shared note in the trace. Nothing on this path has a rule
//! of its own about nodes, groups or degradation — only the transports differ
//! (a trojan dial here, the Windows node dial there).
//!
//! What can still end a flow is the transport: every node of the group's dial
//! order may refuse or time out, and then the flow ends with a closed connection
//! and a counted failure. That is a dial outcome, not a routing decision.
//!
//! The scoped direct leg keeps its honest limit: a destination inside the
//! captured prefix would leave through our own utun, so TEST-NET-3 uses the
//! scoped test's stand-in host and every other in-prefix destination is refused
//! rather than looped. On the takeover path there is nothing left outside the
//! capture, so the pin — not a refusal — is what keeps a direct dial out of our
//! own stack.
//!
//! IPv6 is taken over by the same takeover, on the machine's own terms: the v6
//! capture ([`CAPTURE6`]) goes in only when the machine has an IPv6 default route
//! on the egress interface, because that router is also what the v6 exemptions
//! stand on — and that stays true across a network change: a rebind onto a network
//! with an IPv6 default route moves the whole IPv6 half to it, one without such a
//! route takes the whole half back out, so the capture and the routes under it
//! never disagree about which family exists.
//! With it, `fe80::/10` and `ff00::/8` are pinned to the physical
//! interface before the capture, every v6 node and resolver address gets a
//! `/128` through the v6 router, and an accepted v6 flow goes through the same
//! policy, the same tunnel leg (whose trojan header carries the v6 destination)
//! and the same pin — `IPV6_BOUND_IF`. Without such a route the machine is
//! IPv4-only as far as this build is concerned, and v6 traffic keeps leaving the
//! way it came in.
//!
//! Everything privileged happens here and nowhere else: a utun and a route both
//! need root, so a run without it fails with one sentence rather than half a
//! data path.

use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::StackBuilder;
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use tokio::io::AsyncReadExt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;
use sv_os_mac::tun::{family_of, ifconfig_args6, Utun, HEADER_LEN};

use crate::tun::TunDevice;

/// Capacity of the utun → netstack hand-off, in packets. The same bound the
/// Windows relay uses: a full queue drops the frame and counts it, so
/// backpressure costs packets instead of memory.
const RX_QUEUE_CAPACITY: usize = 2048;

/// Accepted flows that may hold a netstack socket pair at once. The same cap
/// the Windows relay applies; on macOS the accept loop is the only admission
/// gate, so this semaphore is it.
const MAX_CONCURRENT_FLOWS: usize = 512;

/// Forwarder progress, bumped whenever this engine starts a slow step or
/// finishes a teardown one. The Windows relay owns the counter the CLI's
/// watchdog reads; that module is Windows-only (and frozen for this port), so
/// the macOS engine keeps its own heartbeat here until the counter is lifted
/// into `lib.rs` and both engines bump one static.
static PROGRESS: AtomicU64 = AtomicU64::new(0);

fn note_progress() {
    PROGRESS.fetch_add(1, Ordering::Relaxed);
}

/// Heartbeat value, for a macOS watchdog that will read the same movement rule
/// the Windows one does.
pub fn progress() -> u64 {
    PROGRESS.load(Ordering::Relaxed)
}

/// The one answer for a run with no scope at all. Both values that work are
/// named, because "unsupported" alone leaves the user with no next step.
pub const NO_SCOPE: &str =
    "no SMARTVPN_SCOPE: set SMARTVPN_SCOPE=all for a full IPv4 takeover, or SMARTVPN_SCOPE=203.0.113.0/24 for one /24";

/// Prefix length a scoped run captures.
const PREFIX_LEN: u8 = 24;

/// The utun's own address in takeover mode. RFC 2544's benchmarking range: no
/// host on the internet uses it as a source and no client dials it, so the
/// address cannot collide with a captured destination.
const TAKEOVER_LOCAL: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

/// The IPv4 space a takeover routes into the utun.
///
/// This is the half-default pair the Windows relay installs — `0.0.0.0/1` plus
/// `128.0.0.0/1` — with the lower half spelled as the seven prefixes that cover
/// everything except `0.0.0.0/8`. macOS forces the shape: a socket pinned with
/// `IP_BOUND_IF` has no route of its own in the interface's scope, so the kernel
/// falls back to looking its default route up by the all-zero key, and a route
/// whose *destination* is the all-zero address is what that lookup finds instead
/// of the physical default. The interface then does not match the pinned socket
/// and every pinned dial fails with `EADDRNOTAVAIL`, for destinations in both
/// halves. Measured on macOS 15: the literal pair breaks the pin, this set does
/// not. `0.0.0.0/8` is "this network" (RFC 1122), never a destination, so
/// nothing a client can reach is left direct. The machine's own default route is
/// still never touched, and teardown is a plain delete of these eight.
const CAPTURE: [(Ipv4Addr, u8); 8] = [
    (Ipv4Addr::new(1, 0, 0, 0), 8),
    (Ipv4Addr::new(2, 0, 0, 0), 7),
    (Ipv4Addr::new(4, 0, 0, 0), 6),
    (Ipv4Addr::new(8, 0, 0, 0), 5),
    (Ipv4Addr::new(16, 0, 0, 0), 4),
    (Ipv4Addr::new(32, 0, 0, 0), 3),
    (Ipv4Addr::new(64, 0, 0, 0), 2),
    (Ipv4Addr::new(128, 0, 0, 0), 1),
];

/// The utun's own IPv6 address in takeover mode: a unique-local address
/// (`RFC 4193`) spelling the same benchmark range as [`TAKEOVER_LOCAL`], so a
/// captured v6 source address cannot be one a client is dialling and the two
/// families' sources read the same in `netstat`.
const TAKEOVER_LOCAL6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0, 1);

/// The IPv6 space a takeover routes into the utun.
///
/// The same shape as [`CAPTURE`], one octet wider: the eight prefixes that cover
/// everything except `::/8`, and the NAT64 well-known prefix named on its own.
/// The literal half-default pair (`::/1` plus
/// `8000::/1`) is what a Windows relay installs, and macOS punishes the all-zero
/// half for a *pinned* socket exactly as it punishes `0.0.0.0/1`: a socket bound
/// with `IPV6_BOUND_IF` has no route of its own in the interface's scope and
/// falls back to looking its default route up by the all-zero key, and a capture
/// route whose destination *is* that key wins, so the interface no longer matches
/// and every pinned dial fails. Measured on macOS 15: with `::/1` installed a
/// dial bound to `en0` answers `EHOSTUNREACH` for a public v6 address that
/// connects a second later once the set is split the way it is here.
///
/// `route -n add -inet6 -net 1::/8` is not an option for the low end either: the
/// kernel masks an all-zero-leading destination and stores it under a key the
/// table prints as `::/8` — the same broken-pin shape, with the address bits
/// thrown away. What the wide rows leave uncaptured is, apart from the one block
/// below, exactly the space no one dials: the unspecified address, loopback, and
/// the IPv4-mapped block `::ffff:0:0/96`.
///
/// The block *inside* that hole that a client really does dial is the NAT64
/// well-known prefix `64:ff9b::/96` (`RFC 6052`): its first group is `0064`, so a
/// DNS64 answer — what an IPv6-only link hands out for a name with no AAAA —
/// starts with a zero byte, and none of the eight wide rows reaches it. It gets a
/// row of its own, whose key is non-zero (`0064:ff9b::…`), so the kernel stores it
/// exactly as sent and it cannot become the all-zero shape that breaks the pin.
const CAPTURE6: [(Ipv6Addr, u8); 9] = [
    (Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 8),
    (Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0x0400, 0, 0, 0, 0, 0, 0, 0), 6),
    (Ipv6Addr::new(0x0800, 0, 0, 0, 0, 0, 0, 0), 5),
    (Ipv6Addr::new(0x1000, 0, 0, 0, 0, 0, 0, 0), 4),
    (Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3),
    (Ipv6Addr::new(0x4000, 0, 0, 0, 0, 0, 0, 0), 2),
    (Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1),
    (Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
];

/// `fe80::/10`: link-local. The IPv6 default route's gateway is one of these, and
/// so is every neighbour-discovery exchange this machine has — including the one
/// that resolves the router a v6 exemption dials through. It is installed on the
/// physical interface *before* the capture, and a takeover that cannot install it
/// refuses to capture IPv6 at all.
const LINK_LOCAL6: Ipv6Addr =
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0);
const LINK_LOCAL6_LEN: u8 = 10;

/// `ff00::/8`: IPv6 multicast. Without this the capture swallows it — measured:
/// with the v6 capture installed, `route -n get -inet6 ff02::1` answered our own
/// utun, which is a machine that has stopped talking to its own network.
const MULTICAST6: Ipv6Addr = Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0);
const MULTICAST6_LEN: u8 = 8;

/// How many addresses one node name may contribute to the exemption list. A
/// name that resolves to a dozen records is a CDN, and exempting all of them is
/// a table entry per flow that never gets dialled; the first few cover the dial
/// order the relay uses.
const MAX_NODE_ADDRS: usize = 4;

/// How many nodes one refresh resolves. A subscription is bounded (the selector
/// reads the same list), and a refresh runs on the CLI thread that is about to
/// publish the list: an unbounded DNS pass there would stall the publish.
const MAX_REFRESH_NODES: usize = 64;

/// How long the start's sweep of a dead run's routes may take, before the run
/// installs anything of its own. Every delete is one route-socket round trip.
const STARTUP_SWEEP_BUDGET: Duration = Duration::from_secs(5);

/// How long the takeover waits before it re-reads the machine's own route shape.
/// A Wi-Fi or Ethernet switch is caught in one tick, and the three reads a tick
/// costs (one `netstat`, one `getifaddrs`, one `scutil --dns`) are nothing next
/// to the flows the capture is carrying.
const NET_WATCH_INTERVAL: Duration = Duration::from_secs(2);

/// How long a rebind waits for the node names to resolve. The lookup leaves
/// through the new network's resolver, which its `/32`s only just made reachable;
/// a resolver that is not answering must not park the tick, because the takeover's
/// teardown waits on this thread.
const NODE_RESOLVE_BUDGET: Duration = Duration::from_secs(3);

/// How long a direct dial may take. The same budget the Windows direct leg uses
/// (`SMARTVPN_DIRECT_DIAL_MS` defaults to 4 s); the env knob is not read here
/// because the scoped path has one fixed budget and no caller tunes it.
const DIRECT_DIAL_BUDGET: Duration = Duration::from_secs(4);

/// How long the node leg may spend reaching TLS-ready and handing the trojan
/// header over. The Windows node dial's own default (`SMARTVPN_DIAL_MS`) is the
/// same 4 s: a black-holed node must not hold the client's connection open.
const TUNNEL_DIAL_BUDGET: Duration = Duration::from_secs(4);

/// netstack's TCP window per direction. An ordinary broadband BDP: the crate
/// default is ~320 KiB per direction *per socket*, and a socket is allocated
/// when netstack answers a SYN, before any flow task exists.
const TCP_WINDOW: u32 = 64 * 1024;

/// Distinct error lines the report keeps. The relay's own log is unbounded in
/// time, not in memory: past the cap only the counter moves.
const MAX_ERRORS: usize = 20;

/// Writes to a non-blocking utun that reports `EWOULDBLOCK` this many times are a
/// dead device, not backpressure: the socket buffer is drained by the kernel.
const WRITE_ATTEMPTS: u32 = 8;

/// How long a refused flow waits for the client's first byte before it is
/// closed anyway. The byte is not read for its content: see
/// [`close_without_answer`].
const CLOSE_SETTLE: Duration = Duration::from_millis(250);

/// One `A.B.C.D/24` capture scope. The fields are private because "a /24 with
/// host bits set" must not be constructible: the route and the utun address are
/// derived from them, and a second, looser copy of that rule is how the two
/// drift apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopedPrefix {
    addr: Ipv4Addr,
    len: u8,
}

impl ScopedPrefix {
    /// The address the utun carries. A /24's first host is the network + 1; the
    /// address is only a source for captured packets, the route carries the
    /// scope, so it must not collide with a destination the client dials.
    pub fn first_host(self) -> Ipv4Addr {
        let o = self.addr.octets();
        Ipv4Addr::new(o[0], o[1], o[2], o[3] + 1)
    }
}

impl std::fmt::Display for ScopedPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// What `SMARTVPN_SCOPE` asks this run to capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capture {
    /// One IPv4 prefix: the scoped path, which leaves the default route alone.
    Prefix(ScopedPrefix),
    /// Every IPv4 destination: the takeover.
    All,
}

impl std::fmt::Display for Capture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Capture::Prefix(scope) => write!(f, "{scope}"),
            Capture::All => write!(f, "all IPv4 destinations"),
        }
    }
}

/// Parses `SMARTVPN_SCOPE`'s value: `all` for the takeover, a unicast `/24`
/// network address for the scoped path, and nothing else. An unset or empty
/// value is refused with [`NO_SCOPE`] instead of guessed at: a run that captures
/// the wrong space is worse than one that names the values that work.
pub fn capture(raw: &str) -> Result<Capture, String> {
    if raw.is_empty() {
        return Err(NO_SCOPE.to_string());
    }
    if raw.eq_ignore_ascii_case("all") {
        return Ok(Capture::All);
    }
    scoped_prefix(raw).map(Capture::Prefix)
}

/// The capture `SMARTVPN_SCOPE` names. `run` and the CLI's dispatch both read it
/// through here, so "may this process capture, and what?" has one answer.
pub fn env_capture() -> Result<Capture, String> {
    capture(&std::env::var("SMARTVPN_SCOPE").unwrap_or_default())
}

/// One `/24` capture scope.
fn scoped_prefix(raw: &str) -> Result<ScopedPrefix, String> {
    let malformed = || {
        format!("SMARTVPN_SCOPE={raw} is not an IPv4 prefix; expected 203.0.113.0/24 or all")
    };
    let (addr, len) = raw.split_once('/').ok_or_else(malformed)?;
    let len: u8 = len.parse().map_err(|_| malformed())?;
    if len != PREFIX_LEN {
        return Err(format!(
            "SMARTVPN_SCOPE={raw}: a scoped run captures one /{PREFIX_LEN}; use all for the whole IPv4 space, or 203.0.113.0/{PREFIX_LEN}"
        ));
    }
    let addr: Ipv4Addr = addr.parse().map_err(|_| malformed())?;
    let octets = addr.octets();
    if octets[3] != 0 {
        return Err(format!(
            "SMARTVPN_SCOPE={raw}: host bits are set; the network address is {}.{}.{}.0/{PREFIX_LEN}",
            octets[0], octets[1], octets[2]
        ));
    }
    // 240/4 is reserved and 224/4 is multicast: a route for either would either
    // never carry a packet or hijack every local multicast sender.
    if addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() || octets[0] >= 240 {
        return Err(format!(
            "SMARTVPN_SCOPE={raw} is not a unicast IPv4 network; capture needs a real destination range"
        ));
    }
    Ok(ScopedPrefix { addr, len })
}

/// What one run needs from its caller.
#[derive(Debug, Clone, Copy, Default)]
pub struct MacRelayArgs {
    /// Wall-clock bound. `0` runs until `sv_net::stop_requested()`, which is what
    /// the engine wants; a bounded run exists for the `--seconds` callers.
    pub seconds: u64,
}

/// One run, in the counters a human can act on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacRelayReport {
    /// Frames read from the utun.
    pub captured: u64,
    /// TCP streams netstack accepted.
    pub accepted: u64,
    /// Streams this build did not carry before a leg: policy refused them, the
    /// flow cap was reached, or the direct dial had no safe route (the in-prefix
    /// guard below). A tunnel decision has its own two counters.
    pub rejected: u64,
    /// Streams whose direct dial completed. The copy then runs for as long as
    /// both sides stay open, so this is "carried", not "finished". A tunnel the
    /// groups could not serve is counted here too: `resolve_action` turned it
    /// into a direct flow before any leg ran.
    pub direct: u64,
    /// Streams a tunnel decision carried through its node. Like `direct`, this
    /// is "carried", not "finished".
    pub tunnel_ok: u64,
    /// Node dials a tunnel flow did not get through: a TLS + trojan header dial
    /// that failed or timed out. One per attempt, so a flow whose first node was
    /// dead and whose second carried is both this and `tunnel_ok`. Never folded
    /// into `direct`: a failed tunnel is not a working flow. A group with no
    /// usable node never reaches this counter — that is a policy answer, not a
    /// failed dial, and the flow goes direct.
    pub tunnel_failed: u64,
    /// Distinct failures, capped at [`MAX_ERRORS`]. A tunnel flow that carried
    /// nothing records the reason it could not, named by the node and its dial
    /// error. An empty group is not one of these: the engine is healthy, and
    /// the degradation is a log line instead.
    pub errors: Vec<String>,
}

impl MacRelayReport {
    /// One line per counted category, plus one per distinct error.
    pub fn summary(&self) -> Vec<String> {
        let mut lines = vec![
            format!("relay-mac: captured {} packet(s)", self.captured),
            format!("relay-mac: accepted {} flow(s)", self.accepted),
            format!("relay-mac: direct {} flow(s)", self.direct),
            format!("relay-mac: tunnel_ok {} flow(s)", self.tunnel_ok),
            format!("relay-mac: tunnel_failed {} flow(s)", self.tunnel_failed),
            format!("relay-mac: rejected {} flow(s)", self.rejected),
            format!("relay-mac: {} error(s)", self.errors.len()),
        ];
        lines.extend(self.errors.iter().map(|e| format!("relay-mac: error: {e}")));
        lines
    }
}

/// The counters one run and its flow tasks share.
#[derive(Default)]
struct Shared {
    captured: AtomicU64,
    accepted: AtomicU64,
    rejected: AtomicU64,
    direct: AtomicU64,
    tunnel_ok: AtomicU64,
    tunnel_failed: AtomicU64,
    errors: Mutex<Errors>,
}

#[derive(Default)]
struct Errors {
    entries: Vec<String>,
    dropped: u64,
}

impl Shared {
    /// Books a flow the direct leg carried.
    ///
    /// One call site, so a flow the policy sent direct and a flow whose tunnel
    /// degraded to direct are the same row: the direct counter, never
    /// `tunnel_failed`, and never an entry in the error list. The engine was
    /// healthy — the policy's group was empty.
    fn carried_direct(&self) {
        self.direct.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a distinct failure. Repeats are folded away (a thousand refused
    /// tunnel flows are one fact), and past the cap only the counter moves.
    fn note_error(&self, message: impl Into<String>) {
        let message = message.into();
        let mut log = self.errors.lock().unwrap_or_else(|e| e.into_inner());
        if log.entries.iter().any(|seen| *seen == message) {
            return;
        }
        if log.entries.len() >= MAX_ERRORS {
            log.dropped += 1;
            return;
        }
        log.entries.push(message);
    }

    fn report(&self) -> MacRelayReport {
        let (mut errors, dropped) = {
            // One lock for both halves: a report that counted the overflow of a
            // list it did not read would be describing two different moments.
            let log = self.errors.lock().unwrap_or_else(|e| e.into_inner());
            (log.entries.clone(), log.dropped)
        };
        if dropped > 0 {
            errors.push(format!("… {dropped} more distinct error(s) not shown"));
        }
        let rx_dropped = crate::relay_counters().0 as u64;
        if rx_dropped > 0 {
            errors.push(format!(
                "{rx_dropped} captured frame(s) dropped: netstack could not keep up"
            ));
        }
        MacRelayReport {
            captured: self.captured.load(Ordering::Relaxed),
            accepted: self.accepted.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            direct: self.direct.load(Ordering::Relaxed),
            tunnel_ok: self.tunnel_ok.load(Ordering::Relaxed),
            tunnel_failed: self.tunnel_failed.load(Ordering::Relaxed),
            errors,
        }
    }
}

/// One route this run installed, in the identity the delete needs.
///
/// `dst` carries its own family, so the capture's IPv4 prefixes, a v4 `/32`
/// exemption, `fe80::/10` and a v6 `/128` exemption are all one type; the seam
/// picks the message shape from the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Installed {
    dst: IpAddr,
    len: u8,
    ifindex: u32,
    /// `Some` for a host route through that router, `None` for a route on the
    /// interface itself.
    gateway: Option<IpAddr>,
}

impl std::fmt::Display for Installed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.dst, self.len)?;
        match self.gateway {
            Some(gateway) => write!(f, " via {gateway}"),
            None => write!(f, " on ifindex {}", self.ifindex),
        }
    }
}

/// Deletes every route the run installed, however the run ends: the tail, an
/// early return after the routes went in, or a panic on the way out.
#[derive(Default)]
struct RouteGuard {
    /// The capture routes, oldest first, so the teardown undoes the install in
    /// the reverse order: the capture goes before the exemptions that keep the
    /// way out open. The takeover's *exemption* routes are not here: they
    /// belong to the [`GENERATION`] the network watcher owns, because a rebind
    /// replaces them in the middle of a run and the guard would otherwise
    /// delete a set of routes it no longer describes. Neither are the *IPv6
    /// capture* rows: [`V6Capture`] owns those, because a rebind ends them or
    /// restores them on the new network's terms.
    installed: Vec<Installed>,
}

impl RouteGuard {
    /// Installs a route this run must own. No pre-check: a route another
    /// interface already holds fails the kernel postcondition instead of being
    /// mistaken for ours, which is exactly what a capture route needs.
    fn take(&mut self, route: Installed) -> io::Result<()> {
        self.add(route)?;
        self.installed.push(route);
        Ok(())
    }

    fn add(&self, route: Installed) -> io::Result<()> {
        add_route(route)
    }

    /// Deletes everything, newest first, and returns one message per failure. A
    /// failure never stops the rest: a capture route left behind is worse than a
    /// short error list.
    fn delete(&mut self) -> Vec<String> {
        delete_routes(self.installed.drain(..).rev().collect())
    }
}

/// Deletes a set of this run's routes, newest first, with one message per
/// failure. Every way the takeover stops owning routes goes through here — the
/// guard, the generation a rebind replaced, the `/32`s a refresh installed — so
/// a route can only be left behind by a kernel that already took it.
fn delete_routes(routes: Vec<Installed>) -> Vec<String> {
    let mut failures = Vec::new();
    for route in routes.into_iter().rev() {
        match remove_route(route) {
            Ok(()) => eprintln!("relay-mac: route {route} deleted"),
            // The interface took its routes with it, so the kernel has already
            // done this work: a run that lost its utun, or an exemption whose
            // Wi-Fi went away, still ends with a clean table instead of a "No
            // such device" that reads as a failure.
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENXIO) | Some(libc::ENODEV)) => {
                forget_route(route);
            }
            Err(e) => failures.push(format!("route delete {route} failed: {e}")),
        }
        // Deleting a route is teardown progress: the engine's watchdog waits
        // for movement, and this is the step that must not look like a hang.
        note_progress();
    }
    failures
}

fn delete_route(route: Installed) -> io::Result<()> {
    match route.gateway {
        Some(gateway) => crate::os::del_host_route(route.dst, gateway, route.ifindex),
        None => crate::os::del_route(route.dst, route.len, route.ifindex),
    }
}

/// Installs one route and records it in the machine journal, so the start after
/// a `kill -9` can delete exactly what this run owned. A journal that cannot be
/// written is a warning, never a failed install: the route is in the table and
/// this run's own guard still deletes it.
fn add_route(route: Installed) -> io::Result<()> {
    match route.gateway {
        Some(gateway) => {
            crate::os::add_host_route(route.dst, gateway, route.ifindex)
        }
        None => crate::os::add_route(route.dst, route.len, route.ifindex),
    }?;
    if let Some(entry) = journal_entry(route) {
        crate::route_journal::record(&entry);
    }
    Ok(())
}

/// [`add_route`] unless the table already carries the route, and whether this
/// call installed it. The pre-check is what keeps a route this run *found* (the
/// LAN subnet, the router's own host route) out of the teardown.
fn install_route(route: Installed) -> io::Result<bool> {
    if crate::os::route_exists(route.dst, route.len, route.ifindex)? {
        return Ok(false);
    }
    add_route(route)?;
    Ok(true)
}

/// Deletes one route of this run's and forgets it in the journal once it is
/// really gone. The entry is read *before* the delete: a route on a device that
/// is already gone cannot be named afterwards.
fn remove_route(route: Installed) -> io::Result<()> {
    let entry = journal_entry(route);
    delete_route(route)?;
    if let Some(entry) = entry {
        crate::route_journal::forget(&entry);
    }
    Ok(())
}

/// The journal entry a later start needs to delete `route`, or `None` when the
/// device it sits on can no longer be named: a route with no device and no
/// router is one no sweep could address, and one the kernel takes with its
/// device anyway.
fn journal_entry(route: Installed) -> Option<crate::route_journal::Entry> {
    let dev = sv_os_mac::route::name_of(route.ifindex).unwrap_or_default();
    if dev.is_empty() && route.gateway.is_none() {
        return None;
    }
    Some(crate::route_journal::Entry {
        dst: route.dst,
        len: route.len,
        dev,
        gateway: route.gateway,
    })
}

fn forget_route(route: Installed) {
    if let Some(entry) = journal_entry(route) {
        crate::route_journal::forget(&entry);
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        // The watcher goes first: a tick that installs a new generation after
        // the sweep started would put routes back behind a teardown that had
        // already passed them.
        stop_net_watch();
        if !self.installed.is_empty() {
            // Nothing is left to report a failure to: the run is already over.
            let _ = self.delete();
        }
        // The IPv6 capture rows are the run's too, and a rebind may have moved them
        // since the guard last saw them: whoever ends the capture ends them, and
        // with them the claim that IPv6 is carried.
        for failure in remove_v6_capture("未接管") {
            eprintln!("relay-mac: {failure}");
        }
        // And the run's claim about its utun ends with the run: the next takeover in
        // this process opens a different utun, which may well carry the same index back
        // from the kernel and has no IPv6 address on it.
        end_v6_run();
        // The physical path the capture stands on. A rebind may have replaced
        // this generation a dozen times; whichever one is current ends here,
        // after the capture that made it necessary is gone.
        for failure in close_generation() {
            eprintln!("relay-mac: {failure}");
        }
        // A refresh's `/32`s were installed after the capture went in and are
        // not in `installed`; this is the one place that runs on *every* way
        // out, including the `?` paths that never reach the run's tail.
        for failure in close_exempts() {
            eprintln!("relay-mac: {failure}");
        }
        // One owner for "may this machine be reported as captured": the guard
        // that ends the capture also ends the claim, whatever returned first.
        crate::mark_takeover(false);
        // The same owner ends the IPv6 claim: whatever the run returned, a
        // capture that is gone must not leave a panel saying IPv6 is carried.
        crate::set_v6_status(false, "未接管");
    }
}

/// Where a later exemption `/32` goes: the physical router and interface the
/// takeover installed its own exemptions through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExemptTarget {
    gateway: Ipv4Addr,
    ifindex: u32,
    /// The egress interface's own subnet. A destination inside it is carried by
    /// the link route, which is more specific than the capture, so it needs no
    /// `/32`.
    subnet: Option<(Ipv4Addr, u8)>,
    /// The egress interface's IPv6 default router — always a link-local address
    /// on a real LAN — or `None` when the machine has no IPv6 default route.
    ///
    /// This one field decides the whole IPv6 half of the takeover: with a router,
    /// the v6 capture goes in and a v6 address needs a `/128` through it; without
    /// one, nothing captures IPv6, so no v6 address needs an exemption and none
    /// can be installed (a link-local next hop is not addressable without the
    /// router this field would hold).
    v6_gateway: Option<Ipv6Addr>,
}

/// The width a host exemption has in this address's family.
fn host_len(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

/// The router an exemption for `addr` goes through, in `addr`'s own family: the
/// IPv4 router for a v4 address, the IPv6 default route's router for a v6 one.
/// `None` means this generation has no way to exempt that address — an IPv6
/// address on a machine whose IPv6 default route is gone. Whether that is
/// harmless is a separate question, and it is `covered_outside` that answers it:
/// harmless while this run captures no IPv6, fatal while it does.
fn host_gateway(target: &ExemptTarget, addr: IpAddr) -> Option<IpAddr> {
    match addr {
        IpAddr::V4(_) => Some(IpAddr::V4(target.gateway)),
        IpAddr::V6(_) => target.v6_gateway.map(IpAddr::V6),
    }
}

/// Whether the kernel already routes `addr` past the capture without help from
/// this run: loopback, a link-local or multicast IPv6 address (each keeps its own
/// more-specific route, and a router cannot forward either anyway), the IPv4
/// link-local range, and the egress interface's own subnet. For IPv6, also "this
/// generation has no IPv6 router *and* this run installed no IPv6 capture" — the
/// two are not the same fact.
///
/// The v6 capture rows belong to the run, not to a generation: they are the run's
/// [`V6Capture`], and a swap either moves the whole IPv6 half onto the new network
/// or takes it off. The window between the two answers is real, though: a swap has
/// taken this network's v6 router away before the rows that capture every v6
/// destination came out, and an address with no v6 router to exempt it through
/// while the capture still carries it is a loop, not a free pass.
fn covered_outside(target: &ExemptTarget, addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(addr) => {
            addr.is_loopback() || addr.is_link_local() || inside(target.subnet, addr)
        }
        IpAddr::V6(addr) => {
            (!crate::v6_status().0 && target.v6_gateway.is_none()) || is_v6_unroutable(addr)
        }
    }
}

/// An IPv6 address no router forwards: loopback, `fe80::/10` and `ff00::/8`. Each
/// is carried by a kernel route more specific than any capture prefix, and routing
/// one *through* a gateway is something the protocol forbids, so a `/128` for it
/// would be worse than nothing.
fn is_v6_unroutable(addr: Ipv6Addr) -> bool {
    addr.is_loopback() || addr.is_multicast() || is_link_local_v6(addr)
}

/// `fe80::/10`: the top ten bits. `Ipv6Addr::is_unicast_link_local` is unstable,
/// and the takeover needs the prefix itself for `fe80::/10` anyway.
fn is_link_local_v6(addr: Ipv6Addr) -> bool {
    const MASK: u128 = 0xffc0 << 112;
    u128::from(addr) & MASK == 0xfe80 << 112
}

/// What a refresh added and still owns.
///
/// A rebind takes this list out of the live set for the duration of the swap: those
/// routes belong to the network being replaced, and an address stays exempt only if
/// the new generation carries a route for it. A swap that gets through hands the list
/// to the new generation; one that fails is undone by `undo_stage`, and the rebind
/// itself puts this list back.
struct LiveExempts {
    target: ExemptTarget,
    /// The `/32`s installed *after* the takeover, by the node refresh. They are
    /// not in the run's [`RouteGuard`], so this list is what teardown deletes.
    owned: Vec<Installed>,
}

/// The takeover's exemption set, live for the whole run.
///
/// It cannot be built once and frozen. A subscription refresh brings nodes after
/// the capture is up, the node dial is unpinned (the trojan exchanger owns its
/// socket), and an address the capture swallows is refused by [`captured`] — so
/// every new node needs its `/32` *and* its entry here before the first flow can
/// dial it. The set is shared with [`refresh_exempts`], which the CLI's
/// node-refresh path calls, and every flow reads the current one.
struct Exempts {
    addrs: RwLock<HashSet<IpAddr>>,
    /// `None` outside a takeover and from the moment teardown starts: a refresh
    /// that raced the teardown would install a `/32` the sweep had passed.
    live: Mutex<Option<LiveExempts>>,
}

fn exempts() -> &'static Exempts {
    static STATE: OnceLock<Exempts> = OnceLock::new();
    STATE.get_or_init(|| Exempts {
        addrs: RwLock::new(HashSet::new()),
        live: Mutex::new(None),
    })
}

/// Hands the flows and the refresh hook the set a successful takeover installed.
fn publish_exempts(exempt: &HashSet<IpAddr>, target: ExemptTarget) {
    let state = exempts();
    if let Ok(mut addrs) = state.addrs.write() {
        *addrs = exempt.clone();
    }
    *state.live.lock().unwrap_or_else(|e| e.into_inner()) = Some(LiveExempts {
        target,
        owned: Vec::new(),
    });
}

/// The addresses the capture leaves alone right now.
fn exempt_snapshot() -> HashSet<IpAddr> {
    exempts()
        .addrs
        .read()
        .map(|set| set.clone())
        .unwrap_or_default()
}

/// Ends the live set and deletes the `/32`s a refresh installed. Idempotent: the
/// second call has nothing left to do.
fn close_exempts() -> Vec<String> {
    let state = exempts();
    let Some(live) = state
        .live
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    else {
        return Vec::new();
    };
    let failures = delete_routes(live.owned);
    if let Ok(mut addrs) = state.addrs.write() {
        addrs.clear();
    }
    failures
}

/// Extends the takeover's exemption set with every address `nodes` resolves to,
/// installing the `/32` each new address needs.
///
/// The CLI calls this from its node-refresh path *before* it publishes the new
/// list, which is the order that matters: the first flow to a new node must find
/// its exemption already installed, not a refusal. Returns how many addresses
/// became exempt.
pub fn refresh_exempts(nodes: &[sv_model::Node]) -> usize {
    // Resolve outside the lock: a slow lookup must not hold up a teardown.
    let mut addresses: Vec<IpAddr> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    for node in nodes.iter().take(MAX_REFRESH_NODES) {
        let (resolved, note) = node_addresses(node);
        if let Some(note) = note {
            notes.push(note);
        }
        for addr in resolved {
            if !addresses.contains(&addr) {
                addresses.push(addr);
            }
        }
    }

    let state = exempts();
    let mut live = state.live.lock().unwrap_or_else(|e| e.into_inner());
    let Some(live) = live.as_mut() else {
        // No takeover is up: the scoped path needs none of this, and a request
        // that arrives after teardown must not put a route back.
        return 0;
    };
    let LiveExempts { target, owned } = live;
    // A route this set installed while the machine stood on another network moves onto
    // the router it believes in now. The address is already exempt, so the loop below
    // would leave that stale gateway in the table for good.
    let (_repointed, lost, repoint_notes) = repoint_stale(owned, target);
    let mut exempt = state.addrs.write().unwrap_or_else(|e| e.into_inner());
    let mut install = |route: Installed| -> io::Result<bool> {
        let installed = install_route(route)?;
        if installed {
            owned.push(route);
        }
        Ok(installed)
    };
    let (added, install_notes) = refresh_with(*target, &mut exempt, &addresses, &mut install);
    for addr in lost {
        exempt.remove(&addr);
    }
    drop(exempt);
    for note in notes.into_iter().chain(repoint_notes).chain(install_notes) {
        eprintln!("relay-mac: refresh: {note}");
    }
    added
}

/// The addresses that became exempt, plus one note per address that could not
/// be made safe. Split from the resolver and the route syscall so the rule —
/// which addresses need a host route, and what a failed install means — is a
/// test.
fn refresh_with(
    target: ExemptTarget,
    exempt: &mut HashSet<IpAddr>,
    addresses: &[IpAddr],
    install: &mut dyn FnMut(Installed) -> io::Result<bool>,
) -> (usize, Vec<String>) {
    let mut added = 0;
    let mut notes = Vec::new();
    for addr in addresses {
        let addr = *addr;
        if exempt.contains(&addr) {
            continue;
        }
        if covered_outside(&target, addr) {
            // The kernel's own route — loopback's /8, the link-local prefix, the
            // interface's subnet, and for IPv6 the fact that this generation has
            // no IPv6 router *and* this run installed no IPv6 capture at all — is
            // more specific than every capture route, so there is nothing to
            // install.
            exempt.insert(addr);
            added += 1;
            continue;
        }
        // `host_gateway` answers `None` only for an IPv6 address with no IPv6
        // router. With the v6 capture installed that is not "covered": nothing can
        // take this address back out of the utun, so it is not exempt either, and
        // the flow path refuses it instead of dialling it into our own stack.
        let gateway = match host_gateway(&target, addr) {
            Some(gateway) => gateway,
            None => {
                notes.push(format!(
                    "exempt {addr} skipped: no router on this network; {addr} stays refused"
                ));
                continue;
            }
        };
        let route = Installed {
            dst: addr,
            len: host_len(addr),
            ifindex: target.ifindex,
            gateway: Some(gateway),
        };
        match install(route) {
            Ok(installed) => {
                if installed {
                    notes.push(format!("exempt {route} installed"));
                }
                exempt.insert(addr);
                added += 1;
            }
            // Not exempt, and the flow path will refuse this address rather than
            // dial it into our own utun. The route is the promise; without it the
            // only safe answer is "no".
            Err(e) => notes.push(format!(
                "exempt {route} failed: {e}; {addr} stays refused"
            )),
        }
    }
    (added, notes)
}

/// The space a Clash-style TUN claims for itself: the address it configures on
/// its utun and its fake-IP pool.
const FOREIGN_TUN_NET: (Ipv4Addr, u8) = (Ipv4Addr::new(198, 18, 0, 0), 15);

/// Whether another TUN client already captures this machine, and the line that
/// says which route proves it.
///
/// Two shapes on the kernel's own table are a capture: a utun carrying one of
/// the half-defaults (`0/1`, `128.0.0.0/1`), and a utun holding any of
/// `198.18.0.0/15`. The second is the address a Clash/mihomo TUN puts on
/// itself — and this build's own utun address is inside it, so a second start
/// over a live takeover is refused here instead of fighting it for the table.
pub fn foreign_tun() -> Option<String> {
    // Asked fresh every time, never memoized: the caller that decides to install
    // must see the table as it is at that moment, not what it looked like when
    // the dispatch asked.
    match std::process::Command::new("/usr/sbin/netstat")
        .args(["-rn", "-f", "inet", "-n"])
        .output()
    {
        Ok(out) => foreign_capture(&String::from_utf8_lossy(&out.stdout)),
        // Cannot read the table: claim nothing. Refusing every start because a
        // command failed is a worse failure than the conflict it looks for.
        Err(e) => {
            tracing::warn!("macOS: TUN preflight cannot read the routing table: {e}");
            None
        }
    }
}

/// [`foreign_tun`] over a table the caller already has.
fn foreign_capture(netstat: &str) -> Option<String> {
    for line in netstat.lines() {
        let mut fields = line.split_whitespace();
        let (Some(dst), Some(_gateway), Some(_flags), Some(dev)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        if !dev.starts_with("utun") || !is_capture_destination(dst) {
            continue;
        }
        return Some(format!(
            "macOS: another TUN client is already capturing ({dev} via {dst})"
        ));
    }
    None
}

/// Whether a `netstat` destination token is a capture route: a half-default, or
/// an address inside the space a foreign TUN claims.
fn is_capture_destination(dst: &str) -> bool {
    if matches!(dst, "0/1" | "0.0.0.0/1" | "128.0.0.0/1") {
        return true;
    }
    destination_address(dst)
        .is_some_and(|addr| inside_prefix(FOREIGN_TUN_NET.0, FOREIGN_TUN_NET.1, addr))
}

/// The address a `netstat` destination token names, with the shorthand column
/// expanded: macOS prints `198.18` for `198.18.0.0/15` and `192.168.3` for a
/// `/24`, so a token may name fewer than four octets.
fn destination_address(dst: &str) -> Option<Ipv4Addr> {
    let addr = dst.split('/').next()?;
    let mut octets = [0u8; 4];
    let mut seen = 0;
    for part in addr.split('.') {
        if seen == 4 {
            return None;
        }
        octets[seen] = part.parse().ok()?;
        seen += 1;
    }
    (seen > 0).then_some(Ipv4Addr::from(octets))
}

/// The route shape the takeover stands on, read exactly the way
/// [`install_takeover`] reads it: the default route, that interface's own subnet,
/// and the resolvers the machine asks.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NetSnapshot {
    /// The router the default row names. With `ifindex` this is `0.0.0.0`/`0`
    /// when the machine has no default route at all.
    gateway: Ipv4Addr,
    /// The interface that carries the default route (`if_nametoindex`).
    ifindex: u32,
    /// That interface's own IPv4 subnet, when it has one. A destination inside it
    /// is never captured: the link route is more specific than the capture.
    subnet: Option<(Ipv4Addr, u8)>,
    /// The IPv6 router that interface's default row names, when it has one. Its
    /// presence is the IPv6 half of the shape: it is the capture's permission and
    /// the exemptions' next hop at once. A network that gains or loses IPv6 with
    /// the IPv4 half unchanged is a change this watcher has to follow, or the
    /// capture and the routes under it disagree about which family exists.
    v6_gateway: Option<Ipv6Addr>,
    /// The resolvers SystemConfiguration holds, in resolver order.
    resolvers: Vec<IpAddr>,
}

impl NetSnapshot {
    /// The snapshot of a machine with no way out: no default route to read.
    fn offline() -> Self {
        NetSnapshot {
            gateway: Ipv4Addr::UNSPECIFIED,
            ifindex: 0,
            subnet: None,
            v6_gateway: None,
            resolvers: Vec::new(),
        }
    }

    fn is_offline(&self) -> bool {
        self.ifindex == 0
    }

    /// Whether two snapshots want the same routes. The resolver *order* is not
    /// part of the shape: `scutil --dns` lists the same servers under a global
    /// and a per-service section, and the exemption set is a set either way.
    fn same_shape(&self, other: &NetSnapshot) -> bool {
        self.gateway == other.gateway
            && self.ifindex == other.ifindex
            && self.subnet == other.subnet
            && self.v6_gateway == other.v6_gateway
            && self.resolvers.len() == other.resolvers.len()
            && self.resolvers.iter().all(|ip| other.resolvers.contains(ip))
    }
}

impl std::fmt::Display for NetSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_offline() {
            return write!(f, "no default route");
        }
        let resolvers: Vec<String> = self.resolvers.iter().map(|ip| ip.to_string()).collect();
        write!(
            f,
            "router {} v6 router {} ifindex {} subnet {} resolvers {}",
            self.gateway,
            match self.v6_gateway {
                Some(router) => router.to_string(),
                None => "none".to_string(),
            },
            self.ifindex,
            match self.subnet {
                Some((network, len)) => format!("{network}/{len}"),
                None => "none".to_string(),
            },
            if resolvers.is_empty() {
                "none".to_string()
            } else {
                resolvers.join("+")
            }
        )
    }
}

/// What one watcher tick decided about the machine the capture stands on.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Plan {
    /// The way out has not moved: every route stays exactly where it is.
    NoChange,
    /// A different network is carrying the machine: the new one's routes go in,
    /// the previous generation's come out.
    Rebind { old: NetSnapshot, new: NetSnapshot },
    /// No default route any more. The capture stays installed: this machine must
    /// not be left with its packets entering a utun that has no way back out, so
    /// the answer is to fail closed and keep asking.
    Offline,
}

/// The whole policy for "the machine moved", with no syscall in it.
fn plan(current: &NetSnapshot, next: &NetSnapshot) -> Plan {
    if next.is_offline() {
        return Plan::Offline;
    }
    if current.same_shape(next) {
        return Plan::NoChange;
    }
    Plan::Rebind {
        old: current.clone(),
        new: next.clone(),
    }
}

/// One network's physical-path routes, as this run holds them.
#[derive(Debug, Default, Clone)]
struct Generation {
    /// The routes this generation installed and therefore has to delete. A route
    /// the kernel already had (the router's own `/32` and the link's subnet on an
    /// ordinary LAN) is not ours and is not in here.
    owned: Vec<Installed>,
    /// The addresses the capture leaves alone while this generation is up.
    exempt: HashSet<IpAddr>,
    /// One note per route the table refused. A refused `/32` leaves its address
    /// out of `exempt`, so the flow path refuses it instead of dialling it into
    /// our own utun.
    notes: Vec<String>,
    /// Set when a *required* route — the router's own `/32`, the link's subnet —
    /// was refused: this is not a way out, and a swap that ends here has to put
    /// what it installed back out again.
    broken: Option<String>,
    /// Set when the node names were asked but did not answer inside the budget: the
    /// addresses they would have produced are not exempt and have no route, and the
    /// next tick owes them another ask even though the network did not move.
    unresolved: bool,
}

/// The generation of physical-path routes the capture stands on right now.
///
/// It lives beside the live exemption set rather than in the run's
/// [`RouteGuard`] because a network change replaces it in the middle of a run:
/// the `/32` a rebind installed at 09:00 still has to be deleted by a teardown at
/// 09:40, and the guard has no idea which generation is current any more.
static GENERATION: std::sync::LazyLock<Mutex<Generation>> =
    std::sync::LazyLock::new(|| Mutex::new(Generation::default()));

/// Installs a fresh generation and hands back the one it replaces, so the caller
/// can take the old network's routes out with the new network's already in.
fn set_generation(next: Generation) -> Generation {
    std::mem::replace(
        &mut *GENERATION.lock().unwrap_or_else(|e| e.into_inner()),
        next,
    )
}

/// Deletes the current generation's routes and leaves the slot empty. Idempotent:
/// the second call has nothing left to do.
fn close_generation() -> Vec<String> {
    let held = std::mem::take(&mut *GENERATION.lock().unwrap_or_else(|e| e.into_inner()));
    delete_routes(held.owned)
}

/// Whether any takeover route is owned right now. The root takeover test reads
/// this; no production path asks, so it is built for tests only.
#[cfg(test)]
fn generation_has_routes() -> bool {
    !GENERATION
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .owned
        .is_empty()
}

/// What the physical path needs from the routing table for one network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Need {
    /// A route to install. `required` marks the ones the path stands on: the
    /// router's own host route, the link's subnet, and — when this network has
    /// IPv6 — `fe80::/10` and `ff00::/8`.
    Route { route: Installed, required: bool },
    /// Nothing to install: loopback, link-local, multicast, the egress
    /// interface's own subnet and (while no IPv6 capture is installed) every IPv6
    /// address keep a kernel route that is already more specific than the
    /// capture.
    Covered { addr: IpAddr },
    /// Nothing can be installed *and* the address must not be claimed exempt:
    /// this family has no router on this network, while the run's IPv6 capture is
    /// still carrying it. The old route for it (from the generation that had a
    /// v6 router) goes away with the swap, and the flow path refuses the address
    /// rather than dial it into our own utun.
    Unroutable { addr: IpAddr },
}

/// The routes one network's physical path needs, in the order that keeps the way
/// out open: the router and the link first, then a host route for every node and
/// resolver.
fn needed_routes(target: &ExemptTarget, addresses: &[IpAddr]) -> Vec<Need> {
    let mut needs = physical_needs(target);
    needs.extend(host_needs(target, addresses));
    needs
}

/// The routes the way out stands on: the router's own `/32`, the link the router
/// is on, and — if this network has IPv6 at all — the two IPv6 prefixes the v6
/// capture would otherwise take back, which the v6 exemptions stand on. A rebind
/// asks for these before it asks anything about a node, because a name lookup
/// needs the new resolvers exempt to answer at all.
fn physical_needs(target: &ExemptTarget) -> Vec<Need> {
    let mut needs = vec![Need::Route {
        route: Installed {
            dst: IpAddr::V4(target.gateway),
            len: 32,
            ifindex: target.ifindex,
            gateway: None,
        },
        required: true,
    }];
    if let Some((network, len)) = target.subnet {
        needs.push(Need::Route {
            route: Installed {
                dst: IpAddr::V4(network),
                len,
                ifindex: target.ifindex,
                gateway: None,
            },
            required: true,
        });
    }
    if let Some(router) = target.v6_gateway {
        for (prefix, len) in [
            (LINK_LOCAL6, LINK_LOCAL6_LEN),
            (MULTICAST6, MULTICAST6_LEN),
        ] {
            needs.push(Need::Route {
                route: Installed {
                    dst: IpAddr::V6(prefix),
                    len,
                    ifindex: target.ifindex,
                    gateway: None,
                },
                required: true,
            });
        }
        // A link-local router is already inside `fe80::/10` above. A router that
        // is not link-local (a routed or tunnel next hop) needs its own host
        // route, exactly as the IPv4 router's `/32` does: without it, the v6
        // exemptions that dial through it have no route to it once the capture is
        // installed.
        if !is_link_local_v6(router) {
            needs.push(Need::Route {
                route: Installed {
                    dst: IpAddr::V6(router),
                    len: 128,
                    ifindex: target.ifindex,
                    gateway: None,
                },
                required: true,
            });
        }
    }
    needs
}

/// One need per address that has to be reachable outside the capture: a host route
/// through the family's own router, nothing at all where the kernel already carries
/// the address more specifically than the capture, and `Unroutable` where the family
/// has no router left to exempt it through while the capture still carries it.
fn host_needs(target: &ExemptTarget, addresses: &[IpAddr]) -> Vec<Need> {
    addresses
        .iter()
        .copied()
        .map(|addr| match (covered_outside(target, addr), host_gateway(target, addr)) {
            (true, _) => Need::Covered { addr },
            (false, Some(gateway)) => Need::Route {
                route: Installed {
                    dst: addr,
                    len: host_len(addr),
                    ifindex: target.ifindex,
                    gateway: Some(gateway),
                },
                required: false,
            },
            (false, None) => Need::Unroutable { addr },
        })
        .collect()
}

/// Installs one generation's needs. `install` is the route seam (journal
/// included) and `log` the per-route line, which is what makes the takeover's
/// first install and a watcher's rebind ask the kernel for exactly the same
/// table.
fn install_routes(
    target: &ExemptTarget,
    needs: &[Need],
    install: &mut dyn FnMut(Installed) -> io::Result<bool>,
    log: &dyn Fn(&Installed, bool),
) -> Generation {
    let mut fresh = Generation::default();
    // The routers are exempt whatever the table says about reaching them.
    fresh.exempt.insert(IpAddr::V4(target.gateway));
    if let Some(router) = target.v6_gateway {
        fresh.exempt.insert(IpAddr::V6(router));
    }
    for need in needs {
        match *need {
            Need::Covered { addr } => {
                fresh.exempt.insert(addr);
            }
            Need::Unroutable { addr } => {
                // Deliberately *not* exempt: the capture still carries this
                // address and nothing takes it back out, so the only honest
                // answer is a note and a flow the path refuses.
                fresh
                    .notes
                    .push(format!("{addr} has no router on this network"));
            }
            Need::Route { route, required } => match install(route) {
                Ok(installed) => {
                    if installed {
                        fresh.owned.push(route);
                    }
                    log(&route, installed);
                    fresh.exempt.insert(route.dst);
                }
                Err(e) => {
                    let why = format!("{route} failed: {e}");
                    fresh.notes.push(why.clone());
                    if required && fresh.broken.is_none() {
                        fresh.broken = Some(why);
                    }
                }
            },
        }
    }
    fresh
}

/// Which kind of physical-path route this is, for the log line: the router's own
/// host route, the link's subnet, one of the IPv6 prefixes the IPv6 capture would
/// otherwise swallow, or a host exemption through the router.
fn route_tag(target: &ExemptTarget, route: &Installed) -> &'static str {
    match route.gateway {
        Some(_) => "exempt",
        None if route.dst == IpAddr::V4(target.gateway) => "router",
        None if Some(route.dst) == target.v6_gateway.map(IpAddr::V6)
            || matches!(route.dst, IpAddr::V6(addr)
                if addr == LINK_LOCAL6 || addr == MULTICAST6) =>
        {
            "v6 path"
        }
        None => "subnet",
    }
}

/// What a successful takeover hands the run.
#[derive(Debug)]
struct Takeover {
    /// The addresses the capture leaves alone.
    exempt: HashSet<IpAddr>,
    /// The index a pinned dial must leave by.
    egress: u32,
    /// Where a later exemption's host route goes.
    target: ExemptTarget,
    /// The shape those routes were built on: the watcher's starting point.
    applied: NetSnapshot,
    /// Whether the IPv6 capture went in with the IPv4 one, which is what makes an
    /// IPv6 destination a looping one for the flow path's guard. The guard reads
    /// the same answer off the process-global claim (`v6_status`), so only the
    /// root test reads this field.
    #[allow(dead_code)]
    v6: bool,
}

/// Installs every route the takeover needs, in the order that keeps the machine
/// usable at every step, and returns the addresses left exempt, the egress index
/// a pinned dial must use, the target a later refresh installs through and the
/// shape the watcher starts comparing against.
///
/// The order is the safety property. Everything that has to reach the physical
/// world — the router, the link's own subnet, the node this process dials, the
/// resolvers the machine asks — gets its route *first*, while nothing is
/// captured yet. The capture goes in last, so there is never a moment where a
/// packet enters a utun with no way back out. A failure at any step is the
/// caller's cue to delete what was installed: a half-taken-over machine is the
/// one outcome this design refuses to leave behind.
fn install_takeover(guard: &mut RouteGuard, tun: &Utun) -> Result<Takeover, String> {
    let tun_index = tun
        .ifindex()
        .map_err(|e| format!("if_nametoindex({}): {e}", tun.name()))?;
    let route = crate::os::default_route()
        .map_err(|e| format!("the takeover needs the machine's default route: {e}"))?;
    let subnet = crate::os::interface_subnet(route.index)
        .map_err(|e| format!("read the subnet of {}: {e}", route.dev))?;
    let resolvers = crate::os::resolvers()
        .map_err(|e| format!("the takeover needs the machine's resolvers: {e}"))?;
    // The IPv6 half stands or falls on one row: the egress interface's own IPv6
    // default route. Its router is where every v6 exemption goes, so a machine
    // that has no such row gets no v6 capture either — and keeps the IPv6 it had,
    // which is the behaviour this build shipped before. A failed read is treated
    // the same way, and said: guessing a v6 router is how a machine ends up with
    // an exemption route that goes nowhere.
    let v6 = match crate::os::default_v6_route(route.index) {
        Ok(v6) => v6,
        Err(e) => {
            eprintln!(
                "relay-mac: takeover: read {dev}'s IPv6 default route: {e}; IPv6 stays as it is",
                dev = route.dev
            );
            None
        }
    };
    let v6_gateway = v6.map(|v6| v6.gateway);
    let applied = NetSnapshot {
        gateway: route.gateway,
        ifindex: route.index,
        subnet,
        v6_gateway,
        resolvers: resolvers.clone(),
    };
    let target = ExemptTarget {
        gateway: route.gateway,
        ifindex: route.index,
        subnet,
        v6_gateway,
    };
    eprintln!(
        "relay-mac: takeover: egress {} (ifindex {}), router {}, v6 router {}, subnet {}",
        route.dev,
        route.index,
        route.gateway,
        match v6_gateway {
            Some(router) => router.to_string(),
            None => "none".to_string(),
        },
        match subnet {
            Some((network, len)) => format!("{network}/{len}"),
            None => "none".to_string(),
        }
    );

    // The node this process dials and the resolvers the machine asks. Names are
    // resolved here, before anything is captured: a lookup issued after the
    // capture went in would be handed to our own utun, which has no session yet
    // and would simply hang.
    let (addresses, notes) = exemption_addresses_with(&resolvers);
    for note in notes {
        eprintln!("relay-mac: takeover: {note}");
    }
    for addr in addresses.iter().filter(|addr| addr.is_loopback()) {
        // Loopback is never captured — its own /8 route is more specific — and a
        // route through the router would break it.
        eprintln!("relay-mac: takeover: exempt {addr} left local (loopback)");
    }

    // The router itself and the link's own subnet (and, on a machine with IPv6,
    // `fe80::/10` and `ff00::/8`), then a host route per address. Those are more
    // specific than any capture route, so on an ordinary LAN this only confirms
    // what the machine already has; a point-to-point link has neither, and then
    // these are what the exemptions below stand on.
    let fresh = install_routes(
        &target,
        &needed_routes(&target, &addresses),
        &mut |route| install_route(route),
        &|route, installed| log_route("takeover", route_tag(&target, route), route, installed),
    );
    // Every route is owned the moment it went in, including the ones this call
    // is about to refuse the takeover for: the guard's teardown deletes the
    // capture, and the generation holds the physical path.
    if let Some(why) = fresh.notes.first().cloned() {
        set_generation(fresh);
        return Err(format!("takeover: {why}"));
    }
    let exempt = fresh.exempt.clone();
    set_generation(fresh);

    // The capture, last: from here on every destination that is not exempt
    // enters the utun.
    install_capture(guard, tun, tun_index, v6_gateway.is_some())?;
    eprintln!(
        "relay-mac: takeover: {} capture route(s) via ifindex {tun_index} (IPv6 {}), {} exempt address(es)",
        guard.installed.len() + v6_capture_routes(),
        if v6_gateway.is_some() { "included" } else { "left alone" },
        exempt.len()
    );
    Ok(Takeover {
        exempt,
        egress: applied.ifindex,
        target,
        applied,
        v6: v6_gateway.is_some(),
    })
}

/// Puts the capture itself on the routing table: the IPv4 half always, the IPv6
/// half when the network has an IPv6 default route to exempt.
///
/// `tun_index` is the interface these routes stand on, and it is passed next to
/// the device rather than read from it, so the abort path can be tested: index 0
/// is not an interface, which fails the first capture route and leaves every
/// exemption that went in before it for the teardown to prove it removes.
///
/// The IPv6 capture needs the utun to carry an IPv6 address first: macOS answers
/// a v6 route add on an interface with no `inet6` address with `Network is
/// unreachable` (measured). A v6 address on a takeover that will not capture v6
/// would be worse than nothing — it makes the interface IPv6-capable to the rest
/// of the system — so it is asked for only when the IPv6 half is really going in.
fn install_capture(
    guard: &mut RouteGuard,
    tun: &Utun,
    tun_index: u32,
    v6: bool,
) -> Result<(), String> {
    for (dst, len) in CAPTURE {
        let route = Installed {
            dst: IpAddr::V4(dst),
            len,
            ifindex: tun_index,
            gateway: None,
        };
        guard
            .take(route)
            .map_err(|e| format!("takeover: capture {route} failed: {e}"))?;
        eprintln!("relay-mac: takeover: capture {route} installed");
    }
    if !v6 {
        crate::set_v6_status(false, "本机该出口没有 IPv6 默认路由，未接管 IPv6");
        return Ok(());
    }
    install_v6_capture(tun_index, &mut || {
        tun.configure_v6(TAKEOVER_LOCAL6)
            .map(|_| eprintln!("relay-mac: takeover: {} carries {TAKEOVER_LOCAL6}", tun.name()))
            .map_err(|e| format!("takeover: ifconfig {TAKEOVER_LOCAL6} on {}: {e}", tun.name()))
    })
}

/// The run's IPv6 capture: the rows on the utun, and whether this run's utun was
/// given the IPv6 address those rows need.
///
/// They are not in the run's [`RouteGuard`], because this half has to move with the
/// network: the machine can walk onto a link with an IPv6 default route, or onto one
/// without, in the middle of a run, and then the rows go in or come out with it.
/// Windows' relay holds the same half in one place (`fail_v6`); this is the macOS
/// one. Whoever ends it — a rebind onto a network with no IPv6 router, the data
/// path's tail, or the guard's drop — ends the rows and the claim
/// ([`crate::set_v6_status`]) together, because the claim is a statement about these
/// rows: a panel that says IPv6 is carried is saying every v6 destination enters the
/// utun.
#[derive(Default)]
struct V6Capture {
    /// Oldest row first, so the undo runs newest first like [`RouteGuard`]'s delete.
    rows: Vec<Installed>,
    /// The interface this run gave [`TAKEOVER_LOCAL6`], if it has. macOS refuses every
    /// IPv6 route on an interface with no `inet6` address (measured), so the address
    /// goes in before the rows — and once per *interface*, because `ifconfig … alias`
    /// for an address the interface already has is not a no-op.
    ///
    /// It is the interface that is armed, never the process: every takeover opens its
    /// own utun, and a fresh one must be armed even when an earlier run in the same
    /// process armed one and lost it.
    armed_ifindex: Option<u32>,
}

/// Whether this capture still has to ask the utun for its IPv6 address: any interface
/// other than the one already armed, including one that reuses a freed index.
fn v6_needs_arming(armed_ifindex: Option<u32>, tun_index: u32) -> bool {
    armed_ifindex != Some(tun_index)
}

static V6_CAPTURE: std::sync::LazyLock<Mutex<V6Capture>> =
    std::sync::LazyLock::new(|| Mutex::new(V6Capture::default()));

/// Ends what the run claimed about its utun. Called once the device is gone: the armed
/// flag names an interface, and the kernel hands a freed `utun<N>` index to the next
/// interface it makes, so a later takeover in this process may not inherit it.
fn end_v6_run() {
    let mut v6 = V6_CAPTURE.lock().unwrap_or_else(|e| e.into_inner());
    v6.armed_ifindex = None;
}

/// The interface this run armed. Tests only: they prove a new utun is armed again and
/// that the flag does not outlive the run that set it.
#[cfg(test)]
fn v6_armed_ifindex() -> Option<u32> {
    V6_CAPTURE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .armed_ifindex
}

/// The IPv6 capture rows this run owns right now.
fn v6_capture_routes() -> usize {
    V6_CAPTURE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .rows
        .len()
}

/// Whether the run is capturing IPv6 at this instant — the rows, not the published
/// claim, which is what the rows made.
fn v6_capture_up() -> bool {
    v6_capture_routes() > 0
}

/// Puts the IPv6 half of the capture on the utun, or puts nothing there: the rows go
/// in one at a time, and a row the table refuses takes the ones that went in before
/// it straight back out. Nine rows that became seven would leave some destinations
/// outside the tunnel and some inside it, with the panel still claiming IPv6 is
/// carried.
///
/// `arm` gives the interface its IPv6 address when this run has not asked for one:
/// the takeover holds the [`Utun`], a rebind only has its name.
fn install_v6_capture(
    tun_index: u32,
    arm: &mut dyn FnMut() -> Result<(), String>,
) -> Result<(), String> {
    let mut v6 = V6_CAPTURE.lock().unwrap_or_else(|e| e.into_inner());
    if v6_needs_arming(v6.armed_ifindex, tun_index) {
        if let Err(why) = arm() {
            // No address, no IPv6 half: the claim stays off, and the caller's error
            // says which interface refused it.
            remove_v6_capture_locked(&mut v6, "IPv6 接管所需的接口地址未能配置，未接管 IPv6");
            return Err(why);
        }
        v6.armed_ifindex = Some(tun_index);
    }
    for (dst, len) in CAPTURE6 {
        let route = Installed {
            dst: IpAddr::V6(dst),
            len,
            ifindex: tun_index,
            gateway: None,
        };
        // Journaled as it goes in, so the start after a `kill -9` can still name the
        // row — including the ones a later rollback takes back out again.
        if let Err(e) = add_route(route) {
            let rolled = v6.rows.len();
            let left = remove_v6_capture_locked(&mut v6, "IPv6 接管没有装完，已回滚");
            let mut why = format!(
                "takeover: capture {route} failed: {e}; {rolled} IPv6 capture route(s) rolled back"
            );
            if !left.is_empty() {
                why.push_str(&format!(
                    "; {} could not be removed: {}",
                    left.len(),
                    left.join(", ")
                ));
            }
            return Err(why);
        }
        v6.rows.push(route);
        eprintln!("relay-mac: takeover: capture {route} installed");
    }
    drop(v6);
    crate::set_v6_status(true, "");
    Ok(())
}

/// Takes the IPv6 capture back out and ends the claim with `why`: the machine moved
/// onto a link with no IPv6 default route, or this run ended. Idempotent — a run that
/// never captured IPv6 has no rows to delete and still ends the claim — and newest
/// row first, the reverse of the install.
///
/// The utun keeps its IPv6 address: the device is this run's, and it is the rows, not
/// the address, that decide whether a v6 packet reaches it.
fn remove_v6_capture(why: &str) -> Vec<String> {
    let mut v6 = V6_CAPTURE.lock().unwrap_or_else(|e| e.into_inner());
    remove_v6_capture_locked(&mut v6, why)
}

fn remove_v6_capture_locked(v6: &mut V6Capture, why: &str) -> Vec<String> {
    let failures = delete_routes(std::mem::take(&mut v6.rows));
    crate::set_v6_status(false, why);
    failures
}

fn log_route(who: &str, tag: &str, route: &Installed, installed: bool) {
    eprintln!(
        "relay-mac: {who}: {tag} {route} -> {}",
        if installed { "installed" } else { "already present" }
    );
}

/// The network watcher's control: the stop channel and the thread. `stop` is
/// held only so it can be closed — the loop's `recv_timeout` answers a closed
/// channel at once, so stopping never waits out the rest of the interval.
#[derive(Default)]
struct Watch {
    stop: Option<std::sync::mpsc::SyncSender<()>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

static WATCH: std::sync::LazyLock<Mutex<Watch>> = std::sync::LazyLock::new(Mutex::default);

/// The utun the capture stands on, as a swap can name it: the data path owns the
/// device, so a rebind is handed the name and index the run read off it before
/// handing it over — enough to put a capture row on it, and to give it the IPv6
/// address the IPv6 rows need when the machine moves onto a network that has IPv6.
#[derive(Debug, Clone)]
struct UtunRef {
    name: String,
    ifindex: u32,
}

/// Starts the tick that keeps the takeover's physical path on the network the
/// machine is actually using. Only a takeover calls it: a scoped run captures one
/// /24, and the machine's default route is not the whole of its way out there.
fn start_net_watch(applied: NetSnapshot, shared: Arc<Shared>, tun: UtunRef) {
    // One watcher per process: a data path that restarted inside a long-lived
    // engine must not leave a second tick installing routes.
    stop_net_watch();
    // Say it at the start, not only when the first tick lands: everything the
    // watcher then does is on someone else's network, and the log has to say so
    // before it does it.
    let raw = std::env::var("SMARTVPN_NET_FORCE").unwrap_or_default();
    if !raw.trim().is_empty() {
        eprintln!(
            "relay-mac: network watcher: SMARTVPN_NET_FORCE is set ({}); the snapshot is forced, not sampled",
            raw.trim()
        );
    }
    let (tx, rx) = std::sync::mpsc::sync_channel::<()>(0);
    let running = shared.clone();
    match std::thread::Builder::new()
        .name("relay-mac-netwatch".to_string())
        .spawn(move || watch_loop(applied, running, rx, tun))
    {
        Ok(handle) => {
            let mut ctl = WATCH.lock().unwrap_or_else(|e| e.into_inner());
            ctl.stop = Some(tx);
            ctl.handle = Some(handle);
        }
        Err(e) => shared.note_error(format!(
            "network watcher did not start: {e}; a network change during this takeover will not be followed"
        )),
    }
}

/// Stops the watcher and waits for its last tick. Idempotent, and wired to the
/// same teardown that deletes the routes, so a tick can never install a route
/// behind a sweep that had already passed it.
fn stop_net_watch() {
    let (stop, handle) = {
        let mut ctl = WATCH.lock().unwrap_or_else(|e| e.into_inner());
        (ctl.stop.take(), ctl.handle.take())
    };
    // Closing the channel is the wake-up; the join is bounded by the tick's own
    // route-socket round trips.
    drop(stop);
    if let Some(handle) = handle {
        let _ = handle.join();
    }
}

/// The tick: sample, decide, act. It runs for the whole life of the capture and
/// never decides to end one — a machine that is unplugged for a minute comes back
/// on its own, and a relay that tore itself down at the first blip would take the
/// user's connection with it.
fn watch_loop(
    mut applied: NetSnapshot,
    shared: Arc<Shared>,
    stop: std::sync::mpsc::Receiver<()>,
    tun: UtunRef,
) {
    let mut offline_said = false;
    let mut forced_said: Option<String> = None;
    loop {
        match stop.recv_timeout(NET_WATCH_INTERVAL) {
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            // `/api/quit`, a watchdog stop, a failed plane or a Ctrl-C: the run
            // closed the channel on its way to the teardown.
            Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
        let (next, forced) = sample_snapshot(&applied, &shared);
        // Said once per value, not once per tick: a forced snapshot stays forced for
        // the rest of the run.
        let sentence = match &forced {
            Some(Forced::Applied(what)) => Some(format!(
                "network watcher: SMARTVPN_NET_FORCE overrides the sampled snapshot: {what}"
            )),
            Some(Forced::Rejected(why)) => Some(format!(
                "SMARTVPN_NET_FORCE rejected: {why}; the machine is sampled for real"
            )),
            None => None,
        };
        if let Some(sentence) = sentence {
            if forced_said.as_deref() != Some(sentence.as_str()) {
                eprintln!("relay-mac: {sentence}");
                // Only the refusal belongs in the run's errors: an applied override
                // is what the operator asked for, a rejected one is why the takeover
                // is following the machine instead.
                if matches!(forced, Some(Forced::Rejected(_))) {
                    shared.note_error(sentence.clone());
                }
                forced_said = Some(sentence);
            }
        }
        let plan = plan(&applied, &next);
        let touched = !matches!(plan, Plan::NoChange);
        match plan {
            Plan::NoChange => {
                offline_said = false;
                // "Nothing changed" is an opinion about the default route, not about
                // the ten routes under it: an exemption the table lost in between
                // still has to go back.
                reverify_routes(&shared);
            }
            Plan::Offline => {
                // Said once, asked again every tick: ten minutes with the cable
                // out is one fact, not three hundred lines of log.
                if !offline_said {
                    eprintln!("relay-mac: network offline; capture stays installed");
                    offline_said = true;
                }
            }
            Plan::Rebind { old, new } => {
                offline_said = false;
                match rebind(&old, &new, &shared, &tun) {
                    Ok(()) => applied = new,
                    // The previous generation is still in the table and the pin
                    // still points at it: say so once (repeats fold into the
                    // counter) and ask again next tick.
                    Err(why) => shared.note_error(format!("rebind to {new} failed: {why}")),
                }
            }
        }
        // A quiet tick is the only one that can still owe the lookup: a move asked
        // inside the swap, and an offline machine has no path to install through.
        if owes_a_second_resolution(generation_unresolved(), touched) {
            retry_resolution(&shared);
        }
    }
}

/// The routes a generation owns that the routing table no longer holds.
fn gone_routes(owned: &[Installed], present: &dyn Fn(Installed) -> bool) -> Vec<Installed> {
    owned
        .iter()
        .copied()
        .filter(|route| !present(*route))
        .collect()
}

/// Puts back an exemption the table lost from under us — a `route delete`, an
/// interface flap, a flush. An address that stays exempt with no route under it is
/// the one state where an unpinned dial is handed back to our own utun, so a
/// `NoChange` tick still checks its own routes.
fn reverify_routes(shared: &Shared) {
    let mut owned = GENERATION
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .owned
        .clone();
    // The live set's own routes are ours to keep up as well: a refresh installed them
    // and teardown expects them to be there, and an address the set claims has to have
    // a route under it however the generation's list reads.
    let state = exempts();
    let live = state.live.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(live) = live.as_ref() {
        owned.extend(live.owned.iter().copied());
    }
    drop(live);
    for route in gone_routes(&owned, &|route| {
        crate::os::route_exists(route.dst, route.len, route.ifindex).unwrap_or(false)
    }) {
        match install_route(route) {
            Ok(true) => eprintln!("relay-mac: {route} had left the table; re-installed"),
            // Something put it back between the check and the add; nothing to say.
            Ok(false) => {}
            Err(e) => shared.note_error(format!("re-install {route}: {e}")),
        }
    }
}

/// Whether the current generation is still owed a node lookup that a swap could not
/// afford. A tick that moved the path asked inside the swap, and one that found the
/// machine offline has no path to install through; only the quiet tick owes it, and
/// the quiet tick is exactly the one that would otherwise never ask again.
fn owes_a_second_resolution(unresolved: bool, path_was_touched: bool) -> bool {
    unresolved && !path_was_touched
}

fn generation_unresolved() -> bool {
    GENERATION
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .unresolved
}

/// Finish what a swap's lookup could not: the path is already up, so only the host
/// `/32`s are missing, and they go through the router the live set carries. The
/// generation keeps ownership of them, which is where a rebind would have put them.
fn retry_resolution(shared: &Shared) {
    let state = exempts();
    let live = state.live.lock().unwrap_or_else(|e| e.into_inner());
    let Some(target) = live.as_ref().map(|live| live.target) else {
        return;
    };
    drop(live);
    let (addresses, notes, unresolved) = node_addresses_bounded(NODE_RESOLVE_BUDGET);
    for note in notes {
        eprintln!("relay-mac: resolution retry: {note}");
    }
    let needs = host_needs(&target, &addresses);
    let mut generation = GENERATION.lock().unwrap_or_else(|e| e.into_inner());
    let owned = generation.owned.clone();
    let mut replacing = Vec::new();
    let failures = install_stage(&target, &needs, &owned, &mut replacing, &mut *generation);
    // The routes this stage took out of the way are no longer in the table, and the
    // ones it installed are now this generation's.
    generation.owned.retain(|route| !replacing.contains(route));
    generation.unresolved = unresolved;
    // Only the addresses this stage actually granted become exempt: a `/32` the table
    // refused stays refused, and a quiet tick must not widen the set any further.
    let granted: Vec<IpAddr> = addresses
        .iter()
        .copied()
        .filter(|addr| generation.exempt.contains(addr))
        .collect();
    drop(generation);
    if let Ok(mut addrs) = state.addrs.write() {
        addrs.extend(granted);
    }
    for failure in failures {
        shared.note_error(failure);
    }
}

/// Reads the machine the way the takeover read it at install, and reports whether
/// `SMARTVPN_NET_FORCE` put that answer there instead.
///
/// A read that fails is not a network change: the shape the last tick knew about
/// stays applied, and the tick that could not read is the one that says so.
fn sample_snapshot(applied: &NetSnapshot, shared: &Shared) -> (NetSnapshot, Option<Forced>) {
    let real = sample_machine(applied, shared);
    let raw = std::env::var("SMARTVPN_NET_FORCE").unwrap_or_default();
    let raw = raw.trim();
    if raw.is_empty() {
        return (real, None);
    }
    let forced = match parse_force(&force_value(raw)) {
        Ok(forced) => forced,
        Err(why) => return (real, Some(Forced::Rejected(format!("{raw}: {why}")))),
    };
    // The kernel accepts a required route with `-interface` on any live device, so
    // a snapshot that names another network's router installs cleanly and moves the
    // takeover's pin onto it. The seam has to be the one that says no.
    let interface_exists = sv_os_mac::route::name_of(forced.ifindex).is_ok();
    match force_rejected(&forced, &real, interface_exists) {
        Some(why) => (real, Some(Forced::Rejected(format!("{raw}: {why}")))),
        None => {
            let what = forced.to_string();
            (forced, Some(Forced::Applied(what)))
        }
    }
}

/// What `SMARTVPN_NET_FORCE` did to one tick's sample.
enum Forced {
    /// Applied, with the snapshot it named.
    Applied(String),
    /// Refused, with the reason; the machine's own sample stands instead.
    Rejected(String),
}

/// Whether a forced snapshot names a network this machine could actually stand on:
/// the interface has to be one the kernel knows, and the router has to be on the
/// link this machine is really using. A forced `offline` names no network, so it is
/// always allowed — it is the branch that touches nothing.
fn force_rejected(
    forced: &NetSnapshot,
    real: &NetSnapshot,
    interface_exists: bool,
) -> Option<String> {
    if forced.is_offline() {
        return None;
    }
    if !interface_exists {
        return Some(format!(
            "interface {} is not one the kernel knows",
            forced.ifindex
        ));
    }
    match real.subnet {
        None => Some(format!(
            "the link this machine is using (ifindex {}) carries no subnet to check {forced} against",
            real.ifindex
        )),
        Some(link) if !inside(Some(link), forced.gateway) => Some(format!(
            "router {} is not on the link {}/{} this machine is using",
            forced.gateway, link.0, link.1
        )),
        // A forced snapshot that names no subnet cannot be checked at all: say which
        // field is missing rather than print an empty one.
        Some(_) if forced.subnet.is_none() => Some(
            "needs subnet=<network>/<len>, the link this snapshot claims to be on".to_string(),
        ),
        // A forced subnet that is wider than the real link would let this tick claim
        // `Covered` for addresses the link does not carry: no `/32` gets installed for
        // them, and the capture takes them back.
        Some(link) if !fits_inside(forced.subnet, link) => Some(format!(
            "subnet {}/{} is not this machine's link {}/{} or a subnet of it",
            forced.subnet.map_or_else(|| "-".to_string(), |s| s.0.to_string()),
            forced.subnet.map_or(0, |s| s.1),
            link.0,
            link.1
        )),
        Some(_) if !inside(forced.subnet, forced.gateway) => Some(format!(
            "router {} is not inside the forced subnet {}/{}",
            forced.gateway,
            forced.subnet.map_or_else(|| "-".to_string(), |s| s.0.to_string()),
            forced.subnet.map_or(0, |s| s.1)
        )),
        Some(_) => None,
    }
}

/// Whether network `inner` sits inside network `outer`: no wider a mask, and its own
/// base address inside the outer network. Equal networks fit.
fn fits_inside(inner: Option<(Ipv4Addr, u8)>, outer: (Ipv4Addr, u8)) -> bool {
    match inner {
        Some((base, len)) => len >= outer.1 && inside_prefix(outer.0, outer.1, base),
        None => false,
    }
}

/// The machine's own shape: the default route, that interface's subnet, the
/// resolvers.
fn sample_machine(applied: &NetSnapshot, shared: &Shared) -> NetSnapshot {
    let Ok(route) = crate::os::default_route() else {
        // `netstat -rn` lists no `default` row: this machine has no way out.
        return NetSnapshot::offline();
    };
    let subnet = match crate::os::interface_subnet(route.index) {
        Ok(subnet) => subnet,
        Err(e) => {
            shared.note_error(format!(
                "read the subnet of {}: {e}; the last one read stays applied",
                route.dev
            ));
            applied.subnet
        }
    };
    let resolvers = match crate::os::resolvers() {
        Ok(list) if !list.is_empty() => list,
        Ok(_) => {
            shared.note_error("scutil --dns lists no nameserver; the last resolvers read stay applied");
            applied.resolvers.clone()
        }
        Err(e) => {
            shared.note_error(format!(
                "read the machine's resolvers: {e}; the last resolvers read stay applied"
            ));
            applied.resolvers.clone()
        }
    };
    // The IPv6 default route of the same interface. `None` is a real answer (an
    // IPv4-only link), so it is part of the shape like the subnet is; a read that
    // failed is not an answer, and keeps the last one applied rather than
    // pretending the network lost its IPv6.
    let v6_gateway = match crate::os::default_v6_route(route.index) {
        Ok(v6) => v6.map(|v6| v6.gateway),
        Err(e) => {
            shared.note_error(format!(
                "read the IPv6 default route of {}: {e}; the last one read stays applied",
                route.dev
            ));
            applied.v6_gateway
        }
    };
    NetSnapshot {
        gateway: route.gateway,
        ifindex: route.index,
        subnet,
        v6_gateway,
        resolvers,
    }
}

/// `SMARTVPN_NET_FORCE`: the acceptance seam. It replaces the *sampled* snapshot
/// of a takeover, so a rebind and an offline spell can be made to happen without
/// walking around the building with a cable. It never changes what the takeover
/// installed at start, and a scoped run never reads it at all — the watcher only
/// exists in a takeover.
///
/// ```text
/// SMARTVPN_NET_FORCE=offline
/// SMARTVPN_NET_FORCE=gateway=192.168.3.1,ifindex=6,subnet=192.168.3.0/24,resolvers=192.168.3.1
/// SMARTVPN_NET_FORCE=gateway=192.168.3.1,ifindex=6,v6_gateway=fe80::1
/// ```
///
/// Several resolvers are separated with `+` or `;`, because `,` separates the
/// fields. `@path` re-reads a file every tick, which is how one takeover is made
/// to follow a sequence of networks.
fn force_value(raw: &str) -> String {
    match raw.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path).unwrap_or_default(),
        None => raw.to_string(),
    }
}

/// Parses one forced snapshot. An invalid value is an error the caller reports
/// and then samples the real machine for: a typo must not tear a takeover down.
fn parse_force(raw: &str) -> Result<NetSnapshot, String> {
    let raw = raw.trim();
    if raw.eq_ignore_ascii_case("offline") {
        return Ok(NetSnapshot::offline());
    }
    let mut gateway: Option<Ipv4Addr> = None;
    let mut ifindex: Option<u32> = None;
    let mut subnet: Option<(Ipv4Addr, u8)> = None;
    let mut v6_gateway: Option<Option<Ipv6Addr>> = None;
    let mut resolvers: Vec<IpAddr> = Vec::new();
    for field in raw.split(',').map(str::trim).filter(|f| !f.is_empty()) {
        let (key, value) = field
            .split_once('=')
            .ok_or_else(|| format!("{field} is not key=value"))?;
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "gateway" => {
                gateway = Some(
                    value
                        .parse()
                        .map_err(|_| format!("{value} is not an IPv4 address"))?,
                )
            }
            "ifindex" => {
                ifindex = Some(
                    value
                        .parse()
                        .map_err(|_| format!("{value} is not an interface index"))?,
                )
            }
            "subnet" => {
                let (network, len) = value
                    .split_once('/')
                    .ok_or_else(|| format!("{value} is not a prefix"))?;
                subnet = Some((
                    network
                        .trim()
                        .parse()
                        .map_err(|_| format!("{network} is not an IPv4 address"))?,
                    len.trim()
                        .parse()
                        .map_err(|_| format!("{len} is not a prefix length"))?,
                ));
            }
            // `v6_gateway=none` is how a forced snapshot says this network has no
            // IPv6 at all: the field is optional in both directions, and taking it
            // out is what makes "the machine lost IPv6" a thing a tick can be made
            // to do.
            "v6_gateway" => {
                v6_gateway = Some(if value.eq_ignore_ascii_case("none") {
                    None
                } else {
                    Some(
                        value
                            .parse()
                            .map_err(|_| format!("{value} is not an IPv6 address"))?,
                    )
                });
            }
            "resolvers" => {
                for part in value.split(['+', ';']).map(str::trim).filter(|p| !p.is_empty()) {
                    resolvers.push(
                        part.parse()
                            .map_err(|_| format!("{part} is not an address"))?,
                    );
                }
            }
            other => {
                return Err(format!(
                    "{other} is not one of gateway, ifindex, subnet, v6_gateway, resolvers"
                ))
            }
        }
    }
    let (Some(gateway), Some(ifindex)) = (gateway, ifindex) else {
        return Err("a forced snapshot needs gateway= and ifindex= (or offline)".to_string());
    };
    if ifindex == 0 {
        return Err("ifindex 0 is not an interface; use offline for no default route".to_string());
    }
    Ok(NetSnapshot {
        gateway,
        ifindex,
        subnet,
        v6_gateway: v6_gateway.flatten(),
        resolvers,
    })
}

/// Moves the takeover's physical path from `old` to `new`, in the order that
/// cannot leave an address exempt without a route under it, or the machine holding
/// half of two networks.
///
/// Two stages, in the order that keeps a name lookup possible: first the way out —
/// the router's own `/32`, the link, a `/32` per resolver of the new network, all of
/// them addresses already in hand — then the node *names*, asked through resolvers
/// the capture now leaves alone, under a wall-clock bound the tick can afford. Within
/// each stage an old route that shares a destination with a needed one goes first
/// (one destination carries one route: installing on top of it answers "file exists"
/// and the later delete would take the destination out altogether), and every other
/// route of the old path waits until the new path is confirmed.
///
/// The live exemption set is held across the swap and its `/32`s join the old path
/// for the duration: a route the node refresh installed belongs to the network being
/// replaced, so this swap moves or deletes it. Left where it was, the same address
/// ended up exempt while its route was deleted around it — an unpinned dial walking
/// back into our own utun.
///
/// A required route the table refuses ends the swap: what went in comes back out, the
/// routes taken out of the old path go back while the old interface still answers, the
/// pin never moved and the live set keeps what it owned. The watcher keeps running and
/// asks again next tick, which is what a transient blip needs — the machine may well
/// have an answer two seconds later.
///
/// The IPv6 half of the capture moves with the network or comes off it: a network with
/// an IPv6 default route gets the capture rows (its `fe80::/10` and `ff00::/8` came in
/// with the physical path, before them), a network without one loses the rows as well
/// as the prefixes, and a v4-only network replacing a v4-only network leaves the IPv6
/// side of the table exactly as it was. As on Windows (`fail_v6`), trouble in that half
/// is reported and never costs a working IPv4 capture.
fn rebind(
    old: &NetSnapshot,
    new: &NetSnapshot,
    shared: &Shared,
    tun: &UtunRef,
) -> Result<(), String> {
    let target = ExemptTarget {
        gateway: new.gateway,
        ifindex: new.ifindex,
        subnet: new.subnet,
        v6_gateway: new.v6_gateway,
    };
    // Out of the books first: from here this attempt owns both generations, and a
    // failure puts one of them back.
    let previous = std::mem::take(&mut *GENERATION.lock().unwrap_or_else(|e| e.into_inner()));
    let state = exempts();
    // The live set is taken by the swap, not held by it: the lock goes in and out
    // again before anything slow runs, so a `refresh_node_exempts` that arrives
    // mid-swap is never parked behind an install or a 3 second lookup. What such a
    // refresh installs in the meantime stays in the live set and stays owned by it —
    // see the commit below.
    let held: Vec<Installed> = {
        let mut live = state.live.lock().unwrap_or_else(|e| e.into_inner());
        live.as_mut()
            .map(|live| std::mem::take(&mut live.owned))
            .unwrap_or_default()
    };
    let mut old_path = previous.owned.clone();
    old_path.extend(held.iter().copied());

    let mut replacing: Vec<Installed> = Vec::new();
    let mut fresh = Generation::default();
    let mut failures = Vec::new();

    let mut physical = physical_needs(&target);
    physical.extend(host_needs(&target, &resolver_addresses(&new.resolvers)));
    failures.extend(install_stage(&target, &physical, &old_path, &mut replacing, &mut fresh));
    // The two routes the path stands on are required, and both are in this stage; a
    // node's `/32` failing must not undo a way out that works.
    if let Some(why) = fresh.broken.clone() {
        undo_stage(&mut fresh, &replacing, shared);
        let mut live = state.live.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(live) = live.as_mut() {
            live.owned.extend(held.iter().copied());
        }
        drop(live);
        *GENERATION.lock().unwrap_or_else(|e| e.into_inner()) = previous;
        return Err(format!("the new network's required route is not in the table: {why}"));
    }

    // The resolvers answer outside the capture from here on, so the node names can
    // be asked — bounded, because a resolver that moved with the network may never
    // answer and this tick has to stay interruptible.
    let (nodes, notes, unresolved) = node_addresses_bounded(NODE_RESOLVE_BUDGET);
    for note in notes {
        eprintln!("relay-mac: rebind: {note}");
    }
    // A refresh's `/32`s are not necessarily in the node list any more: the node may
    // have left the list while the address stayed exempt and stayed owned. Ask for
    // each of those destinations on the new network too, or the swap leaves the
    // address exempt with nothing under it. The whole exempt set is the wrong ask —
    // it also carries the resolvers of the network being retired, and those retire
    // with it.
    let mut asked = nodes;
    for route in held.iter().copied() {
        if !asked.contains(&route.dst) {
            asked.push(route.dst);
        }
    }
    let host = host_needs(&target, &asked);
    failures.extend(install_stage(&target, &host, &old_path, &mut replacing, &mut fresh));
    // A lookup that ran out of budget leaves those nodes unexempted. The network has
    // not moved, so the next tick plans `NoChange` and would never ask again: the
    // debt belongs to the generation, and the quiet tick pays it.
    fresh.unresolved = unresolved;

    // A need that asks for a route the old path already holds verbatim is answered
    // "already present", so the install takes no ownership of it — and a swap that
    // only moved the resolvers asks for every one of the old routes exactly as it
    // stands. Adopt those, or the sweep below deletes the ground the exempt
    // addresses are standing on.
    let needed: Vec<Need> = physical.iter().copied().chain(host.iter().copied()).collect();
    let adopted = adopted_routes(&old_path, &needed, &fresh.owned);
    fresh.owned.extend(adopted.iter().copied());

    // The new routes are in the table. The pin moves to them *before* the old ones
    // go, so a dial already in flight never loses the route it was dialled with; a
    // later refresh installs through the new router from here on.
    crate::set_egress_if(new.ifindex);
    // A refresh that landed while the installs were running installed through the
    // router this swap retires: its route survives the sweep (the pre-check answers
    // "already present" for the same destination), but it dials through a gateway that
    // is going away, and the address it belongs to would drop out of the exempt set
    // below. Those routes come out of the set here, get re-pointed outside the lock,
    // and go back in owning the router this generation dials through.
    let mut strays: Vec<Installed> = Vec::new();
    let mut live = state.live.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(live) = live.as_mut() {
        live.target = target;
        // Only the swap's own `held` routes left the set at the take, so what is in it
        // now is exactly this refresh's doing.
        strays = std::mem::take(&mut live.owned);
    }
    // The lock order is the one [`refresh_exempts`] uses: live, then the addresses.
    drop(live);
    // A destination that could not be re-pointed is not claimed exempt: `fresh.exempt`
    // and `repointed` together are the addresses that have a route under them here.
    let (repointed, _unroutable, repoint_failures) = repoint_stale(&mut strays, &target);
    let mut live = state.live.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(live) = live.as_mut() {
        live.owned.extend(strays.iter().copied());
    }
    drop(live);
    if let Ok(mut addrs) = state.addrs.write() {
        // The refreshed addresses stay claimed: they have a route under them again,
        // through the router this generation uses. One whose re-point failed does not:
        // the flow path refuses it rather than dial it into our own utun.
        *addrs = fresh.exempt.clone();
        addrs.extend(repointed.iter().copied());
    }
    let installed = fresh.owned.len() - adopted.len();
    set_generation(fresh);
    // The IPv6 capture rows go with the network before the retired path's routes do:
    // if this network has no IPv6 default route, the two prefixes that keep `fe80::/10`
    // and `ff00::/8` off the utun go with that generation, and the rows that capture
    // every v6 destination have to be out *before* they are — otherwise the new link's
    // neighbour discovery, MLD and router advertisements fall into the utun and the
    // machine can never re-acquire IPv6, while the panel still says it is carried.
    failures.extend(move_v6_capture(new, tun));
    let remaining = left_to_delete(&old_path, &replacing, &adopted);
    let removed = replacing.len() + remaining.len();
    failures.extend(delete_routes(remaining));
    failures.extend(repoint_failures);
    // The resolvers moved with the network. This engine asks no resolver of its
    // own: a flow's destination arrives as an address and the node dial is an
    // address too, so there is no cached answer from the old path to drop. (The
    // archive's macOS resolver was not ported; resolution stays on the shared
    // modules.)

    eprintln!("relay-mac: network changed: {old} -> {new}");
    eprintln!(
        "relay-mac: network changed: {installed} exempt route(s) installed, {} removed, {} failure(s)",
        removed - failures.len(),
        failures.len()
    );
    for failure in failures {
        // The journal still carries the route, so the start after this one sweeps
        // it; the takeover itself stays up.
        shared.note_error(failure);
    }
    Ok(())
}

/// Follows the machine's IPv6 with the capture's IPv6 half, all of it or none of it:
/// rows in when this network has an IPv6 default route to exempt destinations through,
/// rows out when it does not.
///
/// Nothing moves when the answer is the one already installed, which is what makes a
/// v4-only link replacing another v4-only link a no-op for IPv6, and a network that
/// keeps its IPv6 router keep its rows. A row the table refuses, or an `ifconfig` that
/// will not arm the utun, is returned as a failure of the swap: the rows that went in
/// came back out with [`install_v6_capture`]'s rollback, the IPv4 half of the new
/// network stands, and the watcher is told in the report.
fn move_v6_capture(new: &NetSnapshot, tun: &UtunRef) -> Vec<String> {
    let want = new.v6_gateway.is_some();
    if want == v6_capture_up() {
        return Vec::new();
    }
    if !want {
        eprintln!(
            "relay-mac: rebind: {new} has no IPv6 default route; taking the IPv6 capture back out"
        );
        return remove_v6_capture("本机已换到一个没有 IPv6 默认路由的网络，未接管 IPv6");
    }
    if let Err(why) = install_v6_capture(tun.ifindex, &mut || configure_tun_v6(tun)) {
        eprintln!("relay-mac: rebind: {why}; IPv4 capture keeps working");
        return vec![format!("the new network's IPv6 capture: {why}")];
    }
    Vec::new()
}

/// Gives the utun its IPv6 address from outside the takeover, which is the only place
/// that ever holds the device: by the time a rebind needs the address the data path has
/// it. Same `ifconfig` line as [`Utun::configure_v6`] — that shape belongs to the OS
/// module — and asked for once per interface, because [`V6Capture::armed_ifindex`] says
/// so.
fn configure_tun_v6(tun: &UtunRef) -> Result<(), String> {
    let status = std::process::Command::new("/sbin/ifconfig")
        .args(ifconfig_args6(&tun.name, &TAKEOVER_LOCAL6.to_string()))
        .status()
        .map_err(|e| format!("ifconfig {TAKEOVER_LOCAL6} on {}: {e}", tun.name))?;
    if !status.success() {
        return Err(format!(
            "ifconfig {TAKEOVER_LOCAL6} on {}: ifconfig exited with {status}",
            tun.name
        ));
    }
    eprintln!("relay-mac: {} carries {TAKEOVER_LOCAL6}", tun.name);
    Ok(())
}

/// Installs one stage of the new path, taking out the routes of the old path that
/// stand in its way first. `replacing` accumulates those: an undo puts exactly them
/// back, and the final sweep must not delete one of them twice.
fn install_stage(
    target: &ExemptTarget,
    needs: &[Need],
    old_path: &[Installed],
    replacing: &mut Vec<Installed>,
    fresh: &mut Generation,
) -> Vec<String> {
    let in_the_way = routes_in_the_way(old_path, needs, replacing);
    replacing.extend(in_the_way.iter().copied());
    let failures = delete_routes(in_the_way);
    let stage = install_routes(
        target,
        needs,
        &mut |route| install_route(route),
        &|route, installed| log_route("rebind", route_tag(target, route), route, installed),
    );
    for note in &stage.notes {
        // A refused `/32` leaves its address out of the exempt set, so the flow path
        // refuses that destination; the way out itself is intact, and a node that
        // cannot be exempted is not a reason to keep dialling through a dead
        // interface.
        eprintln!("relay-mac: rebind: {note}; its address stays refused");
    }
    fresh.owned.extend(stage.owned.iter().copied());
    fresh.exempt.extend(stage.exempt.iter().copied());
    fresh.notes.extend(stage.notes.iter().cloned());
    if fresh.broken.is_none() {
        fresh.broken = stage.broken;
    }
    failures
}

/// The routes of the path being replaced that stand in the way of `needs`: the same
/// destination reached another way. One destination carries one route, so asking for
/// the new one while an old one of ours is there either answers "file exists" (and
/// the same-ifindex case then looks "already present", leaving the address exempt
/// with a route that goes out the old router) or leaves the destination with no
/// route at all once the sweep runs. `already` holds what an earlier stage of the
/// same swap took out, so no route is deleted twice.
fn routes_in_the_way(
    old_path: &[Installed],
    needs: &[Need],
    already: &[Installed],
) -> Vec<Installed> {
    old_path
        .iter()
        .copied()
        .filter(|old| {
            needs.iter().any(|need| match *need {
                Need::Route { route, .. } => route.dst == old.dst && route != *old,
                Need::Covered { addr } | Need::Unroutable { addr } => addr == old.dst,
            }) && !already.contains(old)
        })
        .collect()
}

/// The routes of the old path this swap did not have to move: a need asks for that
/// route verbatim, so the kernel answered "already present" and the install took no
/// ownership of it. It is still ours and still needed — a swap that only moved the
/// resolvers needs every old route exactly as it stands — so the generation adopts
/// it and the sweep leaves it alone.
fn adopted_routes(
    old_path: &[Installed],
    needed: &[Need],
    owned: &[Installed],
) -> Vec<Installed> {
    old_path
        .iter()
        .copied()
        .filter(|old| {
            needed
                .iter()
                .any(|need| matches!(*need, Need::Route { route, .. } if route == *old))
        })
        .filter(|old| !owned.contains(old))
        .collect()
}

/// The routes of the old path that the swap really is over: what it took out of the
/// way on the way in, minus what the new generation adopted.
fn left_to_delete(
    old_path: &[Installed],
    replacing: &[Installed],
    adopted: &[Installed],
) -> Vec<Installed> {
    old_path
        .iter()
        .copied()
        .filter(|route| !replacing.contains(route) && !adopted.contains(route))
        .collect()
}

/// The routes the live set owns that were installed through another router: they
/// point at a gateway this swap is retiring, and the destination-based pre-check
/// will keep answering "already present" for them, so nothing else moves them.
fn stale_routes(owned: &[Installed], target: &ExemptTarget) -> Vec<Installed> {
    owned
        .iter()
        .copied()
        .filter(|route| {
            route.gateway.is_some() && route.gateway != host_gateway(target, route.dst)
        })
        .collect()
}

/// Move the live set's routes onto the router it now believes in: the stale one comes
/// out, the same destination goes back in through the current gateway, and the set
/// keeps owning it. Done outside the set's lock by the swap, which must not park a
/// refresh that arrives in the middle. An address whose route will not go back in is
/// not claimed exempt: without a route under it, "exempt" would hand an unpinned dial
/// to our own utun.
fn repoint_stale(
    owned: &mut Vec<Installed>,
    target: &ExemptTarget,
) -> (Vec<IpAddr>, Vec<IpAddr>, Vec<String>) {
    let mut granted: Vec<IpAddr> = Vec::new();
    let mut lost: Vec<IpAddr> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    for stale in stale_routes(owned, target) {
        for note in delete_routes(vec![stale]) {
            eprintln!("relay-mac: refresh: {note}");
        }
        let Some(gateway) = host_gateway(target, stale.dst) else {
            // This network no longer carries the family this exemption stood on —
            // a v6 exemption after IPv6 went away. The route is gone and nothing
            // replaces it, so the destination is no longer exempt: the only
            // answer that cannot hand an unpinned dial to our own utun.
            owned.retain(|route| *route != stale);
            lost.push(stale.dst);
            failures.push(format!("{} has no router on this network any more", stale.dst));
            continue;
        };
        let fresh = Installed {
            gateway: Some(gateway),
            ..stale
        };
        match install_route(fresh) {
            Ok(_) => {
                eprintln!("relay-mac: refresh: {stale} -> {fresh}");
                if let Some(slot) = owned.iter_mut().find(|route| **route == stale) {
                    *slot = fresh;
                } else {
                    owned.push(fresh);
                }
                granted.push(fresh.dst);
            }
            Err(e) => {
                // The stale route is gone and nothing replaced it: the destination is
                // no longer exempt, which is the only answer that cannot hand an
                // unpinned dial to our own utun.
                lost.push(stale.dst);
                failures.push(format!("re-point {fresh}: {e}"));
            }
        }
    }
    (granted, lost, failures)
}

/// Takes back what a failed swap installed and puts back what it removed: the old
/// network is still the way out, as far as its interface still carries those routes,
/// which is the most "still applies" can mean.
fn undo_stage(fresh: &mut Generation, replacing: &[Installed], shared: &Shared) {
    for note in delete_routes(std::mem::take(&mut fresh.owned)) {
        eprintln!("relay-mac: rebind: {note}");
    }
    for route in replacing {
        if let Err(e) = install_route(*route) {
            shared.note_error(format!("put {route} back after the failed rebind: {e}"));
        }
    }
}

/// Whether `addr` is inside the interface's own subnet.
fn inside(subnet: Option<(Ipv4Addr, u8)>, addr: Ipv4Addr) -> bool {
    subnet.is_some_and(|(network, len)| inside_prefix(network, len, addr))
}

/// Whether `addr` is inside `network/len`.
fn inside_prefix(network: Ipv4Addr, len: u8, addr: Ipv4Addr) -> bool {
    let bits = u32::from(len).min(32);
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    (u32::from(addr) & mask) == (u32::from(network) & mask)
}

/// Every address the capture must not swallow: the nodes the tunnel dials and
/// `resolvers`, in that order and without repeats.
///
/// A node name that does not resolve is only a note — it has no address to
/// exempt, and the flow path refuses an address it has no exemption for instead
/// of dialling it into the capture. The resolvers are the caller's, which is what
/// makes the difference between the two callers: a takeover that cannot read the
/// machine's list refuses to start at all, while a rebind keeps applying the list
/// the last tick read ([`sample_snapshot`]).
fn exemption_addresses_with(resolvers: &[IpAddr]) -> (Vec<IpAddr>, Vec<String>) {
    let (mut addresses, notes) = node_addresses_all();
    let mut seen: HashSet<IpAddr> = addresses.iter().copied().collect();
    for addr in resolver_addresses(resolvers) {
        if seen.insert(addr) {
            addresses.push(addr);
        }
    }
    (addresses, notes)
}

/// The IPv4 addresses the new network's resolvers answer to. They are already
/// addresses, so a rebind can put their `/32`s in *before* it asks a name for a
/// node — the lookup has to leave through one of them.
/// The resolvers this machine is actually asked, in order and without repeats.
/// Both families count: a v6 nameserver has to be exempt from the v6 capture just
/// as a v4 one does, or the takeover breaks the DNS it depends on.
fn resolver_addresses(resolvers: &[IpAddr]) -> Vec<IpAddr> {
    let mut seen = HashSet::new();
    resolvers
        .iter()
        .copied()
        .filter(|addr| seen.insert(*addr))
        .collect()
}

/// Every address of every live node, plus one note per name that did not answer.
fn node_addresses_all() -> (Vec<IpAddr>, Vec<String>) {
    let mut addresses: Vec<IpAddr> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for node in crate::live_nodes() {
        let (resolved, note) = node_addresses(&node);
        if let Some(note) = note {
            notes.push(note);
        }
        for addr in resolved {
            if seen.insert(addr) {
                addresses.push(addr);
            }
        }
    }
    (addresses, notes)
}

/// The node addresses with a wall-clock bound. The lookup goes through the new
/// network's resolver, so a rebind asks for it only once those `/32`s are in the
/// table; a resolver that answers late still must not park the tick, because
/// `stop_net_watch` joins it and a takeover's teardown is waiting behind that.
/// A lookup that outlives its budget leaves the nodes unexempted — refused, which
/// is the safe direction — and the next tick's rebind tries again.
fn node_addresses_bounded(budget: Duration) -> (Vec<IpAddr>, Vec<String>, bool) {
    let (tx, rx) = std::sync::mpsc::channel();
    match std::thread::Builder::new()
        .name("relay-mac-rebind-resolve".to_string())
        .spawn(move || {
            let _ = tx.send(node_addresses_all());
        }) {
        Err(e) => (
            Vec::new(),
            vec![format!("node address lookup did not start: {e}")],
            true,
        ),
        Ok(handle) => match rx.recv_timeout(budget) {
            Ok((addresses, notes)) => (addresses, notes, false),
            Err(_) => {
                drop(handle);
                (
                    Vec::new(),
                    vec![format!(
                        "node address lookup did not answer within {:?}",
                        budget
                    )],
                    true,
                )
            }
        },
    }
}

/// The IPv4 addresses one node's server names, plus a note when the name does
/// not resolve. The one resolver for both the takeover's install and the
/// refresh that follows it, so the address a flow is refused for is the address
/// a route would have been installed for.
fn node_addresses(node: &sv_model::Node) -> (Vec<IpAddr>, Option<String>) {
    let mut resolved: Vec<IpAddr> = Vec::new();
    match node.server.parse::<IpAddr>() {
        Ok(addr) => resolved.push(addr),
        Err(_) => match (node.server.as_str(), node.port).to_socket_addrs() {
            Ok(addrs) => resolved.extend(addrs.map(|addr| addr.ip()).take(MAX_NODE_ADDRS)),
            Err(e) => {
                return (
                    Vec::new(),
                    Some(format!("node {} ({}) does not resolve: {e}", node.name, node.server)),
                )
            }
        },
    }
    (resolved, None)
}

/// Whether an unpinned dial to `addr` would be handed back to our own utun.
///
/// Scoped: only the captured prefix loops, and an IPv6 destination is never
/// inside a `/24`. Takeover: everything loops except what an exemption route
/// takes back out, plus the addresses the kernel never routes through a TUN —
/// loopback, link-local and multicast keep their own, more specific routes, so a
/// dial to any of them leaves the way it came in. IPv6 is judged only while this
/// run actually installed the IPv6 capture: on a network without an IPv6 default
/// route there is no IPv6 route to loop through, and saying otherwise would
/// refuse a node that dials fine.
fn captured(capture: Capture, addr: IpAddr, exempt: &HashSet<IpAddr>) -> bool {
    match (capture, addr) {
        (Capture::Prefix(_), IpAddr::V6(_)) => false,
        (Capture::Prefix(scope), IpAddr::V4(addr)) => in_prefix(scope, addr),
        (Capture::All, IpAddr::V4(addr)) => {
            !(exempt.contains(&IpAddr::V4(addr)) || addr.is_loopback() || addr.is_link_local())
        }
        (Capture::All, IpAddr::V6(addr)) => {
            crate::v6_status().0
                && !(exempt.contains(&IpAddr::V6(addr)) || is_v6_unroutable(addr))
        }
    }
}

/// Captures `SMARTVPN_SCOPE`'s space until `stop_requested()` or `args.seconds`.
///
/// The only caller is the CLI: `serve --tun` on macOS, which reaches this only
/// when the dispatch accepted the scope.
pub fn run(args: MacRelayArgs) -> Result<MacRelayReport, String> {
    let _counters = crate::RelayCountersGuard::new();
    let capture = env_capture()?;
    // The managed block was rebuilt before this call, and on this platform it is
    // the only source of names: teach the tables here too, so a flow carries a
    // name even in a run whose probe rounds never confirm an address.
    seed_pins();
    if !crate::os::is_admin() {
        return Err(format!(
            "needs root: {capture} capture creates a utun and installs routes; re-run with sudo"
        ));
    }
    // A second capture client does not coexist with the first: both want the
    // same half-defaults, and the loser's flows are handed to the winner's utun.
    // The refusal happens here, before the utun or any route exists, and names
    // the route that proves it.
    if capture == Capture::All {
        if let Some(why) = foreign_tun() {
            return Err(why);
        }
    }
    // Whatever a killed run left behind goes first. Its exemption `/32`s stand
    // on the physical NIC, so they outlive the process that installed them; the
    // journal is the only record of which ones were ours.
    for note in crate::route_journal::sweep(Some(std::time::Instant::now() + STARTUP_SWEEP_BUDGET)) {
        eprintln!("relay-mac: {note}");
    }
    // Opening a device and installing a route is neither instant nor free; a
    // watchdog reading silence as a hang must see this attempt start.
    note_progress();

    let tun = Utun::open().map_err(|e| format!("utun open failed: {e}"))?;
    let name = tun.name().to_string();
    let ifindex = tun
        .ifindex()
        .map_err(|e| format!("if_nametoindex({name}): {e}"))?;
    let address = match capture {
        Capture::Prefix(scope) => scope.first_host(),
        Capture::All => TAKEOVER_LOCAL,
    };
    tun.configure(address, 32)
        .map_err(|e| format!("ifconfig {name}: {e} (needs root)"))?;

    let mut route = RouteGuard::default();
    let shared = Arc::new(Shared::default());
    let (exempt, egress, applied) = match capture {
        Capture::Prefix(scope) => {
            let installed = Installed {
                dst: IpAddr::V4(scope.addr),
                len: scope.len,
                ifindex,
                gateway: None,
            };
            route
                .take(installed)
                .map_err(|e| format!("route add {scope} -> {name}: {e}"))?;
            // The egress index is the interface the machine's own default route
            // names — the physical NIC. It must never be this utun: the index is
            // what a pinned dial is bound to, and binding to our own device sends
            // the dial back into the stack that is deciding it.
            let egress = match crate::os::default_route() {
                Ok(physical) => physical.index,
                Err(e) => {
                    eprintln!(
                        "relay-mac: no default route names an egress interface ({e}); \
                         direct dials stay unpinned"
                    );
                    0
                }
            };
            (HashSet::new(), egress, None)
        }
        Capture::All => match install_takeover(&mut route, &tun) {
            Ok(takeover) => {
                // The flows and the refresh hook read this set, and the first
                // flow can be accepted the moment the capture routes answer:
                // publish before the panel is told the machine is captured.
                publish_exempts(&takeover.exempt, takeover.target);
                // A subscription that landed while this install was running was
                // refused by the refresh hook (no live set yet), so its nodes
                // have no `/32`. The install read the list before that publish;
                // this closes the window instead of leaving those flows to fail
                // with "no exemption".
                let added = refresh_exempts(&crate::live_nodes());
                if added > 0 {
                    eprintln!(
                        "relay-mac: takeover: {added} address(es) from a subscription that landed mid-install are now exempt"
                    );
                }
                (takeover.exempt, takeover.egress, Some(takeover.applied))
            }
            Err(e) => {
                // A half-taken-over machine is the one outcome this design
                // refuses to leave behind: everything this run installed goes,
                // and the utun follows it.
                for failure in route.delete() {
                    eprintln!("relay-mac: {failure}");
                }
                // The IPv6 capture rows are the run's as much as the guard's, and a
                // takeover that stopped here must not leave them capturing v6 over a
                // network it never finished arming.
                for failure in remove_v6_capture("未接管") {
                    eprintln!("relay-mac: {failure}");
                }
                for failure in close_generation() {
                    eprintln!("relay-mac: {failure}");
                }
                return Err(e);
            }
        },
    };

    // The routes are what makes the capture real, so from here until the guard
    // drops, `/api/state` has to say `tun: true`: without it the panel reported
    // "not capturing" over a machine whose packets were being captured, and the
    // probe gate (`takeover_up && egress_if != 0`) stayed inert.
    crate::mark_takeover(true);
    crate::set_egress_if(egress);
    match capture {
        Capture::Prefix(scope) => eprintln!(
            "relay-mac: capturing {scope} via {name} (ifindex {ifindex}), address {address}/32, egress ifindex {egress}"
        ),
        Capture::All => eprintln!(
            "relay-mac: taking over {capture} via {name} (ifindex {ifindex}), address {address}/32, egress ifindex {egress}, {} exempt address(es)",
            exempt.len()
        ),
    }
    // The capture is up and the pin is set, so the tick that keeps the physical
    // path on the network the machine is actually using can start: a takeover
    // that pinned every dial to `en0` at 09:00 must not still be pinning them
    // there after the laptop walked over to the Ethernet dock.
    if let Some(applied) = applied {
        start_net_watch(
            applied,
            shared.clone(),
            UtunRef {
                name: name.clone(),
                ifindex,
            },
        );
    }
    note_progress();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    let outcome = runtime.block_on(core(tun, capture, args.seconds, shared.clone(), &mut route));

    // `core` deletes the routes at the end of the data path, while the device is
    // still alive. A run that ended before reaching that point leaves the guard
    // armed, and this is the only chance left to clean up after it.
    for failure in route.delete() {
        shared.note_error(failure);
    }
    // The IPv6 capture rows with them: a rebind may have installed a different set of
    // rows on a different network since the guard was last armed, and this run owns
    // whatever is in there now.
    for failure in remove_v6_capture("未接管") {
        shared.note_error(failure);
    }
    // The physical path the capture stood on, whatever network that was by the
    // end of the run.
    for failure in close_generation() {
        shared.note_error(failure);
    }
    // The refresh's own `/32`s are not in the guard: the live set owns them, and
    // it ends here, after the routes the guard installed are already gone.
    for failure in close_exempts() {
        shared.note_error(failure);
    }
    // The routes are the part the watchdog sweeps for: a step that landed is
    // progress, whether or not it was the last one.
    note_progress();
    // Unwinds the reader thread's device and closes the utun. Must not happen
    // inside a runtime context, and this function is called from a plain thread.
    // Dropping the runtime also waits for any in-flight direct dial, which is
    // bounded by the dial budget.
    drop(runtime);
    note_progress();
    drop(route);

    if let Err(e) = outcome {
        return Err(e);
    }
    let report = shared.report();
    for line in report.summary() {
        eprintln!("{line}");
    }
    Ok(report)
}

/// Builds the stack, feeds it captured frames, and hands accepted streams to the
/// per-flow path until the run ends.
async fn core(
    tun: Utun,
    capture: Capture,
    seconds: u64,
    shared: Arc<Shared>,
    route: &mut RouteGuard,
) -> Result<(), String> {
    let mtu = tun.mtu();
    // `Utun::open` leaves the descriptor blocking; a park in `read(2)` would
    // hold `device` and stall every reply, and `reader.join()` below would wait
    // for traffic that may never come.
    tun.set_nonblocking(true)
        .map_err(|e| format!("utun set_nonblocking: {e}"))?;
    let (stack, runner, _udp, tcp_listener) = StackBuilder::default()
        .enable_tcp(true)
        .enable_icmp(true)
        .enable_udp(false)
        // 1280 is the IPv6 minimum, and the same MTU `Utun::configure` writes:
        // the stack must never emit a frame the interface would fragment.
        .mtu(mtu)
        .stack_buffer_size(1024)
        .tcp_buffer_size(1024)
        .tcp_recv_buffer_size(TCP_WINDOW)
        .tcp_send_buffer_size(TCP_WINDOW)
        .build()
        .map_err(|e| format!("netstack: {e}"))?;
    let Some(mut listener) = tcp_listener else {
        return Err("netstack returned no tcp listener".to_string());
    };
    if let Some(runner) = runner {
        tokio::spawn(runner);
    }
    let (mut stack_sink, mut stack_stream) = stack.split();

    // utun -> netstack. The device has no readiness hook, so a blocking reader
    // thread feeds a bounded queue; a full queue drops the frame and counts it
    // (`netstack` retransmits, the machine does not grow).
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(RX_QUEUE_CAPACITY);
    let device = Arc::new(Mutex::new(tun));
    // Tell the reader thread to stop; set by the accept loop and by a dead plane.
    let stop = Arc::new(AtomicBool::new(false));
    // The data plane died underneath the accept loop: replies can no longer
    // reach the machine, so the run must end instead of capturing into a void.
    let plane_failed = Arc::new(AtomicBool::new(false));

    let reader = {
        let device = device.clone();
        let shared = shared.clone();
        let stop = stop.clone();
        let plane_failed = plane_failed.clone();
        // `read_frame` reads the 4-byte address-family header and the payload
        // into one buffer, so the buffer is the MTU *plus* the header. An
        // MTU-sized buffer would truncate every full-sized packet.
        let capacity = mtu + HEADER_LEN;
        std::thread::Builder::new()
            .name("relay-mac-rx".to_string())
            .spawn(move || {
                let mut buf = vec![0u8; capacity];
                while !stop.load(Ordering::Relaxed) && !crate::stop_requested() {
                    let read = {
                        let mut tun = device.lock().unwrap_or_else(|e| e.into_inner());
                        tun.read_packet(&mut buf)
                    };
                    match read {
                        Ok((_family, len)) => {
                            if len == 0 {
                                continue;
                            }
                            shared.captured.fetch_add(1, Ordering::Relaxed);
                            match tx.try_send(buf[..len].to_vec()) {
                                Ok(()) => {}
                                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                    crate::note_rx_dropped();
                                }
                                // The stack is gone: the run can no longer
                                // forward, and the accept loop has to hear it.
                                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => break,
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Err(e) => {
                            shared.note_error(format!("utun read failed: {e}"));
                            plane_failed.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                }
            })
            .map_err(|e| format!("reader thread: {e}"))?
    };

    {
        let shared = shared.clone();
        let plane_failed = plane_failed.clone();
        tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if stack_sink.send(frame).await.is_err() {
                    shared.note_error("netstack stopped consuming captured frames".to_string());
                    break;
                }
            }
            // The capture side is gone (the reader ended or the stack closed):
            // no frame can reach netstack again, so the accept loop must stop
            // taking flows instead of holding sockets nothing will answer on.
            plane_failed.store(true, Ordering::Relaxed);
        });
    }

    // netstack -> utun.
    {
        let device = device.clone();
        let shared = shared.clone();
        let plane_failed = plane_failed.clone();
        tokio::spawn(async move {
            while let Some(Ok(frame)) = stack_stream.next().await {
                if let Err(e) = write_frame(&device, &frame).await {
                    shared.note_error(format!("utun write failed: {e}"));
                    plane_failed.store(true, Ordering::Relaxed);
                    break;
                }
            }
            // Replies can no longer reach the machine. A live accept loop over a
            // dead device sounds healthier than it is.
            plane_failed.store(true, Ordering::Relaxed);
        });
    }

    let deadline = (seconds > 0)
        .then(|| tokio::time::Instant::now() + Duration::from_secs(seconds));
    // Accepted flows own a netstack socket pair each, so an unbounded accept
    // loop is an unbounded allocation even with 64 KiB windows.
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_FLOWS));

    while !crate::stop_requested() {
        if plane_failed.load(Ordering::Relaxed) {
            break;
        }
        if deadline.is_some_and(|at| tokio::time::Instant::now() >= at) {
            break;
        }
        let accept = tokio::time::timeout(Duration::from_millis(500), listener.next()).await;
        match accept {
            Ok(Some((stream, _local, _remote))) => {
                let permit = match slots.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        // At the cap a new flow is refused before a socket
                        // buffer is allocated; the client reconnects.
                        shared.rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                };
                shared.accepted.fetch_add(1, Ordering::Relaxed);
                let shared = shared.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_flow(stream, capture, shared).await;
                });
            }
            Ok(None) => break,
            // A tick, not an accept: re-check the stop flags above.
            Err(_) => {}
        }
    }

    stop.store(true, Ordering::Relaxed);
    // The network watcher goes before the routes: a tick landing between the
    // delete and the guard's drop would put a generation back behind a teardown
    // that had already swept it.
    stop_net_watch();
    // The reader only ever parks in a 1 ms sleep or a non-blocking read, so this
    // join is bounded; not joining would leak a utun per relay restart.
    let _ = reader.join();
    // Delete the routes here, before this function lets `device` go: a delete
    // that runs after the utun is gone can only confirm what the kernel did with
    // the interface, and reports "No such device" for a teardown that worked.
    for failure in route.delete() {
        shared.note_error(failure);
    }
    // The IPv6 half of the capture goes with it, wherever a rebind left its rows.
    for failure in remove_v6_capture("未接管") {
        shared.note_error(failure);
    }
    // The routes were the capture: a panel that still read `tun: true` would be
    // describing a table this process has already restored. The guard's drop
    // repeats this for every early return.
    crate::mark_takeover(false);
    Ok(())
}

/// Writes one netstack frame back through the utun. A non-blocking device reports
/// a full buffer as `EWOULDBLOCK`; a few short retries separate backpressure from
/// a dead device.
async fn write_frame(device: &Mutex<Utun>, frame: &[u8]) -> io::Result<()> {
    let family = family_of(frame).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "netstack produced a frame that is neither IPv4 nor IPv6",
        )
    })?;
    let mut attempt = 0;
    loop {
        let written = {
            let mut tun = device.lock().unwrap_or_else(|e| e.into_inner());
            tun.write_packet(family, frame)
        };
        match written {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && attempt < WRITE_ATTEMPTS => {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// One accepted stream: build the flow context the Windows relay builds, run the
/// same three-stage pipeline, and act on its answer.
///
/// Every observation the Windows relay makes at a point in a flow is made at the
/// same point here: the smart hit in front of the pipeline, the stage and kind
/// counters in [`crate::runtime`], the live byte registry, the per-flow record,
/// the dial's health note and the smart row's passive sample. The transports in
/// the legs below are the only place the two data paths differ.
async fn handle_flow(
    mut stream: netstack_smoltcp::tcp::TcpStream,
    capture: Capture,
    shared: Arc<Shared>,
) {
    // netstack exposes the stream from its own side: local is the captured
    // client socket (`client_src`), remote is the address the client dialled.
    let client_src = *stream.local_addr();
    let target = *stream.remote_addr();
    // Passive sampling needs one total for this flow; every existing timer starts
    // at a dial attempt, not at accept.
    let t_flow = std::time::Instant::now();
    let routing = crate::routing::routing_snapshot();
    // One routing snapshot for this flow: the policy rules and the smart model
    // are exactly the pair that was installed together, as on Windows.
    let smart = routing
        .smart
        .has_entries()
        .then(|| Arc::clone(&routing.smart));
    // A domain rule needs a name before the decision, and a process rule needs
    // the owner of the captured source port. Neither is paid for unless the
    // installed pipeline can use it — or smart routing has any entry, which is
    // the same gate the Windows relay applies.
    let wants_domains = routing.pipeline.uses_domains() || smart.is_some();
    let mut early = Vec::new();
    let domain = if wants_domains {
        let (domain, head) = learn_domain(
            &mut stream,
            target,
            &routing.pipeline,
            smart.as_deref(),
        )
        .await;
        early = head;
        domain
    } else {
        None
    };
    // Attribution asks the connection table about the address the *application*
    // dialled. `target` is exactly that, and it stays that: the only address
    // this leg rewrites is its own dial target (`direct_dial_target`, TEST-NET-3
    // to the stand-in host below), and the app's socket row still carries the
    // original destination. Asking the table for the substituted one can never
    // match.
    let app = routing
        .pipeline
        .uses_processes()
        .then(|| app_for(client_src.port(), target));
    let flow = sv_rules::FlowCtx {
        dst: Some(target),
        src: Some(client_src),
        proto: sv_rules::Proto::Tcp,
        domain: domain.clone(),
        app_name: app.clone(),
        // The connection table carries a process name, not its path; a path
        // condition matches nothing here rather than matching the wrong file.
        app_path: None,
    };
    // A smart hit owns the flow and is judged before the gates run, so the
    // pipeline never sees it; the configured entry name is what the passive
    // sample has to key, not the name this path learned for the address.
    let smart_hit = match (smart.as_deref(), domain.as_deref()) {
        (Some(model), Some(name)) => crate::smart::hit(model, name),
        _ => None,
    };
    let smart_entry = match (smart_hit.as_ref(), smart.as_deref()) {
        (Some(hit), Some(model)) => model.domains.get(hit.entry),
        _ => None,
    };
    let passive_domain = smart_entry.map(|entry| entry.domain.clone());
    // The Windows relay's decision sequence, in its order and with its inputs:
    // the pipeline answers, `resolve_action` reads that answer against the live
    // node list and the installed groups, and a tunnel they cannot serve becomes
    // a direct flow. This path has no rule of its own about nodes, groups or
    // degradation; only the transports below differ.
    let nodes = crate::live_nodes();
    let groups = crate::select::installed_groups();
    let mut trace = crate::decision::route_flow(
        smart_hit,
        || routing.pipeline.eval(&flow),
        || routing.pipeline.eval_decide(&flow),
    );
    let mut action = crate::decision::resolve_action(&trace.decision, &nodes, &groups);
    if action == sv_rules::Action::Direct
        && matches!(trace.decision, sv_rules::pipeline::Decision::Tunnel(_))
    {
        if let sv_rules::pipeline::Decision::Tunnel(group) = trace.decision {
            tracing::info!(
                "relay-mac: tunnel {group} has no usable node: {client_src} -> {target} goes direct"
            );
        }
        crate::decision::degrade_to_direct(&mut trace);
    }
    // The effective action is what matters: a tunnel decision that degraded to
    // direct still has to honour the families the smart row selected.
    action = crate::decision::refuse_unselected_family(action, smart_entry, target, &mut trace);
    tracing::info!(
        "relay-mac: {client_src} -> {target} => {action:?} app={} [{}]",
        // `-` is "not consulted": a policy with no process rule skips the table
        // read, and printing `unknown` for it would report a failed lookup that
        // never ran (`unknown` stays reserved for "read, and no row matched").
        app.as_deref().unwrap_or("-"),
        trace.steps.join(" | ")
    );

    // Both legs report the bytes they carried, so the flow's record and the
    // runtime's counters are booked with the same totals the live registry saw.
    // The domain peek consumed the start of the client stream. Every forwarding
    // arm reads through this prefix first, so those bytes are neither lost nor
    // sent twice.
    let stream = Prefixed::new(early, stream);
    let (piped_in, piped_out) = match action {
        sv_rules::Action::Reject => {
            shared.rejected.fetch_add(1, Ordering::Relaxed);
            refused_flow(target);
            // No byte is written: the client sees the connection die, which is
            // what "blocked" means.
            close_without_answer(stream).await;
            (0, 0)
        }
        // The group's dial order, built from the list the action was decided
        // against: `tunnel_leg` owns the dial and both counters.
        sv_rules::Action::Proxy(group) => tunnel_leg(
            stream,
            target,
            group,
            &nodes,
            capture,
            passive_domain.as_deref(),
            t_flow,
            &mut trace,
            shared,
        )
        .await,
        sv_rules::Action::Direct => match direct_dial_target(capture, target) {
            Ok(dial) => direct_leg(
                stream,
                target,
                dial,
                passive_domain.as_deref(),
                t_flow,
                &mut trace,
                shared,
            )
            .await,
            // The one destination this leg cannot reach is refused instead of
            // dialled: the dial would enter our own utun and start the same
            // flow again. Counted as not carried, and named once in the report.
            Err(why) => {
                shared.rejected.fetch_add(1, Ordering::Relaxed);
                shared.note_error(why.clone());
                trace.steps.push(why);
                refused_flow(target);
                close_without_answer(stream).await;
                (0, 0)
            }
        },
    };
    // One record per finished flow: this is where the panel's stage counters,
    // decision counts and trace ring come from.
    crate::decision::record_flow(&trace, &target.to_string(), 1, piped_in, piped_out);
}

/// The per-flow record for a flow the policy refused before a socket existed:
/// no dial was measured, the row says `rejected`, exactly as the Windows relay
/// writes it.
fn refused_flow(target: SocketAddr) {
    let at = std::time::Instant::now();
    crate::flows::note(
        target.to_string(),
        crate::flows::FlowStat {
            dial_ms: None,
            via: "reject",
            ttfb_ms: None,
            outcome: "rejected",
            at,
            rtt_ms: None,
            retrans: None,
            in_flight: None,
            // Blocked before a socket existed: the flow ended without ever
            // opening.
            last_activity: at,
            state: "closed",
            reset_reason: None,
        },
    );
}

/// The address a direct flow really dials.
///
/// Scoped: a destination inside the captured prefix cannot leave this process's
/// own route, so an in-prefix dial would be handed straight back to our own
/// utun, whose stack accepts it and evaluates the same policy again — a
/// self-amplifying loop, not a slow flow. TEST-NET-3 is a documentation range
/// with no listener and uses the scoped test's stand-in host, exactly as the
/// Windows scoped path does; every other in-prefix destination is refused.
///
/// Takeover: the whole space is captured, so there is no in-prefix substitution
/// to make and a refusal here would refuse every direct flow the policy names.
/// The dial is the destination itself, and the pin is the loop guard: a socket
/// bound to the physical interface resolves the route in that interface's scope,
/// so it leaves through the physical NIC instead of entering the utun that is
/// deciding it.
fn direct_dial_target(capture: Capture, target: SocketAddr) -> Result<SocketAddr, String> {
    let Capture::Prefix(scope) = capture else {
        return Ok(target);
    };
    let IpAddr::V4(dst) = target.ip() else {
        // A v4 scope never routed an IPv6 destination here, and the v4 route
        // cannot steal it: it leaves the way it came in.
        return Ok(target);
    };
    if !in_prefix(scope, dst) {
        return Ok(target);
    }
    if is_test_net_3(dst) {
        return Ok(SocketAddr::from(([1, 1, 1, 1], 80)));
    }
    Err(format!(
        "direct dial {target} would loop back into the captured {scope}: the scoped dial is unpinned, so the destination must stay outside the capture"
    ))
}

fn in_prefix(scope: ScopedPrefix, addr: Ipv4Addr) -> bool {
    inside_prefix(scope.addr, scope.len, addr)
}

/// RFC 5737's TEST-NET-3: documentation only, so no listener can ever answer.
fn is_test_net_3(addr: Ipv4Addr) -> bool {
    addr.octets()[..3] == [203, 0, 113]
}

/// Dials the client's destination and copies both ways until one side closes.
///
/// The leg answers with the bytes it carried, so the caller books the flow's
/// record and the runtime's counters from the same numbers the live registry saw.
async fn direct_leg<S>(
    stream: S,
    target: SocketAddr,
    dial: SocketAddr,
    passive_domain: Option<&str>,
    t_flow: std::time::Instant,
    trace: &mut sv_rules::pipeline::Trace,
    shared: Arc<Shared>,
) -> (u64, u64)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // The direct dial leaves through the physical interface: `dial_out` pins the
    // socket to the egress index this relay chose. With the takeover's capture
    // in place an unpinned dial is handed straight to our own utun; the pin is
    // what makes this leg reach the internet instead of looping.
    let budget = DIRECT_DIAL_BUDGET;
    let t_dial = std::time::Instant::now();
    let dialed = tokio::time::timeout(
        budget + Duration::from_millis(500),
        tokio::task::spawn_blocking(move || crate::dial_out(dial, budget)),
    )
    .await;
    let dialed = match dialed {
        Ok(Ok(Ok(stream))) => Ok(stream),
        Ok(Ok(Err(e))) => Err(format!("direct dial {target} (as {dial}) failed: {e}")),
        Ok(Err(e)) => Err(format!("direct dial task for {target} failed: {e}")),
        Err(_) => Err(format!(
            "direct dial {target} timed out after {} ms",
            budget.as_millis()
        )),
    };
    let upstream = match dialed {
        Ok(upstream) => upstream,
        Err(why) => {
            // The policy said direct and the dial did not complete: the flow's own
            // record and the smart row's window both have to see it, exactly as the
            // Windows direct arm reports it.
            shared.note_error(why.clone());
            trace.steps.push(why);
            let dial_ms = crate::decision::elapsed_ms(t_dial);
            let at = std::time::Instant::now();
            crate::flows::note(
                target.to_string(),
                crate::flows::FlowStat {
                    dial_ms: Some(dial_ms),
                    via: "direct",
                    ttfb_ms: None,
                    outcome: "dial_failed",
                    at,
                    // The dial never completed, so there is no connection to
                    // describe.
                    rtt_ms: None,
                    retrans: None,
                    in_flight: None,
                    last_activity: at,
                    state: "closed",
                    reset_reason: None,
                },
            );
            crate::decision::note_passive(
                passive_domain,
                crate::probe::now_ms(),
                dial_ms,
                crate::decision::elapsed_ms(t_flow),
                0,
                0,
                true,
            );
            return (0, 0);
        }
    };
    // `from_std` refuses a blocking socket; the dial leaves it blocking.
    if let Err(e) = upstream.set_nonblocking(true) {
        shared.note_error(format!("direct dial {dial}: set_nonblocking: {e}"));
        return (0, 0);
    }
    let mut upstream = match tokio::net::TcpStream::from_std(upstream) {
        Ok(stream) => stream,
        Err(e) => {
            shared.note_error(format!("direct dial {dial}: register: {e}"));
            return (0, 0);
        }
    };
    // The dial cost, captured before any transfer time, goes into the flow record
    // now: a long download has to show its latency while it is still open.
    let dial_ms = crate::decision::elapsed_ms(t_dial);
    let at = std::time::Instant::now();
    crate::flows::note(
        target.to_string(),
        crate::flows::FlowStat {
            dial_ms: Some(dial_ms),
            via: "direct",
            ttfb_ms: None,
            outcome: "open",
            at,
            // Nothing sampled yet: the flow has only just been dialled. This leg
            // has no TCP_INFO sampler, so it reports an absence, never zeroes.
            rtt_ms: None,
            retrans: None,
            in_flight: None,
            last_activity: at,
            state: "open",
            reset_reason: None,
        },
    );
    shared.carried_direct();
    tracing::debug!(
        "relay-mac: direct {target} via {dial} (egress ifindex {})",
        crate::egress_if()
    );
    // The flow is registered while it runs — that is the live byte total the panel
    // reads — and the guard takes it out of the registry when this leg ends.
    let (live_id, live) = crate::live::register();
    let _live = crate::live::LiveGuard::new(live_id);
    let mut stream = crate::live::Counted::new(stream, live.clone());
    // A reset mid-copy is ordinary internet weather, not a relay failure: the
    // flow is over and the client's app decides what to do about it.
    let copied = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
    match &copied {
        Ok((from_client, to_client)) => tracing::debug!(
            "relay-mac: direct {target} done, in={from_client} out={to_client}"
        ),
        Err(e) => tracing::debug!("relay-mac: direct {target} ended: {e}"),
    }
    // One finalize for both endings. The bytes come from `live`, not from the
    // copy, and the verdict is the shared one the node leg uses too.
    let (from_client, to_client) = live.totals();
    let (state, outcome) = crate::decision::copy_verdict(&copied, from_client, to_client);
    let at = std::time::Instant::now();
    crate::flows::note(
        target.to_string(),
        crate::flows::FlowStat {
            dial_ms: Some(dial_ms),
            via: "direct",
            ttfb_ms: None,
            outcome,
            at,
            rtt_ms: None,
            retrans: None,
            in_flight: None,
            last_activity: at,
            state,
            reset_reason: None,
        },
    );
    crate::decision::note_passive(
        passive_domain,
        crate::probe::now_ms(),
        dial_ms,
        crate::decision::elapsed_ms(t_flow),
        from_client,
        to_client,
        false,
    );
    (from_client, to_client)
}

/// The node leg's dial: TLS to `node`, the trojan header for `target`, and
/// nothing else. The byte copy belongs to [`tunnel_leg`], and the counting to
/// [`tunnel_attempt`].
///
/// The address is resolved here and pinned into the endpoint, exactly as the
/// Windows leg pins the address its own /32 host route was verified for: a
/// second lookup inside `open_tunnel` could pick a different record than the one
/// this path checked. `target` is the destination the client dialled — never the
/// direct leg's TEST-NET-3 substitute: the node, not this machine, has to reach
/// it.
async fn tunnel_dial(
    node: &sv_model::Node,
    target: SocketAddr,
    capture: Capture,
) -> io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    tokio::time::timeout(
        TUNNEL_DIAL_BUDGET,
        tunnel_dial_within(node, target, capture),
    )
    .await
    .unwrap_or_else(|_| {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "node answered nothing in {} ms",
                TUNNEL_DIAL_BUDGET.as_millis()
            ),
        ))
    })
}

/// [`tunnel_dial`] inside the budget: resolve the node once, refuse an address
/// the capture would swallow, then dial the checked address.
async fn tunnel_dial_within(
    node: &sv_model::Node,
    target: SocketAddr,
    capture: Capture,
) -> io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((node.server.as_str(), node.port))
        .await
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("resolve node {} ({}): {e}", node.name, node.server),
            )
        })?
        .collect();
    // The live set, not the one the takeover installed: a refresh may have
    // added this very node after the capture went up.
    let exempt = exempt_snapshot();
    let addr = node_dial_addr(capture, &node.name, &addrs, &exempt)
        .map_err(|why| io::Error::new(io::ErrorKind::AddrNotAvailable, why))?;
    let ep = sv_out::Endpoint {
        server: &node.server,
        addr: Some(addr),
        port: node.port,
        sni: &node.sni,
        password: &node.password,
        skip_cert_verify: node.skip_cert_verify,
    };
    sv_out::open_tunnel(&ep, &sv_out::Target::Ip(target)).await
}

/// The node address this path may dial: the first resolved one an unpinned dial
/// cannot hand back to our own utun.
///
/// The node dial is not pinned — the exchanger's TLS client owns its own socket
/// — so its address has to be one the capture leaves alone: outside the scoped
/// prefix, or on the takeover's exemption list (or loopback/link-local, which
/// never enter a TUN). An address inside the capture is refused: the handshake
/// would "succeed" against a flow nobody forwards, or recurse. The error names
/// the node and the address, so the report says which configuration to fix.
fn node_dial_addr(
    capture: Capture,
    node: &str,
    addrs: &[SocketAddr],
    exempt: &HashSet<IpAddr>,
) -> Result<SocketAddr, String> {
    let loops = |addr: &SocketAddr| captured(capture, addr.ip(), exempt);
    if let Some(addr) = addrs.iter().find(|addr| !loops(addr)) {
        return Ok(*addr);
    }
    if addrs.is_empty() {
        return Err(format!("node {node} resolved to no address"));
    }
    let list = addrs
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    Err(match capture {
        Capture::Prefix(scope) => format!(
            "node {node}'s address {list} is inside the captured {scope}: the unpinned dial would loop into our own utun"
        ),
        Capture::All => format!(
            "node {node}'s address {list} has no exemption from the takeover's capture: the unpinned dial would loop into our own utun"
        ),
    })
}

/// Opens the node leg once and books exactly one outcome, so one flow can never
/// be counted as both carried and failed. One info line per attempt: which node,
/// which destination, and how it ended. Callers that treat an error differently
/// still get the real error back, never a summary of it.
async fn tunnel_attempt(
    node: &sv_model::Node,
    target: SocketAddr,
    capture: Capture,
    max_ms: u32,
    t_dial: std::time::Instant,
    shared: &Shared,
) -> io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    match tunnel_dial(node, target, capture).await {
        Ok(upstream) => {
            shared.tunnel_ok.fetch_add(1, Ordering::Relaxed);
            // The node's ranking learns from real flows, not from probes alone:
            // the dial's cost, measured on the caller's `t_dial` clock, goes to the
            // same health notes the Windows leg writes.
            let dial_ms = crate::decision::elapsed_ms(t_dial);
            let token = crate::health::endpoint_fp(node);
            crate::health::note_ok(&node.name, token, dial_ms as f64);
            crate::health::note_flow_latency(&node.name, token, dial_ms, max_ms);
            tracing::info!("relay-mac: tunnel_ok node={} target={target}", node.name);
            Ok(upstream)
        }
        Err(e) => {
            shared.tunnel_failed.fetch_add(1, Ordering::Relaxed);
            // A dial that did not complete is evidence about this endpoint's
            // fingerprint, and the trouble count is the shared one.
            crate::health::note_fail(&node.name, crate::health::endpoint_fp(node));
            crate::health::bump_trouble_for(&node.name);
            shared.note_error(format!("tunnel via {} to {target} failed: {e}", node.name));
            tracing::info!(
                "relay-mac: tunnel_failed node={} target={target}: {e}",
                node.name
            );
            Err(e)
        }
    }
}

/// Closes a flow this relay will not carry, without writing a byte to it.
///
/// netstack hands the stream over on the client's SYN, before the handshake has
/// completed, and the runner honours a close only once the socket is
/// ESTABLISHED: a close requested earlier is consumed and the client is left
/// waiting for its own timeout instead of seeing the connection end. The first
/// read is how this side learns the handshake landed — bytes can only arrive on
/// an established socket — and a client that sends nothing first is closed once
/// [`CLOSE_SETTLE`] has given the handshake time to complete.
async fn close_without_answer<S>(mut stream: S)
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut first = [0u8; 1];
    // Discarded: the client's request has nowhere to go on this path. The
    // elapsed outcome is not acted on — either way the stream is dropped next.
    let _ = tokio::time::timeout(CLOSE_SETTLE, stream.read(&mut first)).await;
    // Dropping is the close: the runner FINs the write half, and the reaped
    // socket no longer sits in the stack until its two-hour timeout.
}

/// Carries one flow through the dial order of the group the shared decision
/// named, and nothing else.
///
/// `nodes` is the live list the action was decided against, and `group` is a
/// `Proxy(group)` answer: the shared rule only produces one when that group's
/// dial order is non-empty, so "which node?" is not a policy question here. The
/// order is the selector's, walked in order and bounded exactly as the Windows
/// leg walks it.
///
/// Every way this leg cannot carry the flow ends here: a dial that fails moves
/// on to the next candidate, and an order with nothing left ends the client's
/// connection through [`close_without_answer`] — it never receives a byte of a
/// response. The crate has no abort hook, so a RST cannot be forced; the close
/// is a FIN once the handshake has settled.
async fn tunnel_leg<S>(
    stream: S,
    target: SocketAddr,
    group: u16,
    nodes: &[sv_model::Node],
    capture: Capture,
    passive_domain: Option<&str>,
    t_flow: std::time::Instant,
    trace: &mut sv_rules::pipeline::Trace,
    shared: Arc<Shared>,
) -> (u64, u64)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let picks = crate::select::flow_order_from(group as usize, nodes);
    // The node's own latency budget is the group's slowest verified dial: the
    // same number the Windows leg hands to `health::note_flow_latency`.
    let max_ms = crate::select::group_max_ms(group as usize);
    let mut last_dial_ms = 0u32;
    for node in picks
        .iter()
        .take(crate::decision::MAX_FLOW_NODE_ATTEMPTS)
    {
        let t_dial = std::time::Instant::now();
        let dialed = tunnel_attempt(node, target, capture, max_ms, t_dial, &shared).await;
        let dial_ms = crate::decision::elapsed_ms(t_dial);
        let mut upstream = match dialed {
            Ok(upstream) => upstream,
            Err(_) => {
                // The real dial error is already logged and counted; the next
                // candidate is this same flow's fallback, as on Windows.
                last_dial_ms = dial_ms;
                continue;
            }
        };
        // Which node carried the flow is part of the flow's own evidence, and the
        // dial cost is published now: a long-lived flow has to show its latency
        // while it is still open, not only after it closes.
        trace.steps.push(format!("节点 {}", node.name));
        let at = std::time::Instant::now();
        crate::flows::note(
            target.to_string(),
            crate::flows::FlowStat {
                dial_ms: Some(dial_ms),
                via: "node",
                ttfb_ms: None,
                outcome: "open",
                at,
                // A node tunnel is not our own TCP endpoint and this build has no
                // sampler for it, so there is no kernel sample to report.
                rtt_ms: None,
                retrans: None,
                in_flight: None,
                last_activity: at,
                state: "open",
                reset_reason: None,
            },
        );
        // The flow is registered while it runs, and the guard takes it out of the
        // live registry when this leg ends, whichever way it ended.
        let (live_id, live) = crate::live::register();
        let _live = crate::live::LiveGuard::new(live_id);
        let mut stream = crate::live::Counted::new(stream, live.clone());
        let copied = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        // A copy error is recorded, not blamed: a browser closing the tab also
        // surfaces as a broken pipe, and parking a healthy node costs more than
        // missing one bad flow.
        if let Err(e) = &copied {
            trace.steps.push(format!("节点 {} 传输中断：{e}", node.name));
        }
        match &copied {
            Ok((from_client, to_client)) => tracing::debug!(
                "relay-mac: tunnel {target} via {} done, in={from_client} out={to_client}",
                node.name
            ),
            Err(e) => tracing::debug!(
                "relay-mac: tunnel {target} via {} ended: {e}",
                node.name
            ),
        }
        // One finalize for both endings. The bytes come from `live`, not from the
        // copy, and the verdict is the shared one the direct leg uses too.
        let (from_client, to_client) = live.totals();
        let (state, outcome) = crate::decision::copy_verdict(&copied, from_client, to_client);
        let at = std::time::Instant::now();
        crate::flows::note(
            target.to_string(),
            crate::flows::FlowStat {
                dial_ms: Some(dial_ms),
                via: "node",
                ttfb_ms: None,
                outcome,
                at,
                rtt_ms: None,
                retrans: None,
                in_flight: None,
                last_activity: at,
                state,
                reset_reason: None,
            },
        );
        crate::decision::note_passive(
            passive_domain,
            crate::probe::now_ms(),
            dial_ms,
            crate::decision::elapsed_ms(t_flow),
            from_client,
            to_client,
            false,
        );
        return (from_client, to_client);
    }
    // Every candidate's dial failed, so the flow is a real path rejection for this
    // route and the smart row's window has to see it.
    crate::decision::note_passive(
        passive_domain,
        crate::probe::now_ms(),
        last_dial_ms,
        crate::decision::elapsed_ms(t_flow),
        0,
        0,
        true,
    );
    close_without_answer(stream).await;
    (0, 0)
}

/// Publishes the pins the hosts writer just wrote.
///
/// A pinned destination is a name the machine resolved through the managed
/// block, so the reverse lookup is evidence, not a guess. `crate::set_pinned_names`
/// owns the rules: every address a name used to have is dropped before the new
/// one goes in, and names the block no longer holds are taken back out of both
/// tables. Both the startup seed and each successful sync feed through here.
pub(crate) fn note_pins(pins: &[crate::hosts_file::WrittenPin]) {
    crate::set_pinned_names(pins);
}

/// Feeds the pin set that already exists when this relay starts.
///
/// The CLI's startup sync publishes its outcome before [`run`] is reached, so
/// the first captured flow must already see those names even if no sync runs
/// while the relay is up. Only an outcome that wrote nothing is skipped: its
/// records are the ones still on disk and the names already in the tables
/// describe those. A write whose flush then failed still moved the records, so
/// its names are fed like a clean round's.
pub(crate) fn seed_pins() {
    if let Some(outcome) = crate::hosts_sync::last_outcome() {
        crate::hosts_sync::publish_pins(&outcome);
    }
}

/// Maximum client bytes read to learn a TLS SNI or HTTP Host. One bounded read
/// keeps server-first protocols from holding a flow indefinitely; [`Prefixed`]
/// replays every consumed byte before the stream continues.
const DOMAIN_PEEK_BYTES: usize = 4096;

/// A name already learned for this destination, but only when the installed
/// policy or smart model can act on it. An unrelated cached name must not hide
/// the name in this flow's ClientHello or Host header.
fn domain_for(
    target: SocketAddr,
    pipeline: &sv_rules::pipeline::Pipeline,
    smart: Option<&sv_smart::Smart>,
) -> Option<String> {
    crate::names_for_ip(&target.ip().to_string())
        .into_iter()
        .find(|name| {
            pipeline.domain_rule_matches(name)
                || smart.is_some_and(|model| model.matches(name).is_some())
        })
}

/// Learns the flow name exactly where Windows does: a filtered table hit first,
/// otherwise one bounded peek at the client's first bytes. The returned prefix
/// belongs in front of the stream for every forwarding arm.
async fn learn_domain<S>(
    stream: &mut S,
    target: SocketAddr,
    pipeline: &sv_rules::pipeline::Pipeline,
    smart: Option<&sv_smart::Smart>,
) -> (Option<String>, Vec<u8>)
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut domain = domain_for(target, pipeline, smart);
    let mut early = Vec::new();
    if domain.is_none() {
        let mut head = vec![0u8; DOMAIN_PEEK_BYTES];
        let n = tokio::time::timeout(
            Duration::from_millis(60),
            tokio::io::AsyncReadExt::read(stream, &mut head),
        )
        .await
        .ok()
        .and_then(|result| result.ok())
        .unwrap_or(0);
        head.truncate(n);
        domain = sni_of(&head).or_else(|| http_host_of(&head));
        early = head;
    }
    if let Some(name) = domain.as_deref() {
        crate::note_name(&target.ip().to_string(), name);
    }
    // Smart routing cannot act without a name; count the blind spot instead of
    // implying that every flow had one.
    if domain.is_none() && smart.is_some() {
        crate::smart::note_domain_unknown();
    }
    (domain, early)
}

/// A stream with already-consumed client bytes in front of it. Reads drain the
/// prefix exactly once before polling the inner stream; writes pass through.
struct Prefixed<S> {
    pre: Vec<u8>,
    off: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    fn new(pre: Vec<u8>, inner: S) -> Self {
        Self { pre, off: 0, inner }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if self.off < self.pre.len() {
            let left = self.pre.len() - self.off;
            let n = left.min(buf.remaining());
            let start = self.off;
            buf.put_slice(&self.pre[start..start + n]);
            self.off += n;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Host header of a plain-HTTP request, with an optional port removed.
fn http_host_of(buf: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(&buf[..buf.len().min(2048)]).ok()?;
    let mut lines = text.split("\r\n");
    let first = lines.next()?;
    if ![
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ",
    ]
    .iter()
    .any(|method| first.starts_with(method))
    {
        return None;
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((key, value)) = line.split_once(':') {
            if key.eq_ignore_ascii_case("host") {
                let host = value.trim();
                let host = host.split(':').next().unwrap_or(host);
                return Some(host.to_ascii_lowercase());
            }
        }
    }
    None
}

/// Extracts the SNI host name from a TLS ClientHello. Only offsets are walked;
/// the name is copied once.
fn sni_of(buf: &[u8]) -> Option<String> {
    if buf.len() < 5 + 4 + 2 + 32 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let mut i = 5; // record header
    if buf.get(i)? != &0x01 {
        return None; // not a ClientHello
    }
    i += 4; // handshake header
    i += 2 + 32; // version + random
    let sid = *buf.get(i)? as usize;
    i += 1 + sid;
    let cs = u16::from_be_bytes([*buf.get(i)?, *buf.get(i + 1)?]) as usize;
    i += 2 + cs;
    let comp = *buf.get(i)? as usize;
    i += 1 + comp;
    let ext_len = u16::from_be_bytes([*buf.get(i)?, *buf.get(i + 1)?]) as usize;
    i += 2;
    let end = (i + ext_len).min(buf.len());
    while i + 4 <= end {
        let kind = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let len = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
        let body = i + 4;
        if body + len > buf.len() {
            return None;
        }
        if kind == 0x0000 {
            let mut j = body + 2; // list length
            let name_type = *buf.get(j)?;
            j += 1;
            let name_len = u16::from_be_bytes([*buf.get(j)?, *buf.get(j + 1)?]) as usize;
            j += 2;
            if name_type == 0 && j + name_len <= buf.len() {
                return std::str::from_utf8(&buf[j..j + name_len])
                    .ok()
                    .map(|name| name.to_string());
            }
            return None;
        }
        i = body + len;
    }
    None
}

/// The process that owns the captured source port, as the connection table sees
/// it. The client's socket keeps its local port through the utun, so that port
/// plus the destination identifies it even though the captured source address is
/// the utun's own.
///
/// `target` is the destination the application dialled — never the address the
/// direct leg substitutes for it (`direct_dial_target` rewrites TEST-NET-3 to a
/// stand-in host before dialling). The table records the app's own peer, so a
/// row matches only the original destination.
///
/// The table is read fresh for every flow: a cached one can predate the socket
/// this flow was accepted on, and then the port match fails. Falling back to
/// "any row for this destination" would name another flow's process — policy
/// would be evaluated against the wrong executable — so an unmatched flow is
/// reported as `unknown` instead.
fn app_for(client_port: u16, target: SocketAddr) -> String {
    app_in(&sv_netinfo::snapshot(), client_port, target)
        .unwrap_or_else(|| "unknown".to_string())
}

/// [`app_for`] over rows the caller already has, so the match rule — original
/// destination, captured port, a real owner — is a test and not a claim.
fn app_in(rows: &[sv_netinfo::Conn], client_port: u16, target: SocketAddr) -> Option<String> {
    rows.iter()
        // pid 0/4 are kernel rows and carry no useful name.
        .find(|conn| {
            conn.remote == Some(target) && conn.pid > 4 && conn.local.port() == client_port
        })
        .and_then(|conn| conn.process.as_ref().map(|name| name.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use netstack_smoltcp::{AnyIpPktFrame, StackBuilder, TcpListener};
    use netstack_smoltcp::smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, TcpControl, TcpPacket, TcpSeqNumber};
    use tokio::io::AsyncWriteExt;
    use std::time::Instant;
    use tokio::sync::mpsc;
    fn state_lock() -> std::sync::MutexGuard<'static, ()> { crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner()) }
    async fn row_for(key: &str) -> crate::flows::FlowStat {
        for _ in 0..200 { if let Some(row) = crate::flows::get(key) { return row; } tokio::time::sleep(Duration::from_millis(25)).await; }
        panic!("no flow row for {key}")
    }
    fn domain_target(octet: u8) -> SocketAddr { SocketAddr::from(([192, 0, 2, octet], 443)) }
    fn domain_policy() -> sv_rules::pipeline::Pipeline {
        sv_rules::pipeline::parse("[gate] 准入\nmode: blacklist\n[gate] 拦截\nmode: blacklist\n[decide] 分流\nDOMAIN: docs.example.test -> direct\nANY: -> tunnel 0\n").expect("domain policy")
    }
    fn flow_with_domain(target: SocketAddr, domain: Option<&str>) -> sv_rules::FlowCtx {
        sv_rules::FlowCtx { dst: Some(target), src: Some(SocketAddr::from(([198, 18, 0, 1], 51_234))), proto: sv_rules::Proto::Tcp, domain: domain.map(str::to_string), app_name: None, app_path: None }
    }
    fn client_hello(host: &str) -> Vec<u8> {
        let name = host.as_bytes(); let mut list = vec![0]; list.extend_from_slice(&(name.len() as u16).to_be_bytes()); list.extend_from_slice(name);
        let mut ext_body = (list.len() as u16).to_be_bytes().to_vec(); ext_body.extend_from_slice(&list);
        let mut ext = vec![0, 0]; ext.extend_from_slice(&(ext_body.len() as u16).to_be_bytes()); ext.extend_from_slice(&ext_body);
        let mut body = vec![0x03, 0x03]; body.extend_from_slice(&[0x11; 32]); body.push(0); body.extend_from_slice(&[0, 2, 0x13, 1, 1, 0]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes()); body.extend_from_slice(&ext);
        let mut handshake = vec![1, 0, 0, 0]; handshake[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..]); handshake.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 1, 0, 0]; record[3..5].copy_from_slice(&(handshake.len() as u16).to_be_bytes()); record.extend_from_slice(&handshake); record
    }
    fn test_node(name: &str, port: u16) -> sv_model::Node { sv_model::Node::new(0, name.into(), "127.0.0.1".into(), port, "secret".into(), "localhost".into(), true) }
    struct GroupsGuard { before: Vec<crate::groups::Cfg>, _lock: std::sync::MutexGuard<'static, ()> }
    impl GroupsGuard {
        fn install(groups: Vec<crate::groups::Cfg>) -> Self {
            let lock = crate::select::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner()); let before = crate::select::installed_groups();
            crate::select::install_groups(groups); Self { before, _lock: lock }
        }
    }
    impl Drop for GroupsGuard { fn drop(&mut self) { crate::select::install_groups(std::mem::take(&mut self.before)); } }
    struct NodesGuard(Vec<sv_model::Node>);
    impl NodesGuard { fn install(nodes: Vec<sv_model::Node>) -> Self { let before = crate::live_nodes(); crate::set_live_nodes(nodes); Self(before) } }
    impl Drop for NodesGuard { fn drop(&mut self) { crate::set_live_nodes(std::mem::take(&mut self.0)); } }
    #[tokio::test]
    async fn domain_from_sni_selects_the_domain_row() {
        let _state = state_lock(); let target = domain_target(81); let pipeline = domain_policy(); let hello = client_hello("docs.example.test");
        let (mut stream, mut app) = tokio::io::duplex(DOMAIN_PEEK_BYTES * 2); app.write_all(&hello).await.unwrap();
        let (domain, early) = learn_domain(&mut stream, target, &pipeline, None).await;
        assert_eq!(domain.as_deref(), Some("docs.example.test")); assert_eq!(early, hello);
        let trace = pipeline.eval(&flow_with_domain(target, domain.as_deref())); assert_eq!(trace.decision, sv_rules::pipeline::Decision::Direct);
        assert_eq!(trace.visited.last(), Some(&(2, Some(0)))); assert!(trace.steps.iter().any(|s| s.contains("DOMAIN: docs.example.test -> direct"))); assert!(!trace.steps.iter().any(|s| s.contains("ANY:")));
    }
    #[tokio::test]
    async fn domain_from_http_host_selects_the_domain_row() {
        let _state = state_lock(); let target = domain_target(82); let pipeline = domain_policy(); let request = b"GET / HTTP/1.1\r\nHost: docs.example.test:80\r\n\r\n";
        let (mut stream, mut app) = tokio::io::duplex(DOMAIN_PEEK_BYTES * 2); app.write_all(request).await.unwrap();
        let (domain, early) = learn_domain(&mut stream, target, &pipeline, None).await;
        assert_eq!(domain.as_deref(), Some("docs.example.test")); assert_eq!(early, request);
        let trace = pipeline.eval(&flow_with_domain(target, domain.as_deref())); assert_eq!(trace.decision, sv_rules::pipeline::Decision::Direct); assert!(!trace.steps.iter().any(|s| s.contains("ANY:")));
    }
    #[tokio::test]
    async fn unmatched_learned_name_does_not_hide_the_peeked_name() {
        let _state = state_lock(); let target = domain_target(83); let ip = target.ip().to_string(); let pipeline = domain_policy(); crate::note_name(&ip, "unmatched.example.test");
        let hello = client_hello("docs.example.test"); let (mut stream, mut app) = tokio::io::duplex(DOMAIN_PEEK_BYTES * 2); app.write_all(&hello).await.unwrap();
        let (domain, early) = learn_domain(&mut stream, target, &pipeline, None).await;
        assert_eq!(domain.as_deref(), Some("docs.example.test")); assert_eq!(early, hello); let names = crate::names_for_ip(&ip);
        assert!(names.iter().any(|n| n == "unmatched.example.test")); assert!(names.iter().any(|n| n == "docs.example.test"));
        assert_eq!(pipeline.eval(&flow_with_domain(target, domain.as_deref())).decision, sv_rules::pipeline::Decision::Direct);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peeked_prefix_reaches_the_destination_exactly_once() {
        let _state = state_lock(); let target = domain_target(84); let pipeline = domain_policy(); let mut request = client_hello("docs.example.test"); request.extend_from_slice(&vec![0xa5; DOMAIN_PEEK_BYTES]);
        let (mut stream, mut app) = tokio::io::duplex(request.len() + 1); let (mut upstream, mut destination) = tokio::io::duplex(request.len() + 1);
        app.write_all(&request).await.unwrap(); drop(app); let (domain, early) = learn_domain(&mut stream, target, &pipeline, None).await;
        assert_eq!(domain.as_deref(), Some("docs.example.test")); assert!(!early.is_empty() && early.len() <= DOMAIN_PEEK_BYTES);
        let destination = tokio::spawn(async move { let mut got = Vec::new(); destination.read_to_end(&mut got).await.unwrap(); got });
        let mut stream = Prefixed::new(early, stream); tokio::io::copy_bidirectional(&mut stream, &mut upstream).await.unwrap(); assert_eq!(destination.await.unwrap(), request);
    }
    fn tcp_frame(src: SocketAddr, dst: SocketAddr, seq: u32, ack: Option<u32>, control: TcpControl, payload: &[u8]) -> AnyIpPktFrame {
        let IpAddr::V4(src_ip) = src.ip() else { unreachable!() }; let IpAddr::V4(dst_ip) = dst.ip() else { unreachable!() }; let mut bytes = vec![0; 40 + payload.len()]; let len = bytes.len();
        {
            let mut ip = Ipv4Packet::new_unchecked(&mut bytes); ip.set_version(4); ip.set_header_len(20); ip.set_total_len(len as u16); ip.set_hop_limit(64);
            ip.set_next_header(IpProtocol::Tcp); ip.set_src_addr(src_ip); ip.set_dst_addr(dst_ip);
            let mut tcp = TcpPacket::new_unchecked(ip.payload_mut()); tcp.set_header_len(20); tcp.set_src_port(src.port()); tcp.set_dst_port(dst.port());
            tcp.set_seq_number(TcpSeqNumber(seq as i32)); tcp.set_ack_number(TcpSeqNumber(ack.unwrap_or(0) as i32)); tcp.set_window_len(65_535); tcp.clear_flags(); tcp.set_ack(ack.is_some());
            match control { TcpControl::None => {}, TcpControl::Psh => tcp.set_psh(true), TcpControl::Syn => tcp.set_syn(true), TcpControl::Fin => tcp.set_fin(true), TcpControl::Rst => tcp.set_rst(true) }
            tcp.payload_mut().copy_from_slice(payload); tcp.fill_checksum(&IpAddress::Ipv4(src_ip), &IpAddress::Ipv4(dst_ip)); ip.fill_checksum();
        }
        bytes
    }
    struct FlowNet { tx: mpsc::Sender<AnyIpPktFrame>, out: mpsc::Receiver<AnyIpPktFrame>, listener: TcpListener, seq: u32 }
    impl FlowNet {
        fn new() -> Self {
            let (stack, runner, _, listener) = StackBuilder::default().enable_tcp(true).tcp_buffer_size(64).tcp_recv_buffer_size(16_384).tcp_send_buffer_size(16_384).build().unwrap();
            tokio::spawn(runner.unwrap()); let (mut sink, mut stream) = stack.split(); let (tx, mut rx) = mpsc::channel(256); let (out_tx, out) = mpsc::channel(256);
            tokio::spawn(async move {
                loop { tokio::select! {
                    frame = rx.recv() => { let Some(frame) = frame else { break }; if sink.send(frame).await.is_err() { break; } }
                    frame = stream.next() => match frame { Some(Ok(frame)) => { if out_tx.send(frame.clone()).await.is_err() || sink.send(frame).await.is_err() { break; } }, _ => break }
                } }
            });
            Self { tx, out, listener: listener.unwrap(), seq: 1_000 }
        }
        async fn run(&mut self, target: SocketAddr, capture: Capture, shared: Arc<Shared>, _payload: &[u8]) -> crate::flows::FlowStat {
            let src = SocketAddr::from(([198, 18, 0, 2], 40_000 + (self.seq as u16 % 20_000))); let seq = self.seq; self.seq += 100;
            self.tx.send(tcp_frame(src, target, seq, None, TcpControl::Syn, &[])).await.unwrap();
            let stream = tokio::time::timeout(Duration::from_secs(2), self.listener.next()).await.unwrap().unwrap().0;
            let server_seq = tokio::time::timeout(Duration::from_secs(2), async {
                loop { let frame = self.out.recv().await.unwrap(); let ip = Ipv4Packet::new_checked(frame.as_slice()).unwrap(); let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                    if tcp.src_port() == target.port() && tcp.dst_port() == src.port() && tcp.syn() && tcp.ack() { break tcp.seq_number().0 as u32 + 1; }
                }
            }).await.unwrap();
            self.tx.send(tcp_frame(src, target, seq + 1, Some(server_seq), TcpControl::None, &[])).await.unwrap();
            let handle = tokio::spawn(handle_flow(stream, capture, shared)); let row = row_for(&target.to_string()).await; handle.abort(); let _ = handle.await; row
        }
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn decision_glue_runs_direct_proxy_and_reject_flows() {
        let _state = state_lock(); let direct_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); let direct = direct_listener.local_addr().unwrap();
        let node_port = crate::fake::spawn().unwrap(); let node = test_node("fake", node_port);
        let _groups = GroupsGuard::install(vec![crate::groups::Cfg { id: "fake".into(), members: vec![node.name.clone()], ..Default::default() }]); let _nodes = NodesGuard::install(vec![node]);
        let capture = Capture::Prefix(scoped_prefix("203.0.113.0/24").unwrap()); let before = crate::routing::routing_snapshot();
        let pipeline = sv_rules::pipeline::parse(&format!("[gate] 准入\nmode: blacklist\n[gate] 拦截\nmode: blacklist\n[decide] 分流\nDST-PORT: {} -> direct\nDST-PORT: 443 -> tunnel 0\nDST-PORT: 444 -> block\nANY: -> direct\n", direct.port())).unwrap();
        crate::install_routing(crate::RoutingUpdate::Pipeline(Arc::new(pipeline))); let mut net = FlowNet::new();
        let shared = Arc::new(Shared::default()); let row = net.run(direct, capture, shared.clone(), b"").await; assert_eq!(row.via, "direct"); assert_eq!(shared.report().direct, 1);
        let target: SocketAddr = "203.0.113.5:443".parse().unwrap(); let shared = Arc::new(Shared::default()); let row = net.run(target, capture, shared.clone(), b"").await; assert_eq!(row.via, "node"); assert_eq!(shared.report().tunnel_ok, 1);
        let target: SocketAddr = "203.0.113.6:444".parse().unwrap(); let shared = Arc::new(Shared::default()); let row = net.run(target, capture, shared.clone(), b"").await;
        assert_eq!((row.via, row.outcome), ("reject", "rejected")); assert_eq!(shared.report().rejected, 1);
        crate::install_routing(crate::RoutingUpdate::Activate { profile: &before.profile, smart: before.smart.clone(), pipeline: before.pipeline.clone() });
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tunnel_without_a_node_falls_back_to_direct() {
        let _state = state_lock(); let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); let target = listener.local_addr().unwrap();
        let _groups = GroupsGuard::install(vec![crate::groups::Cfg { id: "empty".into(), members: Vec::new(), ..Default::default() }]); let _nodes = NodesGuard::install(Vec::new());
        let before = crate::routing::routing_snapshot(); let pipeline = sv_rules::pipeline::parse("[gate] 准入\nmode: blacklist\n[gate] 拦截\nmode: blacklist\n[decide] 分流\nANY: -> tunnel 0\n").unwrap();
        crate::install_routing(crate::RoutingUpdate::Pipeline(Arc::new(pipeline))); let shared = Arc::new(Shared::default());
        let row = FlowNet::new().run(target, Capture::Prefix(scoped_prefix("203.0.113.0/24").unwrap()), shared.clone(), b"").await;
        assert_eq!(row.via, "direct"); let report = shared.report(); assert_eq!((report.direct, report.tunnel_ok, report.tunnel_failed), (1, 0, 0)); assert!(report.errors.is_empty());
        crate::install_routing(crate::RoutingUpdate::Activate { profile: &before.profile, smart: before.smart.clone(), pipeline: before.pipeline.clone() });
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_flow_is_registered_while_direct_copy_runs() {
        let _state = state_lock(); let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(); let dial = listener.local_addr().unwrap();
        let echo = tokio::spawn(async move { let (stream, _) = listener.accept().await.unwrap(); let (mut r, mut w) = stream.into_split(); tokio::io::copy(&mut r, &mut w).await.unwrap(); });
        let (client, mut app) = tokio::io::duplex(1024); let target: SocketAddr = "203.0.113.77:443".parse().unwrap(); let base = crate::live::totals();
        let leg = tokio::spawn(async move { let mut trace = sv_rules::pipeline::Trace { steps: vec![], decision: sv_rules::pipeline::Decision::Direct, visited: vec![], smart: None }; direct_leg(client, target, dial, None, Instant::now(), &mut trace, Arc::new(Shared::default())).await });
        app.write_all(b"ping").await.unwrap(); let mut got = [0; 4]; app.read_exact(&mut got).await.unwrap(); assert_eq!(&got, b"ping");
        let row = row_for(&target.to_string()).await; assert_eq!((row.via, row.state, row.outcome), ("direct", "open", "open")); assert!(row.dial_ms.is_some());
        assert_eq!((crate::live::totals().0 - base.0, crate::live::totals().1 - base.1), (4, 4)); drop(app); assert_eq!(leg.await.unwrap(), (4, 4)); assert_eq!(crate::live::totals(), base);
        let row = crate::flows::get(&target.to_string()).unwrap(); assert_eq!((row.state, row.outcome), ("closed", "ok")); echo.await.unwrap();
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn node_dial_records_health_and_live_flow() {
        let _state = state_lock(); let port = crate::fake::spawn().unwrap(); let node = sv_model::Node::new(0, "fake".into(), "127.0.0.1".into(), port, crate::fake::PASSWORD.into(), crate::fake::SNI.into(), true);
        let _groups = GroupsGuard::install(vec![crate::groups::Cfg { id: "fake".into(), members: vec![node.name.clone()], ..Default::default() }]); let nodes = vec![node.clone()];
        let capture = Capture::Prefix(scoped_prefix("203.0.113.0/24").unwrap()); let target: SocketAddr = "203.0.113.78:443".parse().unwrap(); let (client, app) = tokio::io::duplex(1024);
        let base = crate::live::totals(); let health_before = crate::health::snapshot();
        let leg = tokio::spawn(async move { let mut trace = sv_rules::pipeline::Trace { steps: vec![], decision: sv_rules::pipeline::Decision::Tunnel(0), visited: vec![], smart: None }; tunnel_leg(client, target, 0, &nodes, capture, None, Instant::now(), &mut trace, Arc::new(Shared::default())).await });
        let row = row_for(&target.to_string()).await; assert_eq!((row.via, row.state), ("node", "open")); assert!(crate::live::totals().1 > base.1);
        drop(app); let (from_client, to_client) = leg.await.unwrap(); assert_eq!(from_client, 0); assert!(to_client > 0); assert_eq!(crate::live::totals(), base);
        let health_after = crate::health::snapshot(); let sample = health_after.get(&node.name).expect("dial health sample"); let before = health_before.get(&node.name);
        assert!(sample.oks > before.map_or(0, |s| s.oks)); assert_eq!(sample.fails, before.map_or(0, |s| s.fails));
    }
}

