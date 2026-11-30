//! The identity facts a flow carries and the route that retired it.
//!
//! These are shared by the flow watchdog and the prober. On platforms without
//! a flow registry they still describe rows and requests; only the
//! registry-owned state (the id stamp, the latch) lives in the watchdog.
//!
//! Client-head hostname extraction and prefix replay also live here so every
//! forwarding engine identifies and replays a flow's first bytes the same way.

use std::net::SocketAddr;

/// What a flow is, as far as recovery is concerned. `id` is filled in by
/// `register_flow`; callers pass 0 and never choose it themselves, so the
/// registry can never be keyed by a placeholder.
#[derive(Debug, Clone)]
pub struct FlowMeta {
    pub id: u64,
    pub key: String,
    pub domain: Option<String>,
    pub state: Option<sv_smart::State>,
    /// The policy group the flow was opened under. A domain name alone does not
    /// identify a route: the same name can exist in two profiles.
    pub profile: String,
    /// The route the flow was actually dialling — the model's state plus the
    /// address the hosts block published for the name. `None` when the flow is
    /// not smart-managed, or when the model had no route for it at that moment.
    /// The routing epoch is deliberately absent: it moves on every install,
    /// including the ones that change nothing about the route.
    pub route: Option<crate::smart::RouteId>,
    pub node: Option<String>,
    pub endpoint_fp: u64,
    pub peer: Option<SocketAddr>,
    pub target: SocketAddr,
    pub via: &'static str,
    /// §13: the row this flow was dialled under. `register_flow` stamps its `id`
    /// together with [`FlowMeta::id`], and the two never disagree because the
    /// relay builds the scope fields (`domain`/`profile`/`route`/`node`/
    /// `endpoint_fp`) from this same value.
    pub identity: ProbeIdentity,
}

/// The set of flows a reset may disturb. A node reset names the exact endpoint
/// (node + fingerprint + peer), so a second connection to a different node or a
/// different IP on the same node is untouched; when the flow is smart-managed it
/// also carries that flow's domain/state, so a neighbour multiplexed onto the
/// same endpoint is not taken down by it. A smart reset names the route: the
/// domain, the profile that owns the row, and the route identity the flow was
/// opened under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResetScope {
    Node { node: String, endpoint_fp: u64, peer: SocketAddr,
           domain: Option<String>, state: Option<sv_smart::State> },
    Smart { domain: String, profile: String, route: crate::smart::RouteId },
    Target(SocketAddr),
}

impl FlowMeta {
    pub fn matches(&self, scope: &ResetScope) -> bool {
        match scope {
            ResetScope::Node { node, endpoint_fp, peer, domain, state } =>
                self.node.as_deref() == Some(node.as_str())
                    && self.endpoint_fp == *endpoint_fp
                    && self.peer == Some(*peer)
                    && domain.as_ref().map_or(true, |d| self.domain.as_deref() == Some(d.as_str()))
                    && state.map_or(true, |s| self.state == Some(s)),
            ResetScope::Smart { domain, profile, route } =>
                self.domain.as_deref() == Some(domain.as_str())
                    && self.profile == *profile
                    && self.route == Some(*route),
            ResetScope::Target(addr) => self.target == *addr,
        }
    }
}

/// What a flow is, as far as recovery is concerned, **as the row said it**.
///
/// §13's identity: the five user-owned fields (`method`, `request`, `target`,
/// `port`, `tls`), the `selection_rev` the flow's route was published under, the
/// route it actually dialled, the node/group/endpoint it sits on, and the clock
/// stamp it waited on. It is captured once, from the same snapshot the flow's
/// `state`/`route` came from, and travels with every `ResetIntent`.
///
/// It deliberately does **not** carry the row's `generation`: the engine bumps
/// that on every committed transition, including a `Tunnel` → direct recovery a
/// poll commits between the flow's dial and its reset. Keying the identity on it
/// would abandon a flow whose route merely improved, where §9/§10 prescribe
/// `Superseded`/`NoAlternative`. An engine transition moves `selection_rev`
/// alone, and §15 handles that; only an *edit* moves the five fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeIdentity {
    /// The registry id of the flow carrying this identity: what lets the
    /// coordinator latch *this* flow `Abandoned` (§13) rather than guessing from
    /// the scope. `register_flow` stamps it, exactly as it stamps [`FlowMeta::id`].
    pub id: u64,
    pub profile: String,
    /// The configured row name. Empty means the flow has no row (an IP-only or
    /// plain-node flow), so there is no configured request to move.
    pub domain: String,
    pub method: sv_smart::Method,
    pub request: String,
    /// The name the row's probe resolves and sends SNI for
    /// ([`crate::probe::resolve_name`] of [`crate::probe::target_of`]) — so a
    /// custom URL that moved the target is an identity move even when the row
    /// name did not change.
    pub target: String,
    pub port: u16,
    pub tls: bool,
    /// The row's `selection_rev` the flow's route was published under (§6).
    pub selection_rev: u64,
    pub route: Option<crate::smart::RouteId>,
    /// The policy group, when the flow is `via = "node"`.
    pub group: Option<u32>,
    pub node: Option<String>,
    pub endpoint_fp: u64,
    /// Monotonic ms at emit, from the same clock as
    /// [`crate::probe::RoundOutcome::at_ms`]: §15.2 requires the publication that
    /// satisfies this intent to be *newer* than the intent. `0` until emitted.
    pub intent_at: u64,
}

impl ProbeIdentity {
    /// The identity of a flow dialled under a smart row: the row's own request
    /// shape (the port and TLS pair come from the same `target_of` the probe
    /// dials, so the coordinator's later re-read and the flow's copy cannot
    /// disagree), the rev the live row carries, and the route from that row.
    pub fn for_row(
        row: &sv_smart::Domain,
        profile: &str,
        node: Option<String>,
        group: Option<u32>,
        endpoint_fp: u64,
    ) -> Self {
        let target = crate::probe::target_of(&row.domain, &row.request, row.method);
        ProbeIdentity {
            id: 0,
            profile: profile.to_string(),
            domain: row.domain.clone(),
            method: row.method,
            request: row.request.clone(),
            target: crate::probe::resolve_name(&row.domain, &target),
            port: target.port,
            tls: target.tls,
            selection_rev: row.selection_rev,
            route: Some(crate::smart::route_id_for(row)),
            group,
            node,
            endpoint_fp,
            intent_at: 0,
        }
    }

    /// A flow with no smart row: there is no configured request to move, so the
    /// identity carries the profile, the client's own target and the endpoint
    /// facts. §18 defers any probe for it, and the latch is what keeps it from
    /// spamming the channel.
    pub fn unmanaged(profile: &str, target: SocketAddr, node: Option<String>, endpoint_fp: u64) -> Self {
        ProbeIdentity {
            id: 0,
            profile: profile.to_string(),
            domain: String::new(),
            method: sv_smart::Method::default(),
            request: String::new(),
            target: target.ip().to_string(),
            port: target.port(),
            tls: false,
            selection_rev: 0,
            route: None,
            group: None,
            node,
            endpoint_fp,
            intent_at: 0,
        }
    }

    /// The identity as it stands for `domain` in the **live** row, or `None`
    /// when the name is not a configured row of the installed profile. This is
    /// what [`Self::same_user_request`] compares a flow's copy against (§13).
    pub fn live(domain: &str) -> Option<Self> {
        let routing = crate::routing_snapshot();
        if routing.profile.is_empty() || !routing.smart.has_entries() {
            return None;
        }
        let row = routing
            .smart
            .domains
            .iter()
            .find(|entry| entry.domain.as_str() == domain)?;
        Some(ProbeIdentity::for_row(row, &routing.profile, None, None, 0))
    }

    /// §13: the identity test. Only the five user-owned fields mark an edit; an
    /// engine transition (`selection_rev`, `route`, `node`, `group`,
    /// `endpoint_fp`) is not an identity move.
    pub fn same_user_request(&self, other: &Self) -> bool {
        self.method == other.method
            && self.request == other.request
            && self.target == other.target
            && self.port == other.port
            && self.tls == other.tls
    }

    /// §14.3's coverage predicate: this flow joined this round **and** its route
    /// was published under the rev the round started against.
    pub fn covered_by(&self, slot: &crate::probe::RoundOutcome) -> bool {
        slot.join_set.contains(&self.id) && self.selection_rev == slot.base_rev
    }
}

/// The flow identity of a node tunnel. It names the endpoint the flow actually
/// dialled — the node's name, its config fingerprint and the peer address of the
/// TCP leg — because that is the smallest thing a reset may disturb. `id` stays
/// 0: `register_flow` assigns it.
pub(crate) fn node_meta(
    name: &str,
    endpoint_fp: u64,
    peer: SocketAddr,
    target: SocketAddr,
    row: Option<&sv_smart::Domain>,
    group: Option<u32>,
    profile: &str,
) -> crate::watchdog::FlowMeta {
    let identity = match row {
        Some(row) => crate::watchdog::ProbeIdentity::for_row(
            row,
            profile,
            Some(name.to_string()),
            group,
            endpoint_fp,
        ),
        None => crate::watchdog::ProbeIdentity::unmanaged(
            profile,
            target,
            Some(name.to_string()),
            endpoint_fp,
        ),
    };
    crate::watchdog::FlowMeta {
        id: 0,
        key: target.to_string(),
        domain: (!identity.domain.is_empty()).then(|| identity.domain.clone()),
        state: row.map(|row| row.state),
        profile: profile.to_string(),
        route: identity.route,
        node: Some(name.to_string()),
        endpoint_fp,
        peer: Some(peer),
        target,
        via: "node",
        identity,
    }
}

/// Why a verified commit retired the route a flow was dialling (§10.2, option B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupersedeReason {
    /// The retired route was discredited: quarantine, a blamed flow, the counter,
    /// a `Failed` verdict, or a round that measured no success on that address.
    Failure,
    /// A scheduled poll found a faster address and the retired one answered the
    /// configured request.
    Preference,
}

impl SupersedeReason {
    pub fn label(self) -> &'static str {
        match self {
            SupersedeReason::Failure => "failure",
            SupersedeReason::Preference => "preference",
        }
    }
}

/// A stream with already-consumed client bytes in front of it. Reads drain the
/// prefix exactly once before polling the inner stream; writes pass through.
pub(crate) struct Prefixed<S> {
    pre: Vec<u8>,
    off: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    pub(crate) fn new(pre: Vec<u8>, inner: S) -> Self {
        Self { pre, off: 0, inner }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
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
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Host header of a plain-HTTP request, with an optional port removed.
pub(crate) fn http_host_of(buf: &[u8]) -> Option<String> {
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
pub(crate) fn sni_of(buf: &[u8]) -> Option<String> {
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
