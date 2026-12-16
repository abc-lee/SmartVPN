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
        slot.join_set.contains(&self.id)
            && (self.selection_rev == slot.base_rev
                || crate::probe::quarantine_rev_alias_covers(
                    &self.profile,
                    &self.domain,
                    self.selection_rev,
                    slot.base_rev,
                ))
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

#[cfg(test)]
mod sni_tests {
    use super::sni_of;

    fn hello(host: &str) -> Vec<u8> {
        let name = host.as_bytes();
        // server_name_list: type(1) + len(2) + name, preceded by list length(2)
        let mut list = Vec::new();
        list.push(0x00);
        list.extend_from_slice(&(name.len() as u16).to_be_bytes());
        list.extend_from_slice(name);
        let mut ext_body = Vec::new();
        ext_body.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext_body.extend_from_slice(&list);

        let mut ext = Vec::new();
        ext.extend_from_slice(&[0x00, 0x00]); // server_name
        ext.extend_from_slice(&(ext_body.len() as u16).to_be_bytes());
        ext.extend_from_slice(&ext_body);

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11; 32]);
        body.push(0); // session id
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // one cipher suite
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = vec![0x01, 0, 0, 0];
        let l = body.len();
        hs[1] = (l >> 16) as u8;
        hs[2] = (l >> 8) as u8;
        hs[3] = l as u8;
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16, 0x03, 0x01, 0, 0];
        let rl = hs.len();
        rec[3] = (rl >> 8) as u8;
        rec[4] = rl as u8;
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn reads_the_host_name() {
        assert_eq!(sni_of(&hello("www.qq.com")).as_deref(), Some("www.qq.com"));
    }

    #[test]
    fn ignores_plain_http() {
        assert_eq!(sni_of(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"), None);
        assert_eq!(sni_of(&[0x16, 0x03, 0x01]), None);
    }
}

#[cfg(test)]
mod node_meta_tests {
    /// A node flow is keyed by the endpoint it actually dialled, never by the
    /// group it was routed through: a reset scope that names the group would
    /// disturb every node in it, and the panel would show a name nobody dialed.
    #[test]
    fn a_node_flow_records_the_actual_endpoint_not_the_group() {
        let mut row = sv_smart::Domain::new("example.com");
        row.state = sv_smart::State::Tunnel;
        row.selection_rev = 5;
        let route = crate::smart::route_id_for(&row);
        let meta = super::node_meta(
            "hk-1",
            42,
            "2.2.2.2:443".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
            Some(&row),
            Some(7),
            "A",
        );
        assert_eq!(meta.node.as_deref(), Some("hk-1"));
        assert_eq!(meta.endpoint_fp, 42);
        assert_eq!(meta.peer, Some("2.2.2.2:443".parse().unwrap()));
        assert_eq!(meta.profile, "A");
        assert_eq!(meta.route, Some(route), "the route the flow was dialling");
        // The rest of the identity the reset scope matches on: the flow's own
        // target (not the node), the name it was routed by, the smart state it
        // sat in, and the `node` route it took.
        assert_eq!(meta.target, "1.1.1.1:443".parse().unwrap());
        assert_eq!(meta.domain.as_deref(), Some("example.com"));
        assert_eq!(meta.state, Some(sv_smart::State::Tunnel));
        assert_eq!(meta.via, "node");
        assert_eq!(meta.key, "1.1.1.1:443");
        // `register_flow` owns the id; a caller must never invent one.
        assert_eq!(meta.id, 0);
        // §13: the same snapshot also stamps the identity every intent carries.
        // The five user-owned fields come from the row, the three dial fields from
        // this decision, and the scope fields above are derived from the identity,
        // so the two halves cannot describe different requests.
        let identity = &meta.identity;
        assert_eq!(identity.profile, "A");
        assert_eq!(identity.domain, "example.com");
        assert_eq!(identity.selection_rev, 5, "the rev this flow was dialled under");
        assert_eq!(identity.node.as_deref(), Some("hk-1"));
        assert_eq!(identity.group, Some(7), "the group this decision routed through");
        assert_eq!(identity.endpoint_fp, 42);
        assert_eq!(identity.route, Some(route));
        assert_eq!(
            identity.target, "example.com",
            "the name the row's probe resolves and sends SNI for, not the dial target"
        );
    }

    /// The no-row branch: a flow dialled through a node the snapshot has no
    /// smart row for still records the dial facts — the node name and the
    /// endpoint fingerprint — but carries no domain, no route and no state for
    /// a reset scope to match against.
    #[test]
    fn a_flow_with_no_row_records_the_dial_facts_and_no_scope() {
        let meta = super::node_meta(
            "hk-1",
            42,
            "2.2.2.2:443".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
            None,
            Some(7),
            "A",
        );
        assert_eq!(meta.node.as_deref(), Some("hk-1"));
        assert_eq!(meta.endpoint_fp, 42);
        assert_eq!(meta.peer, Some("2.2.2.2:443".parse().unwrap()));
        assert_eq!(meta.domain, None, "no row means no domain scope");
        assert_eq!(meta.route, None, "no row means no route scope");
        assert_eq!(meta.state, None, "no row means no smart state");
        // The unmanaged identity: profile and dial facts only — no request name,
        // no rev, and `unmanaged` itself drops the group.
        let identity = &meta.identity;
        assert_eq!(identity.profile, "A");
        assert_eq!(identity.domain, "", "an unmanaged identity carries no request name");
        assert_eq!(identity.node.as_deref(), Some("hk-1"));
        assert_eq!(identity.route, None);
        assert_eq!(identity.group, None);
        assert_eq!(identity.endpoint_fp, 42);
        assert_eq!(identity.selection_rev, 0);
        assert_eq!(
            identity.target, "1.1.1.1",
            "with no row the identity carries the client's own target"
        );
        assert_eq!(identity.port, 443);
    }
}
