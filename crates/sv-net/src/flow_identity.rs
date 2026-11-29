//! The identity facts a flow carries and the route that retired it.
//!
//! These are shared by the Windows watchdog and the prober. On platforms
//! without a flow registry they still describe rows and requests; only the
//! registry-owned state (the id stamp, the latch) lives in the watchdog.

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
