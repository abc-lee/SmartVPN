//! Decision helpers shared by the Windows relay and the macOS data path.
//!
//! Neither helper touches platform state; both are pure functions of their
//! arguments, so both platforms must see the same answer.

/// Concurrent accepted flows. Each one owns a netstack socket with its own TCP
/// buffers, so this is the second memory ceiling: the socket buffers are small,
/// but "small × unbounded" is still unbounded. A refused flow costs the client a
/// reconnect, not the machine.
pub(crate) const MAX_CONCURRENT_FLOWS: usize = 256;

/// How many nodes of a group's dial order one flow may try. The selected node
/// is always the first candidate; this only bounds the fallbacks after a dial
/// fails, so it can never hide the current node. Shared so the Windows relay and
/// the macOS one give up after the same number of the same order.
pub(crate) const MAX_FLOW_NODE_ATTEMPTS: usize = 6;

/// Turns a decision into what the relay does with the flow. A proxy stays a
/// proxy only while the group has a non-empty dial order in the list it is
/// given: the list has to be non-empty, the group has to exist, and at least
/// one of its nodes has to be unparked. That is a precondition, not a promise
/// — a dialled node can still fail, and the flow then walks the rest of the
/// order. An empty order sends the flow out directly: an empty tunnel is a
/// dead flow, not a safer route. Both the smart path and the normal pipeline
/// go through here, so a stage-3 proxy degrades the same way whichever asked
/// for it.
pub(crate) fn resolve_action(
    decision: &sv_rules::pipeline::Decision,
    nodes: &[sv_model::Node],
    groups: &[crate::groups::Cfg],
) -> sv_rules::Action {
    match decision {
        sv_rules::pipeline::Decision::Direct => sv_rules::Action::Direct,
        sv_rules::pipeline::Decision::Block => sv_rules::Action::Reject,
        sv_rules::pipeline::Decision::Tunnel(group) => {
            let index = *group as usize;
            let usable = !nodes.is_empty()
                && groups.get(index).is_some_and(|_| {
                    !crate::select::flow_order_from(index, nodes).is_empty()
                });
            if usable {
                sv_rules::Action::Proxy(*group)
            } else {
                sv_rules::Action::Direct
            }
        }
    }
}

/// The route asked for a tunnel and nothing could be dialled, so the flow goes
/// out directly. The trace has to say the same thing: the note explains the
/// surprise to whoever reads the panel, and the rewritten decision is what
/// `Runtime::record` counts, so a flow that never opened a tunnel is not
/// booked as one.
///
/// The same rewrite is applied to a smart or tick attribution carried by the
/// trace, so their buckets report the route the flow actually took.
///
/// Every data path calls this the moment `resolve_action` answers `Direct` to a
/// `Tunnel` decision — the Windows relay and the macOS one log and count the
/// degradation with the same two lines, so the report of one machine cannot
/// disagree with the report of the other.
pub(crate) fn degrade_to_direct(trace: &mut sv_rules::pipeline::Trace) {
    trace
        .steps
        .push("选定的组没有可拨节点 → 直连".to_string());
    trace.decision = sv_rules::pipeline::Decision::Direct;
    if let Some(smart) = trace.smart.as_mut() {
        smart.decision = sv_rules::pipeline::Decision::Direct;
    }
    if let Some(tick) = trace.tick.as_mut() {
        tick.decision = sv_rules::pipeline::Decision::Direct;
    }
}

/// An Agent Tick decides before the pipeline and is not a smart row: neither
/// gate may run, and no stage may be attributed. An IP pin is answered outright;
/// a tunnel pin evaluates stage 3 alone and inherits its decision. `visited`
/// stays empty and `smart` stays `None`, so accounting keeps the flow out of the
/// stage, unmatched and smart buckets while `tick` puts it in its own one.
///
/// Every data path asks here before it evaluates the pipeline, so one machine's
/// tick is judged and accounted the same way as the other's.
pub(crate) fn tick_trace(
    tick: &crate::tick::ActiveTick,
    pipeline: &sv_rules::pipeline::Pipeline,
    ctx: &sv_rules::FlowCtx,
) -> sv_rules::pipeline::Trace {
    match tick.mode {
        crate::tick::Mode::Ip => sv_rules::pipeline::Trace {
            steps: vec![format!(
                "Agent Tick: {} -> direct {}",
                ctx.domain.as_deref().unwrap_or("?"),
                tick.ip.unwrap()
            )],
            decision: sv_rules::pipeline::Decision::Direct,
            visited: vec![],
            smart: None,
            tick: Some(sv_rules::pipeline::TickRoute {
                mode: "ip".into(),
                decision: sv_rules::pipeline::Decision::Direct,
            }),
        },
        crate::tick::Mode::Tunnel => {
            let mut trace = pipeline.eval_decide(ctx);
            trace.steps.insert(
                0,
                format!(
                    "Agent Tick: {} -> 阶段三",
                    ctx.domain.as_deref().unwrap_or("?")
                ),
            );
            trace.tick = Some(sv_rules::pipeline::TickRoute {
                mode: "tunnel".into(),
                decision: trace.decision.clone(),
            });
            trace
        }
    }
}

/// The relay's tick-vs-smart fork. A tick is looked up from the flow's name
/// before smart routing is consulted, and it owns the flow outright: neither
/// gate may run for an IP tick, and a tunnel tick reaches stage 3 alone. With
/// no tick the old smart/pipeline path is used byte for byte, so a flow that
/// has no tick keeps every existing verdict and attribution.
///
/// Every data path forks through here, so one machine's tick and the other's
/// are the same fork.
pub(crate) fn tick_or_smart_trace(
    tick: Option<crate::tick::ActiveTick>,
    smart_hit: Option<crate::smart::Hit>,
    pipeline: &sv_rules::pipeline::Pipeline,
    flow: &sv_rules::FlowCtx,
) -> sv_rules::pipeline::Trace {
    match tick {
        Some(tick) => tick_trace(&tick, pipeline, flow),
        None => route_flow(
            smart_hit,
            || pipeline.eval(flow),
            || pipeline.eval_decide(flow),
        ),
    }
}

/// Whether smart routing is consulted for this flow. A tick claims the name
/// first, and the hit is what the rest of the flow keys the smart bookkeeping
/// off — the family gate, the watchdog route identity, the passive failure
/// window — so dropping it here is what keeps a tick's flow inside the tick
/// and out of a smart row's accounting. Without a tick the hit is the one the
/// old path computed, byte for byte.
pub(crate) fn smart_hit_for_flow(
    tick: Option<crate::tick::ActiveTick>,
    smart: Option<&sv_smart::Smart>,
    domain: Option<&str>,
) -> Option<crate::smart::Hit> {
    match (tick, smart, domain) {
        (None, Some(model), Some(name)) => crate::smart::hit(model, name),
        _ => None,
    }
}

/// Where a `Direct` flow connects when an IP tick is installed. The tick
/// replaces only the address: the client's port is kept, so the pinned dial
/// still answers the stream the client opened. Without a tick the destination
/// is untouched.
pub(crate) fn direct_target_with_tick(
    target: std::net::SocketAddr,
    tick_ip: Option<std::net::IpAddr>,
) -> std::net::SocketAddr {
    match tick_ip {
        Some(ip) => std::net::SocketAddr::new(ip, target.port()),
        None => target,
    }
}

/// The mode half of the tick fork, on the trace the fork already produced: an
/// IP tick is answered `Direct` outright — it never looks for a group, so
/// nothing downstream can turn it into a tunnel — and a tunnel tick inherits
/// [`resolve_action`] on the stage-3 answer. A flow with no tick is exactly
/// the old `resolve_action` call. Both relays answer the action here.
pub(crate) fn tick_action(
    tick: Option<crate::tick::ActiveTick>,
    decision: &sv_rules::pipeline::Decision,
    nodes: &[sv_model::Node],
    groups: &[crate::groups::Cfg],
) -> sv_rules::Action {
    if tick.is_some_and(|t| t.mode == crate::tick::Mode::Ip) {
        sv_rules::Action::Direct
    } else {
        resolve_action(decision, nodes, groups)
    }
}

/// Whether the data path must learn the flow's name at all: a domain rule, a
/// smart row, or a live Agent Tick can act on it. A tick is keyed by name, so
/// without this it could never match a flow — the same gate both relays ask
/// before paying for the peek.
pub(crate) fn flow_wants_domain_names(
    pipeline: &sv_rules::pipeline::Pipeline,
    smart: Option<&sv_smart::Smart>,
) -> bool {
    pipeline.uses_domains() || smart.is_some() || crate::tick::active()
}

/// A name already learned for this destination, but only when the installed
/// policy, the smart model or an Agent Tick can act on it. An unrelated cached
/// name must not hide the name in this flow's ClientHello or Host header. This
/// is the filtered table read both relays run in front of the peek.
pub(crate) fn learned_flow_name(
    target: std::net::SocketAddr,
    pipeline: &sv_rules::pipeline::Pipeline,
    smart: Option<&sv_smart::Smart>,
) -> Option<String> {
    crate::names_for_ip(&target.ip().to_string())
        .into_iter()
        .find(|name| {
            pipeline.domain_rule_matches(name)
                || smart.is_some_and(|model| model.matches(name).is_some())
                || crate::tick::lookup(name).is_some()
        })
}

/// How the direct dial relates to the capture. Both platforms pin the direct
/// dial to the physical interface when an egress index is available and fall
/// back to a plain connect when it is not; the scoped mode additionally refuses
/// an in-prefix destination, which is the conservative protection for that
/// unpinned fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirectDialMode {
    /// Full takeover. A normally pinned dial cannot loop back, and the fallback
    /// is still safe because the whole capture is this process's own TUN. The
    /// only rewrite is the scoped test's TEST-NET-3 stand-in.
    Takeover,
    /// Scoped capture. A pinned dial would be safe, but the unpinned fallback
    /// would re-enter the prefix, so an in-prefix non-TEST-NET-3 destination is
    /// refused instead.
    Scoped { inside_capture: bool },
}

/// The shared destination rule for a flow already decided `Direct`. Whether to
/// substitute the scoped test's stand-in host or refuse the destination belongs
/// here, not in either relay; the relays supply only the capture geometry.
pub(crate) fn direct_dial_target(
    target: std::net::SocketAddr,
    mode: DirectDialMode,
    capture: impl std::fmt::Display,
) -> Result<std::net::SocketAddr, String> {
    let stand_in = match target.ip() {
        std::net::IpAddr::V4(dst) if dst.octets()[..3] == [203, 0, 113] => {
            Some(std::net::SocketAddr::from(([1, 1, 1, 1], 80)))
        }
        _ => None,
    };
    match mode {
        DirectDialMode::Takeover => Ok(stand_in.unwrap_or(target)),
        DirectDialMode::Scoped {
            inside_capture: false,
        } => Ok(target),
        DirectDialMode::Scoped {
            inside_capture: true,
        } => stand_in.ok_or_else(|| {
            format!(
                "direct dial {target} would loop back into the captured {capture}: the scoped dial has an unpinned fallback, so the destination must stay outside the capture"
            )
        }),
    }
}

/// A smart hit is authoritative: the two gates never run, so no gate stage is
/// counted and `visited` is empty by construction. A direct-state hit is
/// answered outright; a tunnel-state hit evaluates `eval_decide` — stage 3 and
/// nothing else. The trace carries `smart` so `Runtime::record` can put the flow
/// in its own bucket, out of `unmatched` and out of every stage/entry counter. A
/// miss evaluates the full pipeline exactly once, as before.
///
/// Every data path routes its flow through here, so a smart row is judged by one
/// rule and accounted the same way on both machines.
pub(crate) fn route_flow(
    hit: Option<crate::smart::Hit>,
    eval: impl FnOnce() -> sv_rules::pipeline::Trace,
    eval_decide: impl FnOnce() -> sv_rules::pipeline::Trace,
) -> sv_rules::pipeline::Trace {
    let hit = match hit {
        Some(hit) => hit,
        None => return eval(),
    };
    if hit.target == crate::smart::Target::Direct {
        let decision = sv_rules::pipeline::Decision::Direct;
        return sv_rules::pipeline::Trace {
            steps: vec![hit.step],
            decision: decision.clone(),
            visited: Vec::new(),
            smart: Some(sv_rules::pipeline::SmartRoute {
                entry: hit.entry,
                decision,
            }),
            tick: None,
        };
    }
    let mut trace = eval_decide();
    let decision = trace.decision.clone();
    trace.steps.insert(0, hit.step);
    trace.smart = Some(sv_rules::pipeline::SmartRoute {
        entry: hit.entry,
        decision,
    });
    trace
}

/// The node list a flow is decided and dialled against: the live subscription
/// when one is installed, otherwise the list captured at relay start (an entry
/// that parsed its own subscription may not have installed one). The decision
/// and the dial have to read the same list, or a refresh can leave the flow
/// choosing a group the list it was judged on cannot serve.
pub(crate) fn dial_nodes(captured: &[sv_model::Node]) -> std::borrow::Cow<'_, [sv_model::Node]> {
    let fresh = crate::live_nodes();
    if fresh.is_empty() {
        std::borrow::Cow::Borrowed(captured)
    } else {
        std::borrow::Cow::Owned(fresh)
    }
}

/// Whether a smart row selected the destination's address family. A v4-only
/// row must not silently send an IPv6 direct flow past that choice.
pub(crate) fn smart_family_selected(entry: &sv_smart::Domain, target: std::net::SocketAddr) -> bool {
    let exits = entry.exit_set();
    if target.is_ipv4() {
        exits.family_enabled(sv_smart::Family::V4)
    } else {
        exits.family_enabled(sv_smart::Family::V6)
    }
}

/// A smart row's family selection survives a degraded tunnel: the row was asked
/// for a tunnel, nothing in that group could be dialled, and the flow that now
/// leaves directly must still honour which families the user selected for that
/// row. A row with no family selection (a plain tunnel row) is never refused
/// here.
///
/// Both data paths call this immediately after the degradation check, so one
/// machine's panel cannot carry a flow the other would have refused.
pub(crate) fn refuse_unselected_family(
    action: sv_rules::Action,
    entry: Option<&sv_smart::Domain>,
    target: std::net::SocketAddr,
    trace: &mut sv_rules::pipeline::Trace,
) -> sv_rules::Action {
    if action != sv_rules::Action::Direct {
        return action;
    }
    let Some(entry) = entry else {
        return action;
    };
    let exits = entry.exit_set();
    if exits.families.is_empty() || smart_family_selected(entry, target) {
        return action;
    }
    trace.steps.push(format!(
        "智能路由: 目标 {} 未勾选 → 拒绝",
        if target.is_ipv4() { "IPv4" } else { "IPv6" }
    ));
    trace.decision = sv_rules::pipeline::Decision::Block;
    if let Some(smart) = trace.smart.as_mut() {
        smart.decision = sv_rules::pipeline::Decision::Block;
    }
    sv_rules::Action::Reject
}

/// Classifies one completed smart-managed flow for the passive failure counter.
///
/// `from_client`/`to_client` are the relay's own counters: `from_client` is
/// client→upstream (the request side) and `to_client` is upstream→client (the
/// response side). A zero-response flow is therefore `to_client == 0` with a
/// request byte present. A policy `Reject` never reaches this helper; the only
/// `Rejected` observation is the tunnel dial failure branch.
fn passive_outcome(rejected: bool, from_client: u64, to_client: u64) -> crate::smart::Outcome {
    if rejected {
        crate::smart::Outcome::Rejected
    } else if to_client == 0 && from_client > 0 {
        crate::smart::Outcome::ZeroByte
    } else {
        crate::smart::Outcome::Closed
    }
}

/// Delivers one finished flow at a flow end. `domain` is the configured entry
/// (not the learned ClientHello name); `None` means the flow was not smart
/// managed and nothing is recorded.
///
/// The route the flow took is not part of the observation: the counter asks only
/// whether the flow failed, and a rejected or zero-response tunnel dial is a real
/// failure of the route the client used. Latency never enters here — the
/// watchdog judges that against an absolute line.
///
/// Timers: `dial_ms` is the relay's existing per-dial `Instant`; `total_ms` is
/// the flow's own clock from accept to end. No existing timer records the
/// latter, and `flows::FlowStat::ttfb_ms` is unset on every path.
///
/// Both data paths call this at every way a flow can end, so a smart row's
/// window is filled by real traffic whichever machine carried it.
pub(crate) fn note_passive(
    domain: Option<&str>,
    now_ms: u64,
    dial_ms: u32,
    total_ms: u32,
    from_client: u64,
    to_client: u64,
    rejected: bool,
) {
    let Some(domain) = domain else {
        return;
    };
    crate::smart::observe(
        domain,
        now_ms,
        crate::smart::Observation {
            dial_ms,
            total_ms,
            bytes_in: to_client,
            bytes_out: from_client,
            outcome: passive_outcome(rejected, from_client, to_client),
        },
    );
}

/// A live direct dial failed before any socket existed. This is stronger than a
/// passive sample: the address the flow actually used is bad now. Quarantine that
/// exact peer and ask for another round on the **failure** channel, so a burst of
/// failed dials to a dead route cannot each start a probe: the request obeys the
/// row's own minimum gap and merges with the round already running. The prompt
/// channel stays reserved for a user config change, which has to be measured
/// immediately. The failure round still has to verify a replacement before it
/// commits, so a transient failure cannot silently move a row.
pub(crate) fn note_direct_dial_failure(
    passive_domain: Option<&str>,
    profile: &str,
    target: std::net::SocketAddr,
) {
    let Some(domain) = passive_domain else {
        return;
    };
    crate::probe::mark_address_bad(profile, domain, target.ip());
    crate::probe::request_failure(profile, domain);
}

pub(crate) fn elapsed_ms(start: std::time::Instant) -> u32 {
    start.elapsed().as_millis().min(u32::MAX as u128) as u32
}

/// Books one finished flow in the shared `Runtime` in one call: the stage
/// counters, the kind counters, the smart bucket and the trace ring the panel
/// reads all come from this one call, with the flow's own byte totals. That is the
/// shape the Windows relay uses, once per flow, at the moment the flow ended.
///
/// The macOS relay splits the same observation in two, because a keep-alive
/// connection has to show up in the panel when it is decided, not when it ends:
/// [`record_decision`] when the action is final, [`record_flow_io`] when its leg
/// finishes. Neither of them writes what the other already booked.
///
/// The app column is a placeholder on purpose: the panel reads the real process
/// name out of the OS connection table, and this is the value the Windows relay
/// has always passed.
pub(crate) fn record_flow(
    trace: &sv_rules::pipeline::Trace,
    dst: &str,
    packets: u64,
    bytes_in: u64,
    bytes_out: u64,
) {
    if let Some(rt) = crate::runtime() {
        rt.record(trace, "unknown", dst, packets, bytes_in, bytes_out);
    }
}

/// Books one flow's decision in the shared `Runtime`: the stage counters, the hits
/// on the entries that decided it, the kind counters, the smart and tick buckets,
/// `unmatched` when the pipeline decided nothing, and the grand total's flow count.
/// No traffic is claimed and no trace-ring row is written — the macOS relay makes
/// this call the moment its action is final, and the flow's bytes and its ring row
/// follow through [`record_flow_io`] when its leg ends. `packets = 1` and zero
/// bytes are what the single end-of-flow record used to carry for a flow; the
/// destination belongs to that record, not to these counters.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn record_decision(trace: &sv_rules::pipeline::Trace) {
    if let Some(rt) = crate::runtime() {
        rt.record_decision(trace, 1, 0, 0);
    }
}

/// Adds one finished flow's byte totals to the decision [`record_decision`]
/// booked, and writes its trace-ring row: the entry rows that decision charged,
/// `unmatched` if that is where it left the flow, and the grand total get the
/// bytes; no hit, packet, stage, kind or bucket is counted a second time. The row
/// carries the steps the legs appended and the bytes the legs carried, exactly as
/// the single end-of-flow record did, and no existing row is ever edited.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn record_flow_io(
    trace: &sv_rules::pipeline::Trace,
    dst: &str,
    bytes_in: u64,
    bytes_out: u64,
) {
    if let Some(rt) = crate::runtime() {
        rt.record_io(trace, "unknown", dst, bytes_in, bytes_out);
    }
}

/// What a copy that ended by itself writes into the flow record: `state` and
/// `outcome`. `state` is `closed` — the transfer ended on its own, nobody reset
/// it — and `outcome` is `ok` only when bytes actually moved, `closed` for a
/// zero-byte end or a broken copy. The byte counts are the live counters, not
/// the copy's tuple: a partial write can make the two disagree.
///
/// Every guarded data path reaches this through `flow_verdict`, which adds the
/// watchdog's `stopped` verdict on top of it; a data path with no guarded copy
/// calls this directly and so never reports a verdict nobody measured.
pub(crate) fn copy_verdict(
    copied: &std::io::Result<(u64, u64)>,
    from_client: u64,
    to_client: u64,
) -> (&'static str, &'static str) {
    match copied {
        Ok(_) if from_client > 0 || to_client > 0 => ("closed", "ok"),
        _ => ("closed", "closed"),
    }
}

/// The RTT budget the direct flow's watchdog judges against: the row's own
/// latency line, floored at the absolute line an IP-only flow gets.
pub(crate) fn direct_threshold(domain: Option<&str>) -> u32 {
    match domain {
        Some(name) => crate::smart::slow_ms_for(name)
            .max(u64::from(crate::watchdog::IP_ONLY_RTT_MS)) as u32,
        None => crate::watchdog::IP_ONLY_RTT_MS,
    }
}

/// Whether a node flow's ending is evidence about the endpoint: only a clean
/// copy that moved no bytes in either direction.
pub(crate) fn node_blames_endpoint(
    outcome: &crate::watchdog::CopyOutcome,
    from_client: u64,
    to_client: u64,
) -> bool {
    from_client == 0
        && to_client == 0
        && matches!(outcome, crate::watchdog::CopyOutcome::Done(Ok(_)))
}

/// A tunnel can carry the original hostname only when the flow revealed one.
/// The pre-decision peek already pays for domain rules and smart rows; this
/// rule covers the remaining case (`ANY -> tunnel` with neither) without
/// making every direct flow wait for a ClientHello.
pub(crate) fn needs_tunnel_domain(
    action: &sv_rules::Action,
    domain: Option<&str>,
    pre_decision_peek_ran: bool,
) -> bool {
    matches!(action, sv_rules::Action::Proxy(_))
        && domain.is_none()
        && !pre_decision_peek_ran
}

/// The node gets the hostname when the flow revealed one; otherwise it gets
/// the address the application dialled. Keeping this in one place prevents the
/// Windows and macOS paths from drifting.
pub(crate) fn tunnel_target(
    domain: Option<&str>,
    target: std::net::SocketAddr,
) -> sv_out::Target {
    match domain {
        Some(name) if !name.is_empty() => sv_out::Target::Domain(name.to_string(), target.port()),
        _ => sv_out::Target::Ip(target),
    }
}

/// The final state, outcome and reset reason of one guarded copy.
pub(crate) fn flow_verdict(
    outcome: &crate::watchdog::CopyOutcome,
    from_client: u64,
    to_client: u64,
) -> (&'static str, &'static str, Option<&'static str>) {
    match outcome {
        crate::watchdog::CopyOutcome::Stopped(trigger) => {
            ("stopped", "stopped", Some(trigger.label()))
        }
        crate::watchdog::CopyOutcome::Done(copied) => {
            let (state, verdict) = copy_verdict(copied, from_client, to_client);
            (state, verdict, None)
        }
    }
}

#[cfg(test)]
mod passive_tests {
    use super::passive_outcome;
    use crate::smart::Outcome;

    #[test]
    fn a_flow_is_zero_byte_only_when_a_request_got_no_response_byte() {
        assert_eq!(passive_outcome(false, 10, 0), Outcome::ZeroByte);
        assert_eq!(passive_outcome(false, 0, 10), Outcome::Closed);
        assert_eq!(passive_outcome(false, 0, 0), Outcome::Closed);
        assert_eq!(passive_outcome(false, 10, 10), Outcome::Closed);
    }

    #[test]
    fn a_failed_tunnel_dial_is_the_only_rejected_end() {
        assert_eq!(passive_outcome(true, 0, 0), Outcome::Rejected);
        assert_eq!(passive_outcome(true, 10, 10), Outcome::Rejected);
    }

    /// The one question the passive counter asks, decided in one place: latency
    /// never makes a flow a failure, only a broken end does.
    #[test]
    fn a_slow_answer_is_never_a_failure() {
        let flow = |outcome, bytes_in, bytes_out| crate::smart::Observation {
            dial_ms: 900,
            total_ms: 1_000,
            bytes_in,
            bytes_out,
            outcome,
        };
        assert!(flow(Outcome::ZeroByte, 0, 10).failed());
        assert!(flow(Outcome::Rejected, 0, 0).failed());
        assert!(
            flow(Outcome::Closed, 0, 10).failed(),
            "closed with no response byte"
        );
        assert!(!flow(Outcome::Closed, 1, 10).failed());
        assert!(!flow(Outcome::Ok, 0, 0).failed());
    }

    /// The transport-only verdict is the shared base. A guarded copy layers its
    /// watchdog `stopped` verdict on top; an unguarded copy never claims a stop
    /// nobody measured.
    #[test]
    fn a_copy_that_carried_bytes_is_ok_and_one_that_did_not_is_closed() {
        let moved = Ok((4, 9));
        assert_eq!(super::copy_verdict(&moved, 4, 9), ("closed", "ok"));
        let empty = Ok((0, 0));
        assert_eq!(super::copy_verdict(&empty, 0, 0), ("closed", "closed"));
        let broken: std::io::Result<(u64, u64)> =
            Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "reset"));
        assert_eq!(super::copy_verdict(&broken, 0, 0), ("closed", "closed"));
        // The live counters decide, not the copy's tuple: a partial write that
        // broke still carried bytes.
        assert_eq!(super::copy_verdict(&broken, 120, 0), ("closed", "closed"));
        assert_eq!(super::copy_verdict(&empty, 120, 40), ("closed", "ok"));
    }

    #[test]
    fn a_guarded_copy_keeps_the_stop_reason_and_uses_live_byte_counts() {
        use crate::watchdog::{CopyOutcome, Trigger};
        assert_eq!(
            super::flow_verdict(
                &CopyOutcome::Stopped(Trigger::InFlightStall),
                0,
                0
            ),
            ("stopped", "stopped", Some(Trigger::InFlightStall.label()))
        );
        assert_eq!(
            super::flow_verdict(&CopyOutcome::Done(Ok((0, 0))), 0, 9),
            ("closed", "ok", None)
        );
    }

    #[test]
    fn only_a_clean_zero_byte_copy_blames_the_node_endpoint() {
        use crate::watchdog::{CopyOutcome, Trigger};
        assert!(super::node_blames_endpoint(
            &CopyOutcome::Done(Ok((0, 0))),
            0,
            0
        ));
        assert!(!super::node_blames_endpoint(
            &CopyOutcome::Done(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "reset"
            ))),
            0,
            0
        ));
        assert!(!super::node_blames_endpoint(
            &CopyOutcome::Stopped(Trigger::InFlightStall),
            0,
            0
        ));
        assert!(!super::node_blames_endpoint(
            &CopyOutcome::Done(Ok((0, 0))),
            1,
            0
        ));
        assert!(!super::node_blames_endpoint(
            &CopyOutcome::Done(Ok((0, 0))),
            0,
            9
        ));
    }
}

#[cfg(test)]
mod smart_flow_tests {
    use super::{
        degrade_to_direct, dial_nodes, refuse_unselected_family, resolve_action, route_flow,
        smart_family_selected,
    };
    use crate::groups::Cfg;
    use sv_smart::{Domain, Smart, State};

    fn model(domain: &str, state: State) -> Smart {
        let mut model = Smart::default();
        let mut entry = Domain::new(domain);
        entry.state = state;
        // `Domain::new` selects both families without the tunnel; these tests
        // need the tunnel selected so a tunnel state really reaches stage 3.
        entry.exits = Some(sv_smart::Exits::new(
            vec![sv_smart::Family::V4, sv_smart::Family::V6],
            true,
        ));
        model.domains.push(entry);
        model
    }

    #[test]
    fn a_v4_only_smart_row_rejects_an_ipv6_target() {
        let mut entry = Domain::new("v4-only.example.com");
        entry.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], false));
        assert!(!smart_family_selected(
            &entry,
            "[2001:db8::9]:443".parse().unwrap()
        ));
        assert!(smart_family_selected(&entry, "203.0.113.9:443".parse().unwrap()));
    }

    /// The refusal the two data paths share: a row that selected only IPv4 sends an
    /// IPv6 flow that ended up direct back as a reject, and says so in the trace the
    /// panel shows. A row with no family selection, and the same row against an IPv4
    /// destination, both carry on.
    #[test]
    fn a_v4_only_row_refuses_a_direct_ipv6_flow_and_no_other_does() {
        use std::net::SocketAddr;
        let v6: SocketAddr = "[2001:db8::9]:443".parse().unwrap();
        let v4: SocketAddr = "203.0.113.9:443".parse().unwrap();
        let mut entry = Domain::new("v4-only.example.com");
        entry.state = State::Tunnel;
        entry.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], true));
        let direct_trace = || sv_rules::pipeline::Trace {
            steps: vec!["选定的组没有可拨节点 → 直连".into()],
            decision: sv_rules::pipeline::Decision::Direct,
            visited: Vec::new(),
            smart: Some(sv_rules::pipeline::SmartRoute {
                entry: 0,
                decision: sv_rules::pipeline::Decision::Direct,
            }),
            tick: None,
        };
        let mut trace = direct_trace();
        assert_eq!(
            refuse_unselected_family(
                sv_rules::Action::Direct,
                Some(&entry),
                v6,
                &mut trace
            ),
            sv_rules::Action::Reject,
            "the row's family selection survives the degradation"
        );
        assert_eq!(trace.decision, sv_rules::pipeline::Decision::Block);
        assert_eq!(
            trace
                .smart
                .as_ref()
                .expect("the row is still attributed")
                .decision,
            sv_rules::pipeline::Decision::Block
        );
        assert_eq!(
            trace.steps.last().map(String::as_str),
            Some("智能路由: 目标 IPv6 未勾选 → 拒绝")
        );

        let mut trace = direct_trace();
        assert_eq!(
            refuse_unselected_family(sv_rules::Action::Direct, Some(&entry), v4, &mut trace),
            sv_rules::Action::Direct,
            "the selected family is carried"
        );
        assert_eq!(trace.steps.len(), 1, "no refusal is explained");

        // A row with no family selected at all (a plain tunnel row) is not this
        // helper's business: nothing was excluded, so nothing is refused.
        let mut plain = Domain::new("plain.example.com");
        plain.exits = Some(sv_smart::Exits::new(Vec::new(), true));
        let mut trace = direct_trace();
        assert_eq!(
            refuse_unselected_family(sv_rules::Action::Direct, Some(&plain), v6, &mut trace),
            sv_rules::Action::Direct
        );
        // No smart row, no refusal.
        let mut trace = direct_trace();
        assert_eq!(
            refuse_unselected_family(sv_rules::Action::Direct, None, v6, &mut trace),
            sv_rules::Action::Direct
        );
        // Only a direct flow can be refused: a flow still on its proxy leg is the
        // family the row asked for.
        let mut trace = direct_trace();
        assert_eq!(
            refuse_unselected_family(sv_rules::Action::Proxy(0), Some(&entry), v6, &mut trace),
            sv_rules::Action::Proxy(0)
        );
    }

    fn groups() -> Vec<Cfg> {
        vec![Cfg {
            id: "A".into(),
            members: vec!["node-1".into()],
            ..Default::default()
        }]
    }

    fn pipeline_trace() -> sv_rules::pipeline::Trace {
        sv_rules::pipeline::Trace {
            steps: vec!["评估".into()],
            decision: sv_rules::pipeline::Decision::Tunnel(0),
            visited: vec![(0, None), (1, None), (2, Some(0))],
            smart: None,
            tick: None,
        }
    }

    /// What `Pipeline::eval_decide` answers for a stage-3 hit: the decide list
    /// ran, and nothing is attributed to a stage or an entry.
    fn decide_trace() -> sv_rules::pipeline::Trace {
        sv_rules::pipeline::Trace {
            steps: vec!["阶段三: 命中 默认".into()],
            decision: sv_rules::pipeline::Decision::Tunnel(0),
            visited: Vec::new(),
            smart: None,
            tick: None,
        }
    }

    /// A tick is set by its caller, never by the shared pipeline helpers: a
    /// normal or smart-routed flow must not leak into the tick bucket.
    #[test]
    fn pipeline_and_smart_traces_carry_no_tick_attribution() {
        let pipeline = sv_rules::pipeline::parse(
            "[gate] a\nmode: blacklist\n[gate] b\nmode: blacklist\n\
             [decide] c\ndefault: direct\n",
        )
        .expect("parses");
        let ctx = sv_rules::FlowCtx::default();
        assert!(pipeline.eval(&ctx).tick.is_none(), "the gates are not a tick");
        assert!(
            pipeline.eval_decide(&ctx).tick.is_none(),
            "stage 3 alone is not a tick"
        );
        let hit = crate::smart::hit(&model("example.com", State::ForceV4), "example.com")
            .expect("a managed domain matches");
        let trace = route_flow(
            Some(hit),
            || panic!("a direct smart hit must not evaluate the pipeline"),
            || panic!("a direct smart hit must not evaluate stage 3"),
        );
        assert!(trace.tick.is_none(), "a smart hit is not a tick");
    }

    /// A tunnel tick whose group cannot be dialled leaves directly. Its tick
    /// bucket must say direct as well, or the panel books a route that never
    /// opened a tunnel.
    #[test]
    fn a_degraded_tunnel_tick_is_recorded_as_direct() {
        let mut trace = sv_rules::pipeline::Trace {
            steps: vec![],
            decision: sv_rules::pipeline::Decision::Tunnel(0),
            visited: Vec::new(),
            smart: None,
            tick: Some(sv_rules::pipeline::TickRoute {
                mode: "tunnel".into(),
                decision: sv_rules::pipeline::Decision::Tunnel(0),
            }),
        };
        degrade_to_direct(&mut trace);
        assert_eq!(trace.decision, sv_rules::pipeline::Decision::Direct);
        assert_eq!(
            trace.tick.expect("the tick attribution survives").decision,
            sv_rules::pipeline::Decision::Direct,
            "the tick bucket reports the route actually taken"
        );
    }

    /// A tunnel-state hit runs stage 3 only: the full pipeline (gates first)
    /// must not run, and the trace keeps both the smart line and the
    /// attribution that puts the flow in the smart bucket.
    #[test]
    fn a_stage3_smart_hit_runs_only_the_decide_list() {
        let hit = crate::smart::hit(&model("example.com", State::Tunnel), "example.com")
            .expect("a managed domain matches");
        let trace = route_flow(
            Some(hit),
            || panic!("a stage-3 hit must not run the gates"),
            decide_trace,
        );
        assert_eq!(
            trace.smart,
            Some(sv_rules::pipeline::SmartRoute {
                entry: 0,
                decision: sv_rules::pipeline::Decision::Tunnel(0),
            })
        );
        assert!(trace.visited.is_empty(), "no stage is attributed");
        assert_eq!(trace.decision, sv_rules::pipeline::Decision::Tunnel(0));
        assert_eq!(
            trace.steps[0],
            "智能路由: 命中 example.com → 交给阶段三"
        );
        assert_eq!(trace.steps[1], "阶段三: 命中 默认", "the decide list ran");

        // The same trace the relay hands to Runtime::record: it must land in
        // the ring and the smart bucket, with no stage or unmatched hits.
        let rt = sv_rules::runtime::Runtime::default();
        rt.record(&trace, "chrome.exe", "x:443", 1, 0, 0);
        assert_eq!(
            rt.smart(),
            sv_rules::runtime::SmartCounters {
                total: 1,
                direct: 0,
                tunnel: 1
            }
        );
        assert_eq!(rt.stage_counts(), [(0, 0); 3]);
        assert!(rt.entry(0, 0).is_none() && rt.entry(2, 0).is_none());
        assert_eq!(rt.totals().0.hits, 1);
        assert_eq!(rt.totals().1.hits, 0, "not unmatched");
        let rows = rt.traces(10);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].steps[0],
            "智能路由: 命中 example.com → 交给阶段三"
        );
        assert_eq!(rows[0].decision, sv_rules::pipeline::Decision::Tunnel(0));
        assert!(rows[0].refs.is_empty());
        assert!(rows[0].smart.is_some());
    }

    #[test]
    fn a_direct_smart_hit_carries_direct() {
        let hit = crate::smart::hit(&model("example.com", State::ForceV4), "example.com")
            .expect("a managed domain matches");
        let trace = route_flow(
            Some(hit),
            || panic!("a direct hit must not evaluate the pipeline"),
            || panic!("a direct hit must not evaluate stage 3 either"),
        );
        assert_eq!(trace.decision, sv_rules::pipeline::Decision::Direct);
        assert_eq!(
            trace.smart,
            Some(sv_rules::pipeline::SmartRoute {
                entry: 0,
                decision: sv_rules::pipeline::Decision::Direct,
            })
        );
        assert_eq!(trace.steps[0], "智能路由: 命中 example.com → 直连 v4");
    }

    /// A stage-3 tunnel with nothing to dial goes out directly, so the trace
    /// `Runtime::record` reads has to follow the action: the flow lands in the
    /// direct bucket, not in the tunnel one, and the panel row says direct too.
    #[test]
    fn a_degraded_tunnel_is_recorded_as_direct() {
        let hit = crate::smart::hit(&model("example.com", State::Tunnel), "example.com")
            .expect("a managed domain matches");
        let mut trace = route_flow(
            Some(hit),
            || panic!("a stage-3 hit must not run the gates"),
            decide_trace,
        );
        assert_eq!(
            resolve_action(&trace.decision, &[], &groups()),
            sv_rules::Action::Direct,
            "no node can serve the tunnel the route asked for"
        );
        degrade_to_direct(&mut trace);
        assert_eq!(trace.decision, sv_rules::pipeline::Decision::Direct);
        assert_eq!(
            trace.smart,
            Some(sv_rules::pipeline::SmartRoute {
                entry: 0,
                decision: sv_rules::pipeline::Decision::Direct,
            })
        );
        assert_eq!(
            trace.steps.last().map(String::as_str),
            Some("选定的组没有可拨节点 → 直连"),
            "the explanation stays"
        );

        let rt = sv_rules::runtime::Runtime::default();
        rt.record(&trace, "chrome.exe", "x:443", 1, 0, 0);
        assert_eq!(
            rt.smart(),
            sv_rules::runtime::SmartCounters {
                total: 1,
                direct: 1,
                tunnel: 0
            }
        );
        assert_eq!(rt.kinds(), [0, 1, 0], "not booked as a tunnel");
        assert_eq!(
            rt.traces(10)[0].decision,
            sv_rules::pipeline::Decision::Direct
        );
    }

    #[test]
    fn a_proxy_with_no_live_nodes_is_direct() {
        assert_eq!(
            resolve_action(&sv_rules::pipeline::Decision::Tunnel(0), &[], &groups()),
            sv_rules::Action::Direct
        );
    }

    #[test]
    fn a_proxy_for_a_group_that_does_not_exist_is_direct() {
        assert_eq!(
            resolve_action(
                &sv_rules::pipeline::Decision::Tunnel(3),
                &[node("resolve-action-no-such-group")],
                &groups(),
            ),
            sv_rules::Action::Direct
        );
    }

    /// The group the caller names has to be the group the selector holds, and
    /// its members have to name a node in the list. An installed
    /// "every node" group would make the assertion pass for a group the caller
    /// never asked for.
    #[test]
    fn a_proxy_with_a_dialable_group_stays_a_proxy() {
        // The dial order is the selector's, so this test owns the process-wide
        // group configuration the same way the selector tests do.
        let _selector = crate::select::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snapshot = SelectorSnapshot::take();
        let nodes = vec![node("resolve-action-dialable")];
        let groups = vec![group_holding("resolve-action-dialable")];
        crate::select::install_groups(groups.clone());
        assert_eq!(
            resolve_action(
                &sv_rules::pipeline::Decision::Tunnel(0),
                &nodes,
                &groups,
            ),
            sv_rules::Action::Proxy(0)
        );
    }

    /// A non-empty subscription and an existing group are not enough: the
    /// selector's dial order decides. A member list naming nodes this
    /// subscription does not carry leaves nothing to dial, so the flow goes out
    /// directly instead of opening an empty tunnel.
    #[test]
    fn a_proxy_whose_group_has_an_empty_dial_order_is_direct() {
        let _selector = crate::select::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snapshot = SelectorSnapshot::take();
        let nodes = vec![node("resolve-action-present")];
        let groups = vec![group_holding("resolve-action-absent")];
        crate::select::install_groups(groups.clone());
        assert_eq!(
            resolve_action(
                &sv_rules::pipeline::Decision::Tunnel(0),
                &nodes,
                &groups,
            ),
            sv_rules::Action::Direct
        );
    }

    /// The relay decides on the list the dial path dials, not on the capture it
    /// started with: after a refresh renamed the nodes, the group the startup
    /// list could not serve has to become a real tunnel.
    #[test]
    fn a_refreshed_subscription_serves_a_group_the_captured_list_cannot() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _selector = crate::select::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snapshot = SelectorSnapshot::take();
        let groups = vec![group_holding("resolve-action-refreshed")];
        crate::select::install_groups(groups.clone());
        crate::set_live_nodes(vec![node("resolve-action-refreshed")]);
        let captured = vec![node("resolve-action-stale")];
        assert_eq!(
            resolve_action(
                &sv_rules::pipeline::Decision::Tunnel(0),
                &captured,
                &groups,
            ),
            sv_rules::Action::Direct,
            "the startup list cannot serve the group"
        );
        let dialed = dial_nodes(&captured);
        assert_eq!(
            resolve_action(
                &sv_rules::pipeline::Decision::Tunnel(0),
                &dialed,
                &groups,
            ),
            sv_rules::Action::Proxy(0),
            "the live list the dial path uses can"
        );
    }

    /// An empty live subscription falls back to the run's captured list. If
    /// that list is empty too, the shared action guard degrades before any
    /// tunnel dial or group lookup can produce an empty route.
    #[test]
    fn an_empty_subscription_is_guarded_before_the_tunnel_leg() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _selector = crate::select::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snapshot = SelectorSnapshot::take();
        crate::set_live_nodes(Vec::new());
        let captured = vec![node("resolve-action-captured")];
        let groups = vec![group_holding("resolve-action-captured")];
        crate::select::install_groups(groups.clone());
        let dialed = dial_nodes(&captured);
        assert_eq!(dialed.as_ref(), captured.as_slice());
        assert_eq!(
            resolve_action(
                &sv_rules::pipeline::Decision::Tunnel(0),
                &dialed,
                &groups
            ),
            sv_rules::Action::Proxy(0)
        );
        let empty = dial_nodes(&[]);
        assert!(empty.is_empty());
        assert_eq!(
            resolve_action(
                &sv_rules::pipeline::Decision::Tunnel(0),
                &empty,
                &groups
            ),
            sv_rules::Action::Direct
        );
    }

    /// Saves the process-wide selector state and puts it back when the test
    /// ends, assertion failure included: `install_groups` and `set_live_nodes`
    /// are shared by every test in this binary.
    struct SelectorSnapshot {
        groups: Vec<crate::groups::Cfg>,
        nodes: Vec<sv_model::Node>,
    }

    impl SelectorSnapshot {
        fn take() -> Self {
            Self {
                groups: crate::select::installed_groups(),
                nodes: crate::live_nodes(),
            }
        }
    }

    impl Drop for SelectorSnapshot {
        fn drop(&mut self) {
            crate::select::install_groups(self.groups.clone());
            crate::set_live_nodes(self.nodes.clone());
        }
    }

    /// A group whose only member is `member`, so the index, the id and the
    /// member list all describe the same thing the caller names.
    fn group_holding(member: &str) -> Cfg {
        Cfg {
            id: "A".into(),
            members: vec![member.into()],
            ..Default::default()
        }
    }

    #[test]
    fn direct_and_block_need_no_node_at_all() {
        assert_eq!(
            resolve_action(&sv_rules::pipeline::Decision::Direct, &[], &[]),
            sv_rules::Action::Direct
        );
        assert_eq!(
            resolve_action(&sv_rules::pipeline::Decision::Block, &[], &[]),
            sv_rules::Action::Reject
        );
    }

    fn node(name: &str) -> sv_model::Node {
        // A unique endpoint per test: the selector's health table is
        // process-wide, and a shared endpoint could park a node another test
        // needs dialable.
        sv_model::Node::new(
            0,
            name.into(),
            format!("{name}.test.invalid"),
            443,
            "p".into(),
            "s".into(),
            true,
        )
    }

    #[test]
    fn a_snapshot_with_zero_domains_leaves_the_pipeline_path_untouched() {
        let model = Smart::default();
        assert!(crate::smart::hit(&model, "example.com").is_none());
        let mut evaluated = 0;
        let trace = route_flow(
            None,
            || {
                evaluated += 1;
                pipeline_trace()
            },
            || panic!("a miss runs the full pipeline, not stage 3 alone"),
        );
        assert_eq!(
            evaluated, 1,
            "the pipeline still decides when smart is empty"
        );
        assert!(trace.smart.is_none());
        assert_eq!(
            trace.visited,
            vec![(0, None), (1, None), (2, Some(0))],
            "the pipeline's visitation is preserved"
        );
    }
}

#[cfg(test)]
mod record_tests {
    use std::sync::Arc;

    /// The `Runtime` this test binary books flow records into. `RUNTIME` is a
    /// process-wide `OnceCell` that keeps the first one installed, so this reads
    /// the counters relative to what it sees first rather than assuming the binary
    /// starts empty.
    fn runtime() -> Arc<sv_rules::runtime::Runtime> {
        crate::set_runtime(Arc::new(sv_rules::runtime::Runtime::default()));
        Arc::clone(crate::runtime().expect("set_runtime installed one"))
    }

    /// The two tests below book into the same process-wide `Runtime`, so they take
    /// turns: without this, the second one's booking could land between the first
    /// one's baseline read and its assertions.
    static BOOKING: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// The macOS relay books the flow when the decision is final and hands the
    /// byte totals and the trace row to the end of its leg, so the panel has to see
    /// the decision — the hits on the entries that made it, the kind counter, the
    /// stage counters — before a single byte is known, while the feed row still
    /// only appears once the flow has ended. Unique entry indices and a unique
    /// destination keep this test's rows its own.
    #[test]
    fn a_booked_decision_is_visible_before_a_byte_is_recorded() {
        let rt = runtime();
        let _booking = BOOKING.lock().unwrap_or_else(|e| e.into_inner());
        let dst = "198.51.100.77:443";
        let trace = sv_rules::pipeline::Trace {
            steps: vec![
                "（白名单）: 命中 DOMAIN-SUFFIX: example.test".into(),
                "阶段三: 命中 默认".into(),
            ],
            decision: sv_rules::pipeline::Decision::Tunnel(0),
            visited: vec![(0, Some(61)), (2, Some(63))],
            smart: None,
            tick: None,
        };
        let kinds = rt.kinds();
        assert!(
            rt.entry(0, 61).is_none() && rt.entry(2, 63).is_none(),
            "nothing is booked before the flow"
        );

        super::record_decision(&trace);

        assert_eq!(
            rt.entry(0, 61).expect("the whitelist hit").hits,
            1,
            "the gate hit is there while the leg has carried nothing"
        );
        let decided = rt.entry(2, 63).expect("the decide hit");
        assert_eq!(decided.hits, 1);
        assert_eq!(
            (decided.packets, decided.bytes_in, decided.bytes_out),
            (1, 0, 0),
            "the flow is counted, its traffic is not"
        );
        assert!(
            rt.kinds()[0] >= kinds[0] + 1,
            "the tunnel count moved with the decision: {:?} -> {:?}",
            kinds,
            rt.kinds()
        );
        assert_eq!(
            rt.traces(200).iter().filter(|r| r.dst == dst).count(),
            0,
            "no feed row until the flow ends"
        );

        super::record_flow_io(&trace, dst, 512, 8_192);

        let decided = rt.entry(2, 63).expect("the decide hit");
        assert_eq!(decided.hits, 1, "the byte record books no second flow");
        assert_eq!((decided.bytes_in, decided.bytes_out), (512, 8_192));
        assert_eq!(rt.entry(0, 61).expect("the whitelist hit").hits, 1);
        let rows: Vec<_> = rt.traces(200).into_iter().filter(|r| r.dst == dst).collect();
        assert_eq!(rows.len(), 1, "the feed row arrives with the flow's end");
        assert_eq!(
            (rows[0].bytes_in, rows[0].bytes_out),
            (512, 8_192),
            "and carries the leg's totals"
        );
    }

    /// One call feeds the panel: a finished flow moves the kind counter, the stage
    /// attribution and the trace ring together, carrying the flow's own byte
    /// totals, and a smart-decided flow is booked in the panel's smart bucket and
    /// attributed to no stage entry. Both data paths hand these arguments over at
    /// the same point of their flow path, which is why a flow this machine carried
    /// has to show up in the same counters and the same lines a Windows flow does.
    ///
    /// This is the Windows shape: one call per flow, made at the end, with the
    /// bytes already known. The macOS relay splits the same observation into
    /// `record_decision` plus `record_flow_io`, which the test above covers.
    #[test]
    fn the_shared_record_books_a_plain_and_a_smart_flow() {
        let rt = runtime();
        let _booking = BOOKING.lock().unwrap_or_else(|e| e.into_inner());
        let kinds = rt.kinds();
        let ring = rt.traces(1).len();
        let stage = rt.entry(2, 0).map(|c| c.hits).unwrap_or(0);
        let smart = rt.smart();
        super::record_flow(
            &sv_rules::pipeline::Trace {
                steps: vec!["阶段三: 命中 默认".into(), "节点 hk-1".into()],
                decision: sv_rules::pipeline::Decision::Tunnel(0),
                visited: vec![(2, Some(0))],
                smart: None,
                tick: None,
            },
            "203.0.113.9:443",
            1,
            120,
            4_096,
        );
        let after = rt.kinds();
        assert_eq!(after[0], kinds[0] + 1, "one more tunnel flow");
        assert_eq!(
            (after[1], after[2]),
            (kinds[1], kinds[2]),
            "nothing else is booked"
        );
        assert_eq!(
            rt.entry(2, 0).expect("the decide entry is counted").hits,
            stage + 1,
            "the stage attribution moved"
        );
        let rows = rt.traces(200);
        assert_eq!(rows.len(), ring + 1, "the trace ring gained the flow");
        let row = &rows[0];
        assert_eq!(row.dst, "203.0.113.9:443");
        assert_eq!((row.bytes_in, row.bytes_out), (120, 4_096), "the leg's totals");
        assert_eq!(row.app, "unknown", "the placeholder both data paths pass");
        assert_eq!(row.decision, sv_rules::pipeline::Decision::Tunnel(0));
        assert_eq!(row.refs, vec![(2, Some(0))]);

        super::record_flow(
            &sv_rules::pipeline::Trace {
                steps: vec!["智能路由: 命中 example.com → 交给阶段三".into()],
                decision: sv_rules::pipeline::Decision::Tunnel(0),
                visited: Vec::new(),
                smart: Some(sv_rules::pipeline::SmartRoute {
                    entry: 0,
                    decision: sv_rules::pipeline::Decision::Tunnel(0),
                }),
                tick: None,
            },
            "203.0.113.10:443",
            1,
            80,
            1_024,
        );
        let booked = rt.smart();
        assert_eq!(booked.total, smart.total + 1, "the 智能路由 line moved");
        assert_eq!(booked.tunnel, smart.tunnel + 1);
        assert_eq!(booked.direct, smart.direct);
        let rows = rt.traces(200);
        assert_eq!(rows.len(), ring + 2, "and so did its ring row");
        let row = &rows[0];
        assert_eq!(row.dst, "203.0.113.10:443");
        assert!(row.smart.is_some(), "the row says the smart model decided it");
        assert!(row.refs.is_empty(), "and attributed it to no stage entry");
        assert_eq!(
            rt.entry(2, 0).expect("the decide entry").hits,
            stage + 1,
            "a smart flow adds no stage attribution"
        );
    }
}

#[cfg(test)]
mod direct_threshold_tests {
    use std::sync::Arc;
    use sv_smart::{Domain, Smart, Thresholds};

    /// The watchdog's line and the probe's `Slow` line are one configured number:
    /// the row's `slow_ms`, floored at the absolute line an IP-only flow gets.
    /// A row that allows 900 ms must not have its direct flows declared suspect at
    /// 300 ms, and a row with a tiny line still gets the floor. Nothing is learned.
    #[test]
    fn a_smart_row_sets_the_budget_and_the_floor_holds() {
        // The routing snapshot is process-wide and the probe's prompt set is
        // consulted through it: serialize with both families, `PROMPT_TEST_LOCK`
        // first, the same order `policy_watch_tests` takes them in.
        let _probe = crate::probe::PROMPT_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _guard = crate::smart::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let install = |name: &str, slow_ms: u32| {
            let mut model = Smart::default();
            let mut entry = Domain::new(name);
            entry.thresholds = Thresholds { slow_ms };
            model.domains.push(entry);
            crate::install_routing(crate::RoutingUpdate::Smart {
                profile: "A",
                smart: Arc::new(model),
            });
        };

        assert_eq!(
            super::direct_threshold(None),
            300,
            "an IP-only flow gets the flat line"
        );

        install("wide.example.com", 900);
        assert_eq!(
            super::direct_threshold(Some("wide.example.com")),
            900,
            "the row's own line is the budget"
        );

        install("tight.example.com", 100);
        assert_eq!(
            super::direct_threshold(Some("tight.example.com")),
            300,
            "a line below the IP-only floor still gets the floor"
        );

        assert_eq!(
            super::direct_threshold(Some("absent.example.com")),
            Thresholds::default().slow_ms as u32,
            "a name the snapshot does not list falls back to the model default"
        );

        crate::install_routing(crate::RoutingUpdate::Smart {
            profile: "A",
            smart: Arc::new(Smart::default()),
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use sv_smart::{Domain, Smart};

    /// A dead direct dial is a failure, so it asks for a probe through the
    /// throttled failure channel and never through the prompt channel: the prompt
    /// channel exists for a user config change and must stay immediate. Two dials
    /// to the same row inside its minimum gap still start only one round.
    #[test]
    fn dial_failure_uses_failure_channel_not_prompt() {
        // The routing snapshot is process-wide and both probe channels are read
        // through it, so this takes the global state lock first, then the probe
        // channel lock — the one lock order every state-touching test keeps.
        let _state = crate::TEST_STATE_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _probe = crate::probe::PROMPT_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let profile = "dial-fail";
        let name = "dial-fail.example";
        let mut model = Smart::default();
        model.domains.push(Domain::new(name));
        crate::install_routing(crate::RoutingUpdate::Smart {
            profile,
            smart: Arc::new(model),
        });
        crate::probe::clear_prompt(name);
        crate::probe::clear_failure(profile, name);

        super::note_direct_dial_failure(Some(name), profile, "203.0.113.7:443".parse().unwrap());
        assert_eq!(
            crate::probe::prompt_count(name),
            0,
            "a dial failure no longer borrows the prompt channel"
        );
        assert_eq!(
            crate::probe::failure_count(profile, name),
            1,
            "the failure channel got the request"
        );

        super::note_direct_dial_failure(Some(name), profile, "203.0.113.8:443".parse().unwrap());
        assert_eq!(
            crate::probe::failure_count(profile, name),
            1,
            "the second dial inside the row's gap is refused, so one failure still means one round"
        );
        assert_eq!(crate::probe::prompt_count(name), 0);

        crate::probe::clear_failure(profile, name);
        crate::install_routing(crate::RoutingUpdate::Smart {
            profile: "A",
            smart: Arc::new(Smart::default()),
        });
    }
}

#[cfg(test)]
mod tunnel_target_tests {
    use super::*;

    #[test]
    fn a_proxy_without_a_name_needs_a_domain_peek() {
        assert!(needs_tunnel_domain(&sv_rules::Action::Proxy(0), None, false));
        assert!(!needs_tunnel_domain(
            &sv_rules::Action::Proxy(0),
            Some("example.com"),
            false,
        ));
        assert!(!needs_tunnel_domain(&sv_rules::Action::Direct, None, false));
        assert!(!needs_tunnel_domain(&sv_rules::Action::Reject, None, false));
        assert!(!needs_tunnel_domain(
            &sv_rules::Action::Proxy(0),
            None,
            true,
        ));
    }

    #[test]
    fn a_tunnel_target_prefers_the_domain_and_falls_back_to_the_captured_ip() {
        let target: std::net::SocketAddr = "203.0.113.9:443".parse().unwrap();
        assert_eq!(
            tunnel_target(Some("example.com"), target),
            sv_out::Target::Domain("example.com".into(), 443)
        );
        assert_eq!(tunnel_target(None, target), sv_out::Target::Ip(target));
        assert_eq!(
            tunnel_target(Some(""), target),
            sv_out::Target::Ip(target),
            "an empty name is not a tunnel target"
        );
    }
}

#[cfg(test)]
mod direct_dial_tests {
    use super::{direct_dial_target, DirectDialMode};
    use std::net::SocketAddr;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn takeover_substitutes_test_net_3_and_passes_everything_else() {
        assert_eq!(
            direct_dial_target(
                addr("203.0.113.9:443"),
                DirectDialMode::Takeover,
                "full takeover"
            )
            .unwrap(),
            addr("1.1.1.1:80")
        );
        assert_eq!(
            direct_dial_target(
                addr("198.51.100.9:443"),
                DirectDialMode::Takeover,
                "full takeover"
            )
            .unwrap(),
            addr("198.51.100.9:443")
        );
        assert_eq!(
            direct_dial_target(
                addr("[2001:db8::9]:443"),
                DirectDialMode::Takeover,
                "full takeover"
            )
            .unwrap(),
            addr("[2001:db8::9]:443")
        );
    }

    #[test]
    fn scoped_refuses_only_in_prefix_non_test_net_3() {
        assert_eq!(
            direct_dial_target(
                addr("203.0.113.9:443"),
                DirectDialMode::Scoped {
                    inside_capture: true
                },
                "203.0.113.0/24"
            )
            .unwrap(),
            addr("1.1.1.1:80")
        );
        let why = direct_dial_target(
            addr("198.51.100.9:443"),
            DirectDialMode::Scoped {
                inside_capture: true
            },
            "203.0.113.0/24",
        )
        .unwrap_err();
        assert_eq!(
            why,
            "direct dial 198.51.100.9:443 would loop back into the captured 203.0.113.0/24: the scoped dial has an unpinned fallback, so the destination must stay outside the capture"
        );
        assert_eq!(
            direct_dial_target(
                addr("203.0.113.9:443"),
                DirectDialMode::Scoped {
                    inside_capture: false
                },
                "203.0.113.0/24"
            )
            .unwrap(),
            addr("203.0.113.9:443"),
            "outside the capture the destination is unchanged"
        );
    }
}

#[cfg(test)]
mod tick_tests {
    use super::{
        flow_wants_domain_names, learned_flow_name, tick_action, tick_trace,
    };
    use crate::tick::{ActiveTick, Mode};
    use std::time::{Duration, Instant};
    use sv_rules::pipeline::{Decide, Decision, Gate, Pipeline, TickRoute};

    fn ctx() -> sv_rules::FlowCtx {
        sv_rules::FlowCtx {
            domain: Some("tick.example.com".into()),
            ..Default::default()
        }
    }

    /// Both gates block and stage 3 blocks: an IP tick can only be direct if it
    /// never evaluates any part of this pipeline.
    fn pipeline_that_blocks_everything() -> Pipeline {
        let blocking_gate = |name: &str| Gate {
            name: name.into(),
            mode: sv_rules::pipeline::Mode::Blacklist,
            entries: vec![(sv_rules::Conditions::default(), "all".into())],
        };
        Pipeline {
            first: blocking_gate("gate-1"),
            second: blocking_gate("gate-2"),
            decide: Decide {
                name: "decide".into(),
                entries: Vec::new(),
                default: Decision::Block,
            },
            miss: Decision::Block,
        }
    }

    /// The gates block, but stage 3 tunnels: a tunnel tick can only reach
    /// `Tunnel(0)` if it skips the gates and evaluates the decide list alone.
    fn pipeline_with_gate_block_but_decide_tunnel() -> Pipeline {
        let mut pipeline = pipeline_that_blocks_everything();
        pipeline.decide.entries = vec![(
            sv_rules::Conditions::default(),
            Decision::Tunnel(0),
            "ANY".into(),
        )];
        pipeline
    }

    #[test]
    fn an_ip_tick_is_direct_without_running_stage3() {
        let tick = ActiveTick {
            mode: Mode::Ip,
            ip: Some("8.8.8.8".parse().unwrap()),
            expires_at: Instant::now() + Duration::from_secs(60),
        };
        let pipeline = pipeline_that_blocks_everything();
        assert_eq!(pipeline.eval(&ctx()).decision, Decision::Block);
        assert_eq!(pipeline.eval_decide(&ctx()).decision, Decision::Block);

        let trace = tick_trace(&tick, &pipeline, &ctx());
        assert_eq!(trace.decision, Decision::Direct);
        assert_eq!(trace.tick.as_ref().unwrap().mode, "ip");
        assert_eq!(trace.tick.as_ref().unwrap().decision, Decision::Direct);
        assert!(trace.visited.is_empty());
        assert!(trace.smart.is_none());
        assert_eq!(
            trace.steps,
            vec!["Agent Tick: tick.example.com -> direct 8.8.8.8"]
        );
    }

    #[test]
    fn a_tunnel_tick_runs_stage3_only() {
        let tick = ActiveTick {
            mode: Mode::Tunnel,
            ip: None,
            expires_at: Instant::now() + Duration::from_secs(60),
        };
        let pipeline = pipeline_with_gate_block_but_decide_tunnel();
        assert_eq!(pipeline.eval(&ctx()).decision, Decision::Block);

        let trace = tick_trace(&tick, &pipeline, &ctx());
        assert_eq!(trace.decision, Decision::Tunnel(0));
        assert!(trace.visited.is_empty());
        assert!(trace.steps.iter().any(|s| s.contains("阶段三")));
        assert_eq!(trace.steps[0], "Agent Tick: tick.example.com -> 阶段三");
        assert!(trace.smart.is_none());
        assert_eq!(
            trace.tick,
            Some(TickRoute {
                mode: "tunnel".into(),
                decision: Decision::Tunnel(0),
            })
        );
    }

    /// The action half of the fork, pinned: an IP tick is answered outright, so
    /// even a stage 3 that would block cannot reject it; a tunnel tick inherits
    /// the stage-3 action; a flow without a tick is the old `resolve_action`.
    #[test]
    fn the_tick_mode_decides_whether_stage3_answers_for_the_action() {
        let live = ActiveTick {
            mode: Mode::Ip,
            ip: Some("8.8.8.8".parse().unwrap()),
            expires_at: Instant::now() + Duration::from_secs(60),
        };
        let tunnel = ActiveTick {
            mode: Mode::Tunnel,
            ip: None,
            expires_at: Instant::now() + Duration::from_secs(60),
        };
        let nodes: [sv_model::Node; 0] = [];
        let groups: [crate::groups::Cfg; 0] = [];
        assert_eq!(
            tick_action(Some(live), &Decision::Block, &nodes, &groups),
            sv_rules::Action::Direct,
            "the IP tick never asked stage 3, so its block cannot reject it"
        );
        assert_eq!(
            tick_action(Some(tunnel), &Decision::Block, &nodes, &groups),
            sv_rules::Action::Reject,
            "the tunnel tick inherits the stage-3 answer"
        );
        assert_eq!(
            tick_action(None, &Decision::Block, &nodes, &groups),
            sv_rules::Action::Reject,
            "without a tick the old path answers"
        );
    }

    /// A policy with neither domain rules nor smart rows: a live tick is the
    /// only reason the data path would learn a name at all.
    fn empty_pipeline() -> Pipeline {
        Pipeline {
            first: Gate {
                name: "gate-1".into(),
                mode: sv_rules::pipeline::Mode::Blacklist,
                entries: vec![],
            },
            second: Gate {
                name: "gate-2".into(),
                mode: sv_rules::pipeline::Mode::Blacklist,
                entries: vec![],
            },
            decide: Decide {
                name: "decide".into(),
                entries: vec![],
                default: Decision::Direct,
            },
            miss: Decision::Direct,
        }
    }

    /// The two name-learning seams the data paths actually call, against the
    /// live registry: `flow_wants_domain_names` is the gate that pays for the
    /// peek, and `learned_flow_name` is the filtered table read. Both must
    /// reach the tick hook — delete `crate::tick` from either one and this
    /// test is red, which is exactly the wiring the relay tests alone could
    /// not pin.
    #[test]
    fn the_live_tick_reaches_the_name_learning_wiring() {
        let _state = crate::TEST_STATE_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ticks = crate::tick::TICK_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::tick::clear();
        let pipeline = empty_pipeline();
        assert!(!pipeline.uses_domains(), "this policy never keys on a name");
        let target: std::net::SocketAddr = "203.0.113.9:443".parse().unwrap();
        crate::note_name("203.0.113.9", "wiring.example");
        assert!(
            !flow_wants_domain_names(&pipeline, None),
            "nothing asks for a name before a tick exists"
        );
        assert_eq!(
            learned_flow_name(target, &pipeline, None),
            None,
            "a learned name nobody can act on stays hidden"
        );

        crate::tick::install("wiring.example", Mode::Tunnel, None, 60).unwrap();
        assert!(
            flow_wants_domain_names(&pipeline, None),
            "a live tick pays for the peek"
        );
        assert_eq!(
            learned_flow_name(target, &pipeline, None).as_deref(),
            Some("wiring.example"),
            "the table read acts on the tick's claim to that name"
        );

        crate::tick::clear();
        assert!(
            !flow_wants_domain_names(&pipeline, None),
            "and the gate closes again when it dies"
        );
    }
}
