//! Decision helpers shared by the Windows relay and the macOS data path.
//!
//! Neither helper touches platform state; both are pure functions of their
//! arguments, so both platforms must see the same answer.

/// Concurrent accepted flows. Each one owns a netstack socket with its own TCP
/// buffers, so this is the second memory ceiling: the socket buffers are small,
/// but "small × unbounded" is still unbounded. A refused flow costs the client a
/// reconnect, not the machine.
pub(crate) const MAX_CONCURRENT_FLOWS: usize = 512;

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
}
