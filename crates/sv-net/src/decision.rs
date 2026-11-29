//! Decision helpers shared by the Windows relay and the macOS data path.
//!
//! Neither helper touches platform state; both are pure functions of their
//! arguments, so both platforms must see the same answer.

/// Concurrent accepted flows. Each one owns a netstack socket with its own TCP
/// buffers, so this is the second memory ceiling: the socket buffers are small,
/// but "small × unbounded" is still unbounded. A refused flow costs the client a
/// reconnect, not the machine.
pub(crate) const MAX_CONCURRENT_FLOWS: usize = 512;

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
