//! Experimental V2.1.1 resolver hardening.
//!
//! V2.1.1 adds the ban-evasion screening predicate and power-phase local-auth
//! gate to the shared V2.1 pipeline. The resolver keeps a shared pipeline, but
//! all V2.1.1-only policy decisions and predicates are named here so stable
//! V2.1 cannot acquire these semantics accidentally.

use crate::basespec::event_types::EventType;
use crate::basespec::rezzy_types::{EventContent, EventId, LeanEvent, StateKey, StateResVersion};
use crate::state::at::SharedState;
use core::borrow::Borrow;

/// Whether the selected resolver enables V2.1.1-only hardening.
#[must_use]
pub const fn enabled(version: StateResVersion) -> bool {
    matches!(version, StateResVersion::V2_1_1)
}

/// Returns whether `ev`'s sender is already banned in the resolved state.
///
/// The unconflicted state is the fallback because V2.1+ starts resolution from
/// an empty working state. Power events are complete before this predicate is
/// used, so removing the sender's non-power events is equivalent to their
/// later authorization failure.
pub(crate) fn is_sender_banned<Id, C, K>(
    ev: &LeanEvent<Id, C, K>,
    resolved: &SharedState<Id, K>,
    unconflicted_state: &SharedState<Id, K>,
    events: &impl crate::basespec::rezzy_types::EventProvider<Id, C, LeanEvent<Id, C, K>>,
) -> bool
where
    Id: EventId,
    C: EventContent,
    K: StateKey + Ord + Clone + AsRef<str>,
    for<'q> (EventType, K): Borrow<dyn crate::auth::StateKeyDyn + 'q>,
{
    use crate::auth::StateKeyDyn;
    use crate::basespec::event_types::{MEM_BAN, M_ROOM_MEMBER};

    let query: &dyn StateKeyDyn = &(M_ROOM_MEMBER, ev.sender.as_str());
    let member_id = resolved
        .get(query)
        .or_else(|| unconflicted_state.get(query));
    member_id.is_some_and(|id| {
        events
            .get_event(id)
            .is_some_and(|member| member.get_membership() == Some(MEM_BAN))
    })
}
