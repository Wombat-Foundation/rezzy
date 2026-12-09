//! Experimental V2.1.1 resolver variant (ban-evasion hardening).
//!
//! Lineage node: V2.1 → **V2.1.1** → { `msc4242` (V2.2), [`cdo`] (V3) }.
//! Children derive from their parent's rules and override only what they
//! change.
//!
//! A child of stable V2.1. [`V2_1_1`] is a zero-sized [`Rules`] type that
//! overrides four leaf functions and inherits every other stock behaviour.
//! Stable resolver code is generic over [`Rules`] and never names this type, so
//! `resolve::<V2_1_1>` is a separate instantiation with a fully static call
//! graph.

pub mod cdo;

use crate::auth::StateKeyDyn;
use crate::basespec::event_types::{EventType, MEM_BAN, M_ROOM_MEMBER};
use crate::basespec::rezzy_types::{
    EventContent, EventId, EventProvider, LeanEvent, StateKey, StateResVersion,
};
use crate::basespec::rules::{LocalAuthQuery, Rules};
use crate::state::at::SharedState;
use core::borrow::Borrow;

/// The V2.1.1 resolver version (metadata; behaviour lives in [`V2_1_1`]).
pub const VERSION: StateResVersion = StateResVersion::V2_1.derive("V2_1_1");

/// V2.1.1 rules: stock V2.1 plus power-phase local-auth restriction, transitive
/// auth traversal, and banned-sender screening.
#[derive(Clone, Copy, Debug, Default)]
pub struct V2_1_1;

impl Rules for V2_1_1 {
    fn lookup(
        room_version: &str,
    ) -> Option<&'static crate::basespec::room_versions::RoomVersionSpec> {
        crate::unstable::room_versions::lookup_any(room_version)
    }

    fn admits(version: StateResVersion) -> bool {
        version.name() == VERSION.name()
    }

    /// During the power phase a required auth event (power levels or join
    /// rules) may only stand in for the resolved state when nothing resolved
    /// exists for the key and the candidate is itself a power-phase event.
    fn local_auth_allowed(query: LocalAuthQuery) -> bool {
        !(query.is_power_phase && query.is_required_type)
            || (!query.in_resolved && query.candidate_is_power)
    }

    /// V2.1.1 replaces the unbounded DFS with a memoized BFS: auth parents are
    /// enqueued one level deeper.
    fn parent_traversal_depth(current: usize) -> Option<usize> {
        Some(current.saturating_add(1))
    }

    /// Memoized ancestors are merged at their combined depth.
    fn cached_ancestor_depth(current: usize, ancestor: usize) -> Option<usize> {
        Some(current.saturating_add(ancestor))
    }

    /// Drops events whose sender is already banned in the resolved state
    /// (`unconflicted_state` is the fallback membership source). Power events
    /// are complete before screening, so removing a banned sender's non-power
    /// events is equivalent to their later authorization failure.
    fn screens_event<Id, C, K>(
        ev: &LeanEvent<Id, C, K>,
        resolved: &SharedState<Id, K>,
        unconflicted_state: &SharedState<Id, K>,
        events: &impl EventProvider<Id, C, LeanEvent<Id, C, K>>,
    ) -> bool
    where
        Id: EventId,
        C: EventContent,
        K: StateKey + Ord + Clone + AsRef<str>,
        for<'q> (EventType, K): Borrow<dyn StateKeyDyn + 'q>,
    {
        let query: &dyn StateKeyDyn = &(M_ROOM_MEMBER, ev.sender.as_str());
        let member_id = resolved
            .get(query)
            .or_else(|| unconflicted_state.get(query));
        member_id.and_then(|id| events.get_event(id)?.get_membership()) == Some(MEM_BAN)
    }

    fn screen_events<'a, Id, C, K>(
        events: alloc::vec::Vec<&'a LeanEvent<Id, C, K>>,
        resolved: &SharedState<Id, K>,
        unconflicted_state: &SharedState<Id, K>,
        context: &impl EventProvider<Id, C, LeanEvent<Id, C, K>>,
    ) -> alloc::vec::Vec<&'a LeanEvent<Id, C, K>>
    where
        Id: EventId,
        C: EventContent,
        K: StateKey + Ord + Clone + AsRef<str>,
        for<'q> (EventType, K): Borrow<dyn StateKeyDyn + 'q>,
    {
        events
            .into_iter()
            .filter(|ev| !Self::screens_event(ev, resolved, unconflicted_state, context))
            .collect()
    }
}

/// Resolves state maps under V2.1.1 rules: a direct call into the
/// [`V2_1_1`] instantiation, with no runtime version dispatch.
#[must_use]
pub fn resolve_v2_1_1<Id, C, S>(
    state_maps: &[crate::state::at::SharedState<Id>],
    event_context: &crate::HashMap<Id, crate::basespec::rezzy_types::LeanEvent<Id, C>, S>,
) -> crate::state::at::SharedState<Id>
where
    Id: crate::basespec::rezzy_types::EventId,
    C: crate::basespec::rezzy_types::EventContent + Clone,
    S: core::hash::BuildHasher,
{
    crate::resolve::multi::resolve_state_maps_with(V2_1_1, state_maps, event_context, VERSION)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::basespec::event_types::MEM_JOIN;
    use crate::HashMap;
    use alloc::string::{String, ToString};

    fn member_ev(id: &str, sender: &str, target: &str, membership: &str) -> LeanEvent {
        LeanEvent {
            event_id: id.into(),
            event_type: M_ROOM_MEMBER.into(),
            state_key: Some(target.into()),
            sender: sender.into(),
            content: crate::json!({ "membership": membership }),
            ..Default::default()
        }
    }

    /// Senders banned in `resolved`, or only in the unconflicted fallback, are
    /// screened; everyone else is kept.
    #[test]
    fn screens_banned_senders_only() {
        let mut events: HashMap<String, LeanEvent> = HashMap::new();
        events.insert("$ban".into(), member_ev("$ban", "@admin", "@bob", MEM_BAN));
        events.insert(
            "$join".into(),
            member_ev("$join", "@admin", "@carol", MEM_JOIN),
        );
        let mut resolved: SharedState<String, String> = SharedState::new();
        resolved.insert(
            (EventType::from(M_ROOM_MEMBER), "@bob".to_string()),
            "$ban".into(),
        );
        resolved.insert(
            (EventType::from(M_ROOM_MEMBER), "@carol".to_string()),
            "$join".into(),
        );
        let mut unconflicted: SharedState<String, String> = SharedState::new();
        unconflicted.insert(
            (EventType::from(M_ROOM_MEMBER), "@dave".to_string()),
            "$ban".into(),
        );

        let screened = |sender: &str| {
            let ev = member_ev("$x", sender, sender, MEM_JOIN);
            V2_1_1::screens_event(&ev, &resolved, &unconflicted, &events)
        };
        assert!(screened("@bob"));
        assert!(screened("@dave"));
        assert!(!screened("@carol"));
        assert!(!screened("@erin"));
    }
}
