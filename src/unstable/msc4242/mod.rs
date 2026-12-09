//! Experimental MSC4242 State DAG implementation (State Resolution V2.2).
//!
//! This API is deliberately exposed under `rezzy::unstable::msc4242`; it is
//! not part of the stable `rezzy::state` module.

pub mod dag;

use crate::basespec::rezzy_types::StateResVersion;

/// The V2.2 (State DAG) resolver version: V2.1.1 plus State DAG authorization.
pub const VERSION: StateResVersion = crate::unstable::v2_1_1::VERSION.derive("V2_2");

/// V2.2 rules: inherit V2.1.1 behavior, replace auth-chain operations with
/// State-DAG operations, and admit only the V2.2 version.
#[derive(Clone, Copy, Debug, Default)]
pub struct V2_2;

impl crate::basespec::rules::Rules for V2_2 {
    fn lookup(
        room_version: &str,
    ) -> Option<&'static crate::basespec::room_versions::RoomVersionSpec> {
        crate::unstable::room_versions::lookup_any(room_version)
    }

    fn admits(version: StateResVersion) -> bool {
        version.name() == VERSION.name()
    }

    /// The State DAG wire format replaces `auth_events` with
    /// `prev_state_events`; redaction must keep it so signed events survive
    /// with their hashes/signatures intact.
    fn redact_top_level(
        value: &crate::json::Value,
        spec: &crate::basespec::room_versions::RoomVersionSpec,
    ) -> crate::json::Object {
        let mut out = crate::basespec::rezzy_types::redact_top_level_for_spec(value, spec);
        if let Some(prev_state_events) = value.get("prev_state_events") {
            out.insert(
                alloc::string::String::from("prev_state_events"),
                prev_state_events.clone(),
            );
        }
        out
    }

    fn preserves_state_dag_edges() -> bool {
        true
    }

    fn includes_msc4297_conflicted_subgraph() -> bool {
        false
    }

    fn validate_auth_event_counts(
        _auth_events: usize,
        prev_state_events: usize,
    ) -> Result<(), &'static str> {
        if prev_state_events > crate::basespec::event_types::MAX_PREV_STATE_EVENTS {
            Err("prev_state_events exceeds maximum allowed length of 20")
        } else {
            Ok(())
        }
    }

    fn validate_auth_context<E>(_validate_legacy: impl FnOnce() -> Result<(), E>) -> Result<(), E> {
        Ok(())
    }

    fn state_predecessors<'a, Id>(_prev_events: &'a [Id], prev_state_events: &'a [Id]) -> &'a [Id] {
        prev_state_events
    }

    fn auth_chain_events<Id>(_auth_events: &[Id]) -> &[Id] {
        &[]
    }

    fn dag_edges<'a, Id>(_auth_events: &'a [Id], prev_state_events: &'a [Id]) -> &'a [Id] {
        prev_state_events
    }

    fn local_auth_allowed(query: crate::basespec::rules::LocalAuthQuery) -> bool {
        crate::unstable::v2_1_1::V2_1_1::local_auth_allowed(query)
    }

    fn parent_traversal_depth(current: usize) -> Option<usize> {
        crate::unstable::v2_1_1::V2_1_1::parent_traversal_depth(current)
    }

    fn cached_ancestor_depth(current: usize, ancestor: usize) -> Option<usize> {
        crate::unstable::v2_1_1::V2_1_1::cached_ancestor_depth(current, ancestor)
    }

    fn screens_event<Id, C, K>(
        ev: &crate::basespec::rezzy_types::LeanEvent<Id, C, K>,
        resolved: &crate::state::at::SharedState<Id, K>,
        unconflicted_state: &crate::state::at::SharedState<Id, K>,
        events: &impl crate::basespec::rezzy_types::EventProvider<
            Id,
            C,
            crate::basespec::rezzy_types::LeanEvent<Id, C, K>,
        >,
    ) -> bool
    where
        Id: crate::basespec::rezzy_types::EventId,
        C: crate::basespec::rezzy_types::EventContent,
        K: crate::basespec::rezzy_types::StateKey + Ord + Clone + AsRef<str>,
        for<'q> (crate::basespec::event_types::EventType, K):
            core::borrow::Borrow<dyn crate::auth::StateKeyDyn + 'q>,
    {
        crate::unstable::v2_1_1::V2_1_1::screens_event(ev, resolved, unconflicted_state, events)
    }

    fn screen_events<'a, Id, C, K>(
        events: alloc::vec::Vec<&'a crate::basespec::rezzy_types::LeanEvent<Id, C, K>>,
        resolved: &crate::state::at::SharedState<Id, K>,
        unconflicted_state: &crate::state::at::SharedState<Id, K>,
        context: &impl crate::basespec::rezzy_types::EventProvider<
            Id,
            C,
            crate::basespec::rezzy_types::LeanEvent<Id, C, K>,
        >,
    ) -> alloc::vec::Vec<&'a crate::basespec::rezzy_types::LeanEvent<Id, C, K>>
    where
        Id: crate::basespec::rezzy_types::EventId,
        C: crate::basespec::rezzy_types::EventContent,
        K: crate::basespec::rezzy_types::StateKey + Ord + Clone + AsRef<str>,
        for<'q> (crate::basespec::event_types::EventType, K):
            core::borrow::Borrow<dyn crate::auth::StateKeyDyn + 'q>,
    {
        crate::unstable::v2_1_1::V2_1_1::screen_events(
            events,
            resolved,
            unconflicted_state,
            context,
        )
    }
}

/// Resolves the state immediately before `event` using the V2.2 State-DAG
/// pipeline. The room version and rules are fixed by this entry point; the
/// caller does not select a resolver version at runtime.
///
/// # Errors
/// Returns [`dag::StateDagError`] when the State DAG is invalid, incomplete,
/// cyclic, or cannot be represented by the resolver's ancestor index.
pub fn resolve_v2_2<Id, C, S, K>(
    event: &crate::basespec::rezzy_types::LeanEvent<Id, C, K>,
    events: &crate::HashMap<Id, crate::basespec::rezzy_types::LeanEvent<Id, C, K>, S>,
    empty_key: &K,
) -> Result<crate::state::at::SharedState<Id, K>, dag::StateDagError<Id>>
where
    Id: crate::basespec::rezzy_types::EventId,
    C: crate::basespec::rezzy_types::EventContent,
    K: crate::basespec::rezzy_types::StateKey,
    S: core::hash::BuildHasher,
    for<'q> (crate::basespec::event_types::EventType, K):
        core::borrow::Borrow<dyn crate::auth::StateKeyDyn + 'q>,
{
    dag::compute_state_before_from_dag(&dag::DagInputs::new(event, events, VERSION, empty_key))
}

/// Resolves a set of state maps under V2.2 rules: a direct call into the
/// [`V2_2`] instantiation, with no runtime version dispatch.
///
/// This is the state-map half of the V2.2 API; [`resolve_v2_2`] is the
/// event-and-event-map entry point that exercises the State-DAG pipeline.
#[must_use]
pub fn resolve_v2_2_state_maps<Id, C, S>(
    state_maps: &[crate::state::at::SharedState<Id>],
    event_context: &crate::HashMap<Id, crate::basespec::rezzy_types::LeanEvent<Id, C>, S>,
) -> crate::state::at::SharedState<Id>
where
    Id: crate::basespec::rezzy_types::EventId,
    C: crate::basespec::rezzy_types::EventContent + Clone,
    S: core::hash::BuildHasher,
{
    crate::resolve::multi::resolve_state_maps_with(V2_2, state_maps, event_context, VERSION)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{resolve_v2_2, V2_2};
    use crate::basespec::rezzy_types::{
        compute_content_hash_with_rules, redact_json_with_rules,
        redaction_preserved_keys_with_rules, RedactionRule,
    };
    use alloc::string::String;

    const V: &str = "org.matrix.msc4242.12";

    #[test]
    fn resolve_v2_2_create_has_empty_before_state() {
        let create: crate::LeanEvent<String, crate::json::Value, String> = crate::LeanEvent {
            event_id: "$create".into(),
            event_type: crate::basespec::event_types::M_ROOM_CREATE.into(),
            state_key: Some(String::new()),
            sender: "@admin:example.com".into(),
            content: crate::json::json!({
                "room_version": "org.matrix.msc4242.12",
                "creator": "@admin:example.com"
            }),
            ..Default::default()
        };
        let events: crate::HashMap<String, crate::LeanEvent<String, crate::json::Value, String>> =
            crate::HashMap::new();
        let empty_key = String::new();
        let state = resolve_v2_2(&create, &events, &empty_key).expect("create has no ancestors");
        assert!(state.is_empty());
    }

    #[test]
    fn redaction_uses_the_v11_table() {
        assert_eq!(
            redaction_preserved_keys_with_rules::<V2_2>(
                crate::basespec::event_types::M_ROOM_CREATE,
                V,
            ),
            RedactionRule::All
        );
    }

    #[test]
    fn redaction_preserves_prev_state_events() {
        let ev = crate::json::json!({
            "type": "m.room.message",
            "content": { "body": "hi" },
            "auth_events": ["$A"],
            "prev_state_events": ["$B"],
            "depth": 5,
            "foo": "dropped",
        });
        let redacted = redact_json_with_rules::<V2_2>(&ev, V);
        assert_eq!(
            redacted.get("prev_state_events"),
            Some(&crate::json::json!(["$B"]))
        );
        assert_eq!(
            redacted.get("auth_events"),
            Some(&crate::json::json!(["$A"]))
        );
        assert!(redacted.get("foo").is_none());
    }

    #[test]
    fn enforces_strict_canonical_numbers() {
        let fractional = crate::json::json!({
            "type": "m.room.message",
            "content": {"value": 1.5}
        });
        assert!(compute_content_hash_with_rules::<V2_2>(&fractional, V).is_err());

        let valid = crate::json::json!({
            "type": "m.room.message",
            "content": {"value": 42}
        });
        assert!(compute_content_hash_with_rules::<V2_2>(&valid, V).is_ok());
    }
}
