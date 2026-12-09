//! Experimental MSC4242 State DAG implementation (State Resolution V2.2).
//!
//! This API is deliberately exposed under `rezzy::unstable::msc4242`; it is
//! not part of the stable `rezzy::state` module.

pub mod dag;

use crate::basespec::rezzy_types::{HardeningOverrides, StateResVersion};
use crate::basespec::rules::Rules;

/// The V2.2 (State DAG) resolver version: V2.1.1 plus State DAG authorization.
pub const VERSION: StateResVersion = crate::unstable::v2_1_1::VERSION.derive(
    "V2_2",
    HardeningOverrides {
        state_dag_auth: Some(true),
        ..HardeningOverrides::NONE
    },
);

/// V2.2 rules: V2.1.1's leaf overrides, forwarded unchanged, admitting only the
/// V2.2 version. (State-DAG authorization is selected by the version value
/// until the auth leaf moves into this trait.)
#[derive(Clone, Copy, Debug, Default)]
pub struct V2_2;

impl crate::basespec::rules::Rules for V2_2 {
    fn admits(version: StateResVersion) -> bool {
        version.name() == VERSION.name()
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
}
