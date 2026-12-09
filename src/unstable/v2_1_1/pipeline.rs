//! The V2.1.1 resolution function.
//!
//! This is stable V2.1's `resolve_iterative_sort_with_all_caches` sequence line
//! for line, with exactly one call swapped: the non-power candidate list is
//! built by [`screened_non_power_list`] instead of `plain_non_power_list`.
//! Every other phase is the inherited stable helper.

use crate::auth::StateKeyDyn;
use crate::basespec::event_types::{EventType, MEM_BAN, M_ROOM_MEMBER};
use crate::basespec::rezzy_types::{EventContent, EventId, EventProvider, LeanEvent, StateKey};
use crate::resolve::iterative::{
    apply_non_power_phase, execute_power_phase, get_initial_resolved_state, merge_final_resolved,
    merge_unconflicted_power_events, prepare_conflicted_and_keys, require_legacy_iterative_version,
    run_power_phase_iterative_checks, select_local_auth_cache, IterativeAuthCheck, IterativeInputs,
    ResolveCaches,
};
use crate::resolve::sorting::build_mainline_with_cache;
use crate::state::at::SharedState;
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::hash::BuildHasher;

/// Non-power candidates minus those whose sender is already banned in the
/// resolved state (`unconflicted_state` is the fallback membership source,
/// since V2.1+ starts resolution from an empty working state).
///
/// Sound because bans are fixed by the power phase: dropping a banned sender's
/// non-power event is equivalent to its later authorization failure.
pub(crate) fn screened_non_power_list<'a, Id, C, K, S>(
    non_power_events: &'a crate::HashMap<Id, LeanEvent<Id, C, K>, S>,
    resolved: &SharedState<Id, K>,
    unconflicted_state: &SharedState<Id, K>,
    events: &impl EventProvider<Id, C, LeanEvent<Id, C, K>>,
) -> Vec<&'a LeanEvent<Id, C, K>>
where
    Id: EventId,
    C: EventContent,
    K: StateKey + Ord + Clone + AsRef<str>,
    for<'q> (EventType, K): Borrow<dyn StateKeyDyn + 'q>,
{
    non_power_events
        .values()
        .filter(|ev| {
            let query: &dyn StateKeyDyn = &(M_ROOM_MEMBER, ev.sender.as_str());
            let member_id = resolved
                .get(query)
                .or_else(|| unconflicted_state.get(query));
            let banned =
                member_id.and_then(|id| events.get_event(id)?.get_membership()) == Some(MEM_BAN);
            !banned
        })
        .collect()
}

/// V2.1.1 state resolution: V2.1 with banned-sender screening.
///
/// # Panics
/// Panics if `inputs.version` needs a dedicated resolver.
pub(crate) fn resolve_v2_1_1<Id, C, K, S1, S2, Spl>(
    inputs: IterativeInputs<'_, Id, C, K, S1, S2, Spl>,
    caches: ResolveCaches<'_, Id, C, K>,
) -> SharedState<Id, K>
where
    Id: EventId,
    C: EventContent + Clone,
    S1: BuildHasher,
    S2: BuildHasher,
    Spl: BuildHasher,
    K: StateKey,
    for<'q> (EventType, K): Borrow<dyn StateKeyDyn + 'q>,
{
    let IterativeInputs {
        unconflicted_state,
        conflicted_events,
        auth_context,
        version,
        pl_cache,
        empty_key,
    } = inputs;
    require_legacy_iterative_version(version);
    let original_conflicted_keys =
        prepare_conflicted_and_keys(conflicted_events, auth_context, version);
    let mut resolved = get_initial_resolved_state(unconflicted_state, version);

    let (sort_context, power_events, non_power_events, create_ev) = execute_power_phase(
        unconflicted_state,
        conflicted_events,
        auth_context,
        &original_conflicted_keys,
        version,
        empty_key,
    );

    let mut fallback_cache = crate::state::at::LocalAuthCache::<Id, C, K>::new(version);
    let local_auth_cache =
        select_local_auth_cache(caches.external_auth_cache, &mut fallback_cache, version);

    run_power_phase_iterative_checks(
        &mut resolved,
        &power_events,
        &sort_context,
        auth_context,
        conflicted_events,
        version,
        local_auth_cache,
        create_ev,
        pl_cache,
        caches.conflicted_keys,
    );

    let sort_set = &conflicted_events;
    merge_unconflicted_power_events(version, unconflicted_state, &mut resolved, empty_key);
    let mainline = build_mainline_with_cache(
        &resolved,
        &sort_context,
        caches.mainline_cache,
        empty_key,
        version,
    );

    // The one swapped call relative to V2.1.
    let non_power_list = screened_non_power_list(
        &non_power_events,
        &resolved,
        unconflicted_state,
        &sort_context,
    );
    apply_non_power_phase(
        non_power_list,
        &mainline,
        &sort_context,
        version,
        caches.conflicted_keys,
        IterativeAuthCheck {
            auth_context,
            conflicted_events: sort_set,
            local_auth_cache,
            create_ev,
            version,
        },
        &mut resolved,
    );

    merge_final_resolved(unconflicted_state.clone(), resolved)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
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

    /// Candidates whose sender is banned (in `resolved`, or only in the
    /// unconflicted fallback) are dropped; everyone else is kept.
    #[test]
    fn screened_list_drops_banned_senders_only() {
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
        let mut unconflicted: SharedState<String, String> = SharedState::new();
        unconflicted.insert(
            (EventType::from(M_ROOM_MEMBER), "@dave".to_string()),
            "$ban".into(),
        );
        resolved.insert(
            (EventType::from(M_ROOM_MEMBER), "@carol".to_string()),
            "$join".into(),
        );

        let mut candidates: HashMap<String, LeanEvent> = HashMap::new();
        for (id, sender) in [
            ("$b", "@bob"),
            ("$c", "@carol"),
            ("$d", "@dave"),
            ("$e", "@erin"),
        ] {
            candidates.insert(id.into(), member_ev(id, sender, sender, MEM_JOIN));
        }

        let mut kept: Vec<&str> =
            screened_non_power_list(&candidates, &resolved, &unconflicted, &events)
                .into_iter()
                .map(|e| e.event_id.as_str())
                .collect();
        kept.sort_unstable();
        assert_eq!(kept, ["$c", "$e"]);
    }
}
