// Copyright 2026 Shane Jaroch
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! State resolution entry point — the [`resolve_iterative_sort`] function.
//!
//! This module implements the full Matrix state resolution pipeline:
//!
//! 1. **Power phase**: classifies events into power and non-power subsets,
//!    expands power auth chains, Kahn-sorts power events in reverse topological
//!    order, and iteratively auth-checks them against the authoritative create/power state.
//! 2. **Resolved-state screening pass** (V2.1.1+): drops non-power conflicted
//!    events whose sender is already banned in the power-phase resolved state
//!    (`is_sender_banned`), replacing the retired CDO pre-filter.
//! 3. **Non-power phase**: builds the power-level mainline, sorts remaining
//!    events by mainline distance and timestamp, and iteratively auth-checks them
//!    against the progressively-built resolved state.
//!
//! For the lattice-coordinatized variant (parallel, `O(1)` projection), see
//! [`crate::unstable::semilattice::resolve_semilattice_fold`].

use crate::basespec::event_types::EventType;
use crate::basespec::rezzy_types::EventProvider;
use crate::basespec::rezzy_types::{EventContent, EventId, LeanEvent, StateKey, StateResVersion};
use crate::basespec::rules::{Rules, Stable};
use crate::{
    resolve::sorting::{
        build_mainline_with_cache_with_rules, build_mainline_with_rules, mainline_sort_with_rules,
        KahnSortInputs,
    },
    state::at::{compute_local_auth, iterative_auth_ok, LocalAuthCache, SharedState},
    state::delta::{ResolutionDelta, ResolvePhase},
    FastMap, HashMap,
};
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::hash::BuildHasher;

/// Picks the caller-supplied local auth cache, or `fallback_cache` when no
/// external cache was provided, resetting it when the version does not match.
pub(crate) fn select_local_auth_cache<'a, R, Id, C, K>(
    external_auth_cache: Option<&'a mut LocalAuthCache<Id, C, K>>,
    fallback_cache: &'a mut LocalAuthCache<Id, C, K>,
    version: StateResVersion,
) -> &'a mut LocalAuthCache<Id, C, K>
where
    R: Rules,
{
    let local_auth_cache = match external_auth_cache {
        Some(cache) => cache,
        None => fallback_cache,
    };
    let rules_type = core::any::type_name::<R>();
    if local_auth_cache.version != version || local_auth_cache.rules_type != rules_type {
        local_auth_cache.map.clear();
        local_auth_cache.version = version;
        local_auth_cache.rules_type = rules_type;
    }
    local_auth_cache
}

/// Collects the initial set of conflicted event IDs.
///
/// (The historical CDO pre-filter that previously modified this set is retired;
/// the sound resolved-state screening pass runs after the power phase via `is_sender_banned`.)
pub(crate) fn prepare_conflicted_and_keys<
    Id: EventId,
    C: EventContent,
    S1: BuildHasher,
    S2: BuildHasher,
    K,
>(
    conflicted_events: &HashMap<Id, LeanEvent<Id, C, K>, S1>,
    _auth_context: &HashMap<Id, LeanEvent<Id, C, K>, S2>,
    _version: StateResVersion,
) -> alloc::collections::BTreeSet<Id>
where
    K: AsRef<str> + Clone,
{
    // The V2.1.1 CDO pre-filter used to run here, dropping conflicted events
    // that are causally dominated by a structurally-admin event
    // (ban/kick/lockdown/demotion) without verifying the dominator passes auth.
    // That is a state-erasure vector: an auth-invalid, low-power user's forged
    // ban erases legitimate memberships on CDO-running servers while non-CDO
    // (Synapse) servers keep them — a permanent federation fork. A drop is
    // sound iff IterativeAuthChecks would have rejected the event, which the
    // CDO could not establish at this (pre-auth) point.
    //
    // The pre-filter is retired from the live path (see src/unstable/cdo/filter.rs,
    // retained as design history). Its sound replacement -- a resolved-state
    // screening pass that applies auth predicates (is the sender banned?)
    // directly instead of approximating domination -- lives in
    // `is_sender_banned` below, applied after the power phase, not here.
    // Do NOT restore this call without an equivalent soundness guarantee.
    conflicted_events.keys().cloned().collect()
}

/// Derives a genuine-conflicted-key set by treating every event in
/// `conflicted_events` as genuinely conflicting (as opposed to being present
/// only as auth-chain context for a *different* key's genuine conflict).
///
/// This is the default used by the public `resolve_iterative_sort*` entry
/// points, which take a single flat `conflicted_events` map and have no way
/// to know which of its entries came from a real per-key state-map diff
/// versus a supplemental auth-diff/MSC4297-subgraph walk — so they preserve
/// the pre-existing (pre-fix) behavior: nothing in `conflicted_events` is
/// blocked from deciding its own key. Callers that *do* know the real
/// distinction (`resolve_merged_parent_states` in `state::at`, and
/// `resolve_state_maps`/`resolve_state_maps_lazy_with_diff` in
/// `resolve::multi`) bypass this default and call
/// `resolve_iterative_sort_with_all_caches` directly with the narrower,
/// real set captured *before* their own supplementation step.
// TODO(perf): this calls `EventType::from(ev.event_type.as_str())` once per
// conflicted event just to build the gate set, and the power/non-power
// phase loops below call it *again* on the same event when actually
// inserting into `resolved`. For well-known types (the common case:
// create/power_levels/join_rules/member) that's just a few cheap string
// comparisons, but for `EventType::Custom` it's a duplicate `Box<str>` heap
// allocation per conflicted event. Fixing this properly means threading the
// already-interned `EventType` alongside each event through
// `route_power_events`/`power_events`/`non_power_events` (currently keyed by
// `Id` only) instead of re-deriving it — a real (if narrow) restructure, not
// attempted here since it's a constant-factor cost bounded by the conflicted
// set size, not the full event set.
/// Returns the `(type, state_key)` keys of every conflicted event.
pub(crate) fn derive_all_conflicted_keys<Id, C, S, K>(
    conflicted_events: &HashMap<Id, LeanEvent<Id, C, K>, S>,
    empty_key: &K,
) -> crate::FastSet<(EventType, K)>
where
    Id: EventId,
    K: Clone + Eq + core::hash::Hash,
{
    conflicted_events
        .values()
        .map(|ev| {
            (
                EventType::from(ev.event_type.as_str()),
                ev.state_key.clone().unwrap_or_else(|| empty_key.clone()),
            )
        })
        .collect()
}

/// State Resolution V2+ auth-chain expansion (room versions 2–11+, Spec [State Resolution][v2-spec]).
///
/// After the initial power/non-power classification, this function recursively
/// walks the `auth_events` of each power event. Any event found in the
/// conflicted set (`sort_set`) is promoted from `non_power_events` to
/// `power_events`. This ensures that the auth chain dependencies of power
/// events are resolved in the correct (power) phase.
///
/// This is specified in the [V2 state resolution algorithm][v2-spec], Step 3,
/// and applies to all versions that use V2-derived resolution: V2, V2.1, V2.1.1, and V2.2.
///
/// [v2-spec]: https://spec.matrix.org/v1.13/rooms/v2/#state-resolution
pub fn expand_v2_power_events_auth_chains<
    Id: EventId,
    C: Clone,
    S1: BuildHasher,
    S2: BuildHasher,
    S3: BuildHasher,
    K: Clone,
>(
    power_events: &mut HashMap<Id, LeanEvent<Id, C, K>, S1>,
    non_power_events: &mut HashMap<Id, LeanEvent<Id, C, K>, S2>,
    sort_set: &HashMap<Id, LeanEvent<Id, C, K>, S3>,
) {
    let mut queue: alloc::collections::VecDeque<Id> = power_events.keys().cloned().collect();
    while let Some(id) = queue.pop_front() {
        if let Some(ev) = sort_set.get(&id) {
            for aid in &ev.auth_events {
                if !power_events.contains_key(aid) {
                    // Prefer moving the already-owned copy out of
                    // non_power_events (avoids deep-cloning the LeanEvent +
                    // crate::json::Value); fall back to cloning from sort_set
                    // for events only present there.
                    if let Some(owned) = non_power_events.remove(aid) {
                        power_events.insert(aid.clone(), owned);
                        queue.push_back(aid.clone());
                    } else if let Some(aev) = sort_set.get(aid) {
                        power_events.insert(aid.clone(), aev.clone());
                        queue.push_back(aid.clone());
                    }
                }
            }
        }
    }
}

/// MSC4297 (v2.1+): Routes administrative ancestral power events from `auth_context` into `power_events`.
pub(crate) fn route_msc4297_ancestral_power_events<
    Id: EventId,
    C: EventContent + Clone,
    S1: BuildHasher,
    S2: BuildHasher,
    K: Clone,
>(
    power_events: &mut HashMap<Id, LeanEvent<Id, C, K>, S1>,
    auth_context: &HashMap<Id, LeanEvent<Id, C, K>, S2>,
    original_conflicted_keys: &alloc::collections::BTreeSet<Id>,
    version: StateResVersion,
) {
    if version.is_v2_1_family() {
        let mut conflicted_power_ancestry = alloc::collections::BTreeSet::new();
        let mut queue = alloc::collections::VecDeque::new();
        for ev in power_events.values() {
            for aid in &ev.auth_events {
                queue.push_back(aid.clone());
            }
        }
        while let Some(aid) = queue.pop_front() {
            if conflicted_power_ancestry.insert(aid.clone()) {
                if let Some(aev) = auth_context.get(&aid) {
                    for parent_id in &aev.auth_events {
                        queue.push_back(parent_id.clone());
                    }
                }
            }
        }

        for id in &conflicted_power_ancestry {
            if original_conflicted_keys.contains(id) {
                continue;
            }
            if let Some(ev) = auth_context.get(id) {
                // NOTE: V2.1.1+ strictly isolates the supplemental merge to PLs and creates.
                // V2.1 (MSC4297) supplemented `m.room.join_rules`, which inadvertently caused the
                // Invite Lock bug (evaluating historical joins against newer invite-only rules).
                let is_join_rules_allowed =
                    ev.event_type == "m.room.join_rules" && version == StateResVersion::V2_1;

                if ev.event_type == "m.room.power_levels"
                    || ev.event_type == "m.room.create"
                    || is_join_rules_allowed
                {
                    power_events.insert(id.clone(), ev.clone());
                }
            }
        }
    }
}

/// Runs the sequential power phase iterative auth checks to establish the authoritative administrative framework.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_power_phase_iterative_checks<Id, C, S2, S3, S4, Spl, K, R: Rules>(
    resolved: &mut SharedState<Id, K>,
    power_events: &HashMap<Id, LeanEvent<Id, C, K>, S4>,
    sort_context: &impl crate::basespec::rezzy_types::EventProvider<Id, C, LeanEvent<Id, C, K>>,
    auth_context: &HashMap<Id, LeanEvent<Id, C, K>, S2>,
    conflicted_events: &HashMap<Id, LeanEvent<Id, C, K>, S3>,
    version: StateResVersion,
    local_auth_cache: &mut LocalAuthCache<Id, C, K>,
    rules: R,
    create_ev: Option<&LeanEvent<Id, C, K>>,
    pl_cache: &mut HashMap<Id, i64, Spl>,
    conflicted_keys: &crate::FastSet<(EventType, K)>,
) where
    Id: EventId,
    S2: BuildHasher,
    S3: BuildHasher,
    S4: BuildHasher,
    Spl: BuildHasher,
    C: EventContent,
    K: StateKey,
    for<'q> (EventType, K): Borrow<dyn crate::auth::StateKeyDyn + 'q>,
{
    let sorted_power_ids =
        KahnSortInputs::new(power_events, sort_context, create_ev, version, pl_cache)
            .sort_with_rules::<R>();
    for id in &sorted_power_ids {
        // Every power event is drawn from the conflicted set or the auth
        // context (route_power_events + expand_v2 + route_msc4297), so a sorted
        // id is normally resolvable here. Malformed input could still produce
        // a sorted id that isn't backed by either map; skip it rather than
        // panic (same graceful-skip pattern used for missing state_key below).
        let Some(event) = conflicted_events.get(id).or_else(|| auth_context.get(id)) else {
            continue;
        };
        if event_auth_ok(
            event,
            resolved,
            IterativeAuthCheck {
                auth_context,
                conflicted_events,
                local_auth_cache,
                create_ev,
                version,
                rules,
            },
            true,
        ) {
            // Power events are usually state events, but malformed or
            // network-originated input may lack a state_key; skip those
            // rather than panic.
            let Some(sk) = event.state_key.as_ref() else {
                continue;
            };
            let key = (EventType::from(event.event_type.as_str()), sk.clone());
            // V2/V2.1 auth-difference events may update working state during
            // checks; their final merge restores unconflicted values.
            if !decides_key(version, conflicted_keys, &key) {
                continue;
            }
            resolved.insert(key, event.event_id.clone());
        }
    }
}

/// Computes local auth and applies the iterative auth check used by both
/// resolution variants. Keeping this decision in one place prevents the
/// delta-reporting path from drifting from the ordinary resolver.
pub(crate) struct IterativeAuthCheck<'a, Id, C, K, S1, S2, R> {
    pub(crate) auth_context: &'a HashMap<Id, LeanEvent<Id, C, K>, S1>,
    pub(crate) conflicted_events: &'a HashMap<Id, LeanEvent<Id, C, K>, S2>,
    pub(crate) local_auth_cache: &'a mut LocalAuthCache<Id, C, K>,
    pub(crate) create_ev: Option<&'a LeanEvent<Id, C, K>>,
    pub(crate) version: StateResVersion,
    pub(crate) rules: R,
}

fn event_auth_ok<Id, C, K, S1, S2, R: Rules>(
    event: &LeanEvent<Id, C, K>,
    resolved: &SharedState<Id, K>,
    check: IterativeAuthCheck<'_, Id, C, K, S1, S2, R>,
    is_power: bool,
) -> bool
where
    Id: EventId,
    C: EventContent,
    K: StateKey,
    S1: BuildHasher,
    S2: BuildHasher,
    for<'q> (EventType, K): Borrow<dyn crate::auth::StateKeyDyn + 'q>,
{
    let IterativeAuthCheck {
        auth_context,
        conflicted_events,
        local_auth_cache,
        create_ev,
        version,
        rules,
    } = check;
    let local_auth = compute_local_auth(
        event,
        auth_context,
        conflicted_events,
        local_auth_cache,
        rules,
    );
    iterative_auth_ok(
        event,
        resolved,
        auth_context,
        conflicted_events,
        local_auth,
        create_ev,
        version,
        rules,
        is_power,
    )
}

/// Returns the starting point for state resolution based on the algorithm version.
/// V1 and V2 inherit the unconflicted state as their base, whereas V2.1+ starts from an empty set.
pub(crate) fn get_initial_resolved_state<Id, K>(
    unconflicted_state: &SharedState<Id, K>,
    version: StateResVersion,
) -> SharedState<Id, K>
where
    Id: Clone,
    K: Ord + Clone,
{
    if version.is_v2_1_plus() {
        SharedState::new()
    } else {
        unconflicted_state.clone()
    }
}

/// Merges unconflicted power events into `resolved` for V2.1+.
pub(crate) fn merge_unconflicted_power_events<Id, K>(
    version: StateResVersion,
    unconflicted_state: &SharedState<Id, K>,
    resolved: &mut SharedState<Id, K>,
    empty_key: &K,
) where
    Id: Clone,
    K: Ord + Clone,
{
    use crate::basespec::event_types::{M_ROOM_CREATE, M_ROOM_JOIN_RULES, M_ROOM_POWER_LEVELS};

    // Under V2.1+, progressive state resolution starts empty, meaning unconflicted power
    // events are missing from `resolved`. We must merge unconflicted power events (like power levels)
    // into `resolved` before building the mainline, so they are visible to `build_mainline` and sorting.
    if version.is_v2_1_plus() {
        for event_type in [M_ROOM_POWER_LEVELS, M_ROOM_JOIN_RULES, M_ROOM_CREATE] {
            let key = (EventType::from(event_type), empty_key.clone());
            if let Some(v) = unconflicted_state.get(&key) {
                if !resolved.contains_key(&key) {
                    resolved.insert(key, v.clone());
                }
            }
        }
    }
}

/// Executes the first half of the Matrix State Resolution algorithm (the power phase).
///
/// This involves setting up the sorting context, dividing events into power and non-power events,
/// tracking the deterministically chosen `m.room.create` event, and yielding the separated subsets
/// for subsequent Kahn sorting and iterative auth checks.
#[allow(clippy::type_complexity)]
pub(crate) fn execute_power_phase<'a, Id, C, S1, S2, K>(
    unconflicted_state: &SharedState<Id, K>,
    conflicted_events: &'a HashMap<Id, LeanEvent<Id, C, K>, S1>,
    auth_context: &'a HashMap<Id, LeanEvent<Id, C, K>, S2>,
    original_conflicted_keys: &alloc::collections::BTreeSet<Id>,
    version: StateResVersion,
    empty_key: &K,
) -> (
    crate::basespec::rezzy_types::SortContext<'a, Id, C, S1, S2, LeanEvent<Id, C, K>>, // sort_context
    HashMap<Id, LeanEvent<Id, C, K>>, // power_events
    HashMap<Id, LeanEvent<Id, C, K>>, // non_power_events
    Option<&'a LeanEvent<Id, C, K>>,  // m.room.create event
)
where
    Id: EventId,
    S1: BuildHasher,
    S2: BuildHasher,
    C: EventContent,
    K: Ord + Clone + AsRef<str>,
{
    let sort_context = crate::basespec::rezzy_types::SortContext {
        primary: conflicted_events,
        secondary: auth_context,
        _marker: core::marker::PhantomData,
    };

    let mut power_events = HashMap::new();
    let mut non_power_events = HashMap::new();
    route_power_events(
        conflicted_events,
        &mut power_events,
        &mut non_power_events,
        version,
    );

    if version != StateResVersion::V1 {
        expand_v2_power_events_auth_chains(
            &mut power_events,
            &mut non_power_events,
            conflicted_events,
        );
    }

    route_msc4297_ancestral_power_events(
        &mut power_events,
        auth_context,
        original_conflicted_keys,
        version,
    );

    let create_key = (
        EventType::from(crate::basespec::event_types::M_ROOM_CREATE),
        empty_key.clone(),
    );

    let create_ev = unconflicted_state
        .get(&create_key)
        // 1. O(1) Fast Path: It's already in the agreed unconflicted state
        .and_then(|id| auth_context.get(id).or_else(|| conflicted_events.get(id)))
        // 2. Slow Path: It's currently in conflict (e.g. root of DAG)
        // We only scan the tiny `conflicted_events` set, NEVER the massive `auth_context`!
        .or_else(|| {
            conflicted_events
                .values()
                .filter(|ev| ev.event_type == crate::basespec::event_types::M_ROOM_CREATE)
                .min_by_key(|ev| &ev.event_id)
        });

    // Return updated refs
    (sort_context, power_events, non_power_events, create_ev)
}

/// Returns `true` if `ev`'s sender is banned in the resolved state.
///
/// This is the resolved-state screening pass predicate — the sound replacement
/// for the retired CDO pre-filter. Bans are established by the power phase: a
/// sender banned in the power-phase `resolved` is banned throughout the
/// non-power phase (bans only change via power events, which are complete), so
/// the non-power iterative auth would reject such an event regardless of any
/// accepted-event mutations. Dropping these events before the mainline sort is
/// therefore sound, and it only removes events (never reorders), so the
/// mainline ordering of the surviving set is unchanged.
/// The inputs shared by every `resolve_iterative_sort*` entry point.
///
/// Bundling them keeps the several variants (plain, with cache, with deltas,
/// with all caches) from each re-declaring the same six parameters.
pub struct IterativeInputs<'a, Id, C, K, S1, S2, Spl> {
    /// The unconflicted base state to fold winners into.
    pub unconflicted_state: &'a SharedState<Id, K>,
    /// Events that differ across forks.
    pub conflicted_events: &'a HashMap<Id, LeanEvent<Id, C, K>, S1>,
    /// The auth context used to authorize conflicted events.
    pub auth_context: &'a HashMap<Id, LeanEvent<Id, C, K>, S2>,
    /// Which resolution algorithm to use.
    pub version: StateResVersion,
    /// Scratch cache of per-event power levels across sorting passes.
    pub pl_cache: &'a mut HashMap<Id, i64, Spl>,
    /// Representation of the empty state key.
    pub empty_key: &'a K,
}

impl<'a, Id, C, K, S1, S2, Spl> IterativeInputs<'a, Id, C, K, S1, S2, Spl> {
    /// Builds the shared inputs.
    pub fn new(
        unconflicted_state: &'a SharedState<Id, K>,
        conflicted_events: &'a HashMap<Id, LeanEvent<Id, C, K>, S1>,
        auth_context: &'a HashMap<Id, LeanEvent<Id, C, K>, S2>,
        version: StateResVersion,
        pl_cache: &'a mut HashMap<Id, i64, Spl>,
        empty_key: &'a K,
    ) -> Self {
        Self {
            unconflicted_state,
            conflicted_events,
            auth_context,
            version,
            pl_cache,
            empty_key,
        }
    }
}

/// Classifies conflicted events into power events and non-power events.
///
/// Power events are those that affect the room's administrative state:
/// - `m.room.create`
/// - `m.room.power_levels`
/// - `m.room.join_rules`
/// - V1: all `m.room.member` events (its separate membership-conflict pass)
/// - V2 and later: member events that are bans or kicks
///
/// Non-power events are everything else (messages, topics, `m.room.third_party_invite`, etc.).
pub fn route_power_events<
    Id: EventId,
    C: Clone + EventContent,
    S1: BuildHasher,
    S2: BuildHasher,
    S3: BuildHasher,
    K: Clone + AsRef<str>,
>(
    sort_set: &HashMap<Id, LeanEvent<Id, C, K>, S1>,
    power_events: &mut HashMap<Id, LeanEvent<Id, C, K>, S2>,
    non_power_events: &mut HashMap<Id, LeanEvent<Id, C, K>, S3>,
    version: crate::StateResVersion,
) {
    for (id, ev) in sort_set {
        if ev.is_power_event(version) {
            power_events.insert(id.clone(), ev.clone());
        } else {
            non_power_events.insert(id.clone(), ev.clone());
        }
    }
}

/// Resolves conflicted Matrix room state using the specified algorithm version.
///
/// This is the primary entry point for state resolution. Given the set of
/// unconflicted state (agreed upon by all forks), the conflicted events
/// (present in some forks but not others), and the full auth context,
/// it produces the single deterministic resolved state map.
///
/// # Parameters
///
/// - `unconflicted_state`: State entries that all forks agree on, keyed by
///   `(event_type, state_key) -> event_id`. For **partial joins**, pass the
///   trusted state snapshot from the join response — this serves as the
///   checkpoint base. See _Checkpoint / Partial-Join_ below.
/// - `conflicted_events`: Events that differ across forks. These will be
///   sorted, auth-checked, and selectively applied.
/// - `auth_context`: The full set of events reachable via `auth_events`
///   from the conflicted set. Must include all power-level, membership,
///   and join-rules events needed for authorization.
/// - `version`: Which resolution algorithm to use (see [`StateResVersion`]).
/// - `pl_cache`: Scratch hashmap for caching event power levels across sorting passes.
/// - `empty_key`: Representation of the empty state key (e.g. `""` for `String` keys).
///
/// # Returns
///
/// A [`SharedState<Id, K>`](SharedState) (a persistent ordered map keyed by `(EventType, K)`)
/// representing the resolved room state — the union of unconflicted state and the winners
/// from the conflicted set.
///
/// # Checkpoint / Partial-Join
///
/// For partial joins (federated rooms where a server doesn't have full
/// history), pass the trusted state snapshot as `unconflicted_state`:
///
/// ```rust,no_run
/// # use rezzy::{resolve_iterative_sort, IterativeInputs, LeanEvent, StateResVersion, HashMap};
/// # use rezzy::basespec::event_types::EventType;
/// # use rezzy::SharedState;
/// // State snapshot from /send_join response
/// let checkpoint: SharedState<String, String> = /* ... */
/// # SharedState::new();
/// let new_events: HashMap<String, LeanEvent> = /* events since join */
/// # HashMap::new();
/// let auth_ctx: HashMap<String, LeanEvent> = /* auth chain for new_events */
/// # HashMap::new();
///
/// let resolved = resolve_iterative_sort(IterativeInputs::new(&checkpoint, &new_events, &auth_ctx, StateResVersion::V2, &mut std::collections::HashMap::new(), &String::new()));
/// ```
///
/// # Auth Chain Safety
///
/// **The auth chain for conflicted events must be complete.** You can trust a
/// snapshot for the unconflicted base, but truncating the auth chain for
/// conflicted events causes:
///
/// - **Sorting failures**: cannot establish mainline order without the full
///   power-level chain.
/// - **Auth check failures**: missing historical power levels or membership
///   events cause events to be incorrectly rejected.
/// - **State reset attacks**: an adversary can craft events whose truncated
///   auth chain makes an illegitimate power grab appear valid
///   (ref: CVE-2025-49090).
///
/// # Panics
///
/// Will panic if an event referenced in `auth_events` or `prev_events` by
/// a conflicted event is missing from both `conflicted_events` and
/// `auth_context`.
///
/// # Resolved-state screening pass
///
/// For V2.1+, after the power phase, non-power conflicted events whose sender
/// is already banned in `resolved` are dropped before the mainline sort (see
/// the private `is_sender_banned` helper below). This is the sound
/// replacement for the retired CDO pre-filter: it applies the auth predicate
/// directly against the authoritative resolved state rather than
/// approximating causal domination.
///
/// # Algorithm overview
///
/// 1. Classify conflicted events into **power events** (create, PL, join rules,
///    bans/kicks) and **non-power events**.
/// 2. Sort power events via [`KahnSortInputs::sort`] and iteratively auth-check them
///    to build the authoritative administrative state.
/// 3. Sort non-power events via [`mainline_sort`](crate::resolve::sorting::mainline_sort) (by proximity to the resolved
///    power-levels chain) and iteratively auth-check them, after the
///    resolved-state screening pass drops senders already banned in `resolved`.
/// 4. Merge winners into the unconflicted base.
#[must_use]
#[allow(clippy::implicit_hasher)]
pub fn resolve_iterative_sort<
    Id: EventId,
    C: EventContent + Clone,
    S1: BuildHasher,
    S2: BuildHasher,
    Spl,
    K,
>(
    inputs: IterativeInputs<'_, Id, C, K, S1, S2, Spl>,
) -> SharedState<Id, K>
where
    K: StateKey,
    Spl: BuildHasher,
    for<'q> (EventType, K): Borrow<dyn crate::auth::StateKeyDyn + 'q>,
{
    resolve_iterative_sort_rules(Stable, inputs)
}

#[must_use]
#[allow(clippy::implicit_hasher)]
pub fn resolve_iterative_sort_rules<
    R: Rules,
    Id: EventId,
    C: EventContent + Clone,
    S1: BuildHasher,
    S2: BuildHasher,
    Spl,
    K,
>(
    rules: R,
    inputs: IterativeInputs<'_, Id, C, K, S1, S2, Spl>,
) -> SharedState<Id, K>
where
    K: StateKey,
    Spl: BuildHasher,
    for<'q> (EventType, K): Borrow<dyn crate::auth::StateKeyDyn + 'q>,
{
    resolve_iterative_sort_with_cache_rules(rules, inputs, ResolveOptions::new(None, None))
}

/// Optional caches and conflicted-key override threaded through the iterative
/// resolver entry points.
pub struct ResolveOptions<'a, Id, C, K> {
    /// Caller-supplied auth cache reused across invocations, if any.
    pub external_auth_cache: Option<&'a mut LocalAuthCache<Id, C, K>>,
    /// Caller-supplied conflicted-key set that overrides the derived one, if any.
    pub conflicted_keys_override: Option<&'a crate::FastSet<(EventType, K)>>,
}

impl<'a, Id, C, K> ResolveOptions<'a, Id, C, K> {
    /// Bundles the optional caches accepted by the iterative entry points.
    #[must_use]
    pub fn new(
        external_auth_cache: Option<&'a mut LocalAuthCache<Id, C, K>>,
        conflicted_keys_override: Option<&'a crate::FastSet<(EventType, K)>>,
    ) -> Self {
        Self {
            external_auth_cache,
            conflicted_keys_override,
        }
    }
}

/// Mutable caches and the resolved conflicted-key set threaded through the
/// iterative resolver's shared slow path.
pub(crate) struct ResolveCaches<'a, Id, C, K> {
    /// Caller-supplied auth cache reused across invocations, if any.
    pub external_auth_cache: Option<&'a mut LocalAuthCache<Id, C, K>>,
    /// Mainline power-level cache threaded across fork merges.
    pub mainline_cache: &'a mut FastMap<Id, Option<Id>>,
    /// Keys whose events are allowed to decide their own value.
    pub conflicted_keys: &'a crate::FastSet<(EventType, K)>,
}

impl<'a, Id, C, K> ResolveCaches<'a, Id, C, K> {
    /// Bundles the caches accepted by the iterative resolver's slow path.
    #[must_use]
    pub fn new(
        external_auth_cache: Option<&'a mut LocalAuthCache<Id, C, K>>,
        mainline_cache: &'a mut FastMap<Id, Option<Id>>,
        conflicted_keys: &'a crate::FastSet<(EventType, K)>,
    ) -> Self {
        Self {
            external_auth_cache,
            mainline_cache,
            conflicted_keys,
        }
    }
}

/// Like [`resolve_iterative_sort`], but allows passing an external local auth
/// cache to amortize allocation costs across multiple invocations.
///
/// When `options.conflicted_keys_override` is `Some`, the caller-supplied set
/// is used instead of deriving `conflicted_keys` from `conflicted_events`. This
/// lets a pipeline that has already computed a *narrow* (pre-widening) key set
/// prevent supplemental events from deciding their own state keys.
#[must_use]
#[allow(clippy::implicit_hasher, clippy::too_many_arguments)]
pub fn resolve_iterative_sort_with_cache<
    Id: EventId,
    C: EventContent + Clone,
    S1: BuildHasher,
    S2: BuildHasher,
    Spl,
    K,
>(
    inputs: IterativeInputs<'_, Id, C, K, S1, S2, Spl>,
    options: ResolveOptions<'_, Id, C, K>,
) -> SharedState<Id, K>
where
    K: StateKey,
    Spl: BuildHasher,
    for<'q> (EventType, K): Borrow<dyn crate::auth::StateKeyDyn + 'q>,
{
    resolve_iterative_sort_with_cache_rules(Stable, inputs, options)
}

#[must_use]
#[allow(clippy::implicit_hasher, clippy::too_many_arguments)]
pub fn resolve_iterative_sort_with_cache_rules<
    R: Rules,
    Id: EventId,
    C: EventContent + Clone,
    S1: BuildHasher,
    S2: BuildHasher,
    Spl,
    K,
>(
    rules: R,
    inputs: IterativeInputs<'_, Id, C, K, S1, S2, Spl>,
    options: ResolveOptions<'_, Id, C, K>,
) -> SharedState<Id, K>
where
    K: StateKey,
    Spl: BuildHasher,
    for<'q> (EventType, K): Borrow<dyn crate::auth::StateKeyDyn + 'q>,
{
    let derived_conflicted_keys;
    let conflicted_keys = if let Some(ck) = options.conflicted_keys_override {
        ck
    } else {
        derived_conflicted_keys =
            derive_all_conflicted_keys(inputs.conflicted_events, inputs.empty_key);
        &derived_conflicted_keys
    };
    resolve_iterative_sort_with_all_caches::<R, Id, C, S1, S2, Spl, K>(
        rules,
        inputs,
        ResolveCaches::new(
            options.external_auth_cache,
            &mut FastMap::default(),
            conflicted_keys,
        ),
    )
}

/// Resolves with a fresh `pl_cache`, threading the optional external/mainline
/// caches and a caller-supplied conflicted-key set. Shared by the non-lazy
/// multi-state resolver and the State-DAG fork merge.
pub(crate) fn resolve_iterative_sort_with_fresh_cache<R: Rules, Id, C, S1, S2, K>(
    rules: R,
    unconflicted_state: &SharedState<Id, K>,
    conflicted_events: &HashMap<Id, LeanEvent<Id, C, K>, S1>,
    auth_context: &HashMap<Id, LeanEvent<Id, C, K>, S2>,
    version: StateResVersion,
    empty_key: &K,
    caches: ResolveCaches<'_, Id, C, K>,
) -> SharedState<Id, K>
where
    Id: EventId,
    C: EventContent + Clone,
    S1: BuildHasher,
    S2: BuildHasher,
    K: StateKey,
    for<'q> (EventType, K): Borrow<dyn crate::auth::StateKeyDyn + 'q>,
{
    let mut pl_cache: HashMap<Id, i64, hashbrown::DefaultHashBuilder> = HashMap::default();
    resolve_iterative_sort_with_all_caches::<R, Id, C, S1, S2, hashbrown::DefaultHashBuilder, K>(
        rules,
        IterativeInputs::new(
            unconflicted_state,
            conflicted_events,
            auth_context,
            version,
            &mut pl_cache,
            empty_key,
        ),
        caches,
    )
}

/// Borrowed inputs for resolving with a caller-supplied set of genuinely
/// conflicted keys, shared by the iterative and semilattice resolver
/// strategies so their entry points stay comparable.
pub struct ConflictedKeysInputs<'a, Id, C, K, S1, S2>
where
    K: crate::basespec::rezzy_types::StateKey,
{
    /// State built from unconflicted (non-competing) events.
    pub unconflicted_state: &'a SharedState<Id, K>,
    /// Events competing for their state keys.
    pub conflicted_events: &'a HashMap<Id, LeanEvent<Id, C, K>, S1>,
    /// Broader auth context consulted during authentication.
    pub auth_context: &'a HashMap<Id, LeanEvent<Id, C, K>, S2>,
    /// State resolution version selecting the auth rules.
    pub version: StateResVersion,
    /// Keys whose events are allowed to decide their own value.
    pub conflicted_keys: &'a crate::FastSet<(EventType, K)>,
}

impl<Id, C, K: crate::basespec::rezzy_types::StateKey, S1, S2> Copy
    for ConflictedKeysInputs<'_, Id, C, K, S1, S2>
{
}

impl<Id, C, K: crate::basespec::rezzy_types::StateKey, S1, S2> Clone
    for ConflictedKeysInputs<'_, Id, C, K, S1, S2>
{
    fn clone(&self) -> Self {
        *self
    }
}

impl<'a, Id, C, K, S1, S2> ConflictedKeysInputs<'a, Id, C, K, S1, S2>
where
    K: crate::basespec::rezzy_types::StateKey,
{
    /// Bundles the inputs accepted by
    /// [`resolve_iterative_sort_with_conflicted_keys`] and
    /// [`crate::unstable::semilattice::resolve_semilattice_fold_with_conflicted_keys`].
    #[must_use]
    pub fn new(
        unconflicted_state: &'a SharedState<Id, K>,
        conflicted_events: &'a HashMap<Id, LeanEvent<Id, C, K>, S1>,
        auth_context: &'a HashMap<Id, LeanEvent<Id, C, K>, S2>,
        version: StateResVersion,
        conflicted_keys: &'a crate::FastSet<(EventType, K)>,
    ) -> Self {
        Self {
            unconflicted_state,
            conflicted_events,
            auth_context,
            version,
            conflicted_keys,
        }
    }
}

/// Resolves state with a caller-supplied set of genuinely conflicted keys.
///
/// This is the cache-free counterpart of [`resolve_iterative_sort_with_cache`]
/// for callers that need to exclude supplemental auth-chain events from
/// deciding their own state keys. Its inputs intentionally match
/// [`crate::unstable::semilattice::resolve_semilattice_fold_with_conflicted_keys`]
/// so the two resolver strategies can be compared directly.
#[must_use]
pub fn resolve_iterative_sort_with_conflicted_keys<Id, C, K, S1, S2>(
    inputs: ConflictedKeysInputs<'_, Id, C, K, S1, S2>,
) -> SharedState<Id, K>
where
    Id: EventId,
    C: EventContent + Clone,
    K: crate::basespec::rezzy_types::StateKey + Default + 'static,
    S1: BuildHasher,
    S2: BuildHasher,
{
    resolve_iterative_sort_with_conflicted_keys_rules(Stable, inputs)
}

#[must_use]
pub fn resolve_iterative_sort_with_conflicted_keys_rules<R: Rules, Id, C, K, S1, S2>(
    rules: R,
    inputs: ConflictedKeysInputs<'_, Id, C, K, S1, S2>,
) -> SharedState<Id, K>
where
    Id: EventId,
    C: EventContent + Clone,
    K: crate::basespec::rezzy_types::StateKey + Default + 'static,
    S1: BuildHasher,
    S2: BuildHasher,
{
    let mut pl_cache: HashMap<Id, i64> = HashMap::default();
    let empty_key = K::default();
    resolve_iterative_sort_with_cache_rules(
        rules,
        IterativeInputs::new(
            inputs.unconflicted_state,
            inputs.conflicted_events,
            inputs.auth_context,
            inputs.version,
            &mut pl_cache,
            &empty_key,
        ),
        ResolveOptions::new(None, Some(inputs.conflicted_keys)),
    )
}

/// Like [`resolve_iterative_sort_with_cache`], but additionally accepts a
/// `mainline_cache` (nearest `m.room.power_levels` ancestor per event ID) that
/// callers invoking this repeatedly against the same DAG (e.g. the fork-merge
/// loop in [`crate::state::at::run_state_pipeline_streaming`]) can thread
/// across calls, so `build_mainline`'s BFS-per-call turns into an `O(M)`
/// cache-hit walk instead of restarting from scratch every time.
/// Unconflicted values take precedence in the final returned state. The
/// `conflicted_keys` restriction applies only to V1; later versions allow
/// supplemental events to update working state during authorization.
///
/// # Panics
/// Panics if `version` is [`crate::unstable::v2_1_1::cdo::VERSION`].
pub(crate) fn resolve_iterative_sort_with_all_caches<
    R: Rules,
    Id: EventId,
    C: EventContent + Clone,
    S1: BuildHasher,
    S2: BuildHasher,
    Spl,
    K,
>(
    rules: R,
    inputs: IterativeInputs<'_, Id, C, K, S1, S2, Spl>,
    caches: ResolveCaches<'_, Id, C, K>,
) -> SharedState<Id, K>
where
    K: StateKey,
    Spl: BuildHasher,
    for<'q> (EventType, K): Borrow<dyn crate::auth::StateKeyDyn + 'q>,
{
    let IterativeInputs {
        unconflicted_state,
        conflicted_events,
        auth_context,
        version,
        pl_cache,
        empty_key,
    } = inputs;
    assert!(
        R::admits(version) && !R::has_dedicated_resolver(),
        "{version:?} does not run under these rules or needs its dedicated resolver"
    );
    let original_conflicted_keys =
        prepare_conflicted_and_keys(conflicted_events, auth_context, version);

    // MSC4297 (v2.1+): The algorithm starts from an empty set of state.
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
    let local_auth_cache = select_local_auth_cache::<R, _, _, _>(
        caches.external_auth_cache,
        &mut fallback_cache,
        version,
    );

    run_power_phase_iterative_checks(
        &mut resolved,
        &power_events,
        &sort_context,
        auth_context,
        conflicted_events,
        version,
        local_auth_cache,
        rules,
        create_ev,
        pl_cache,
        caches.conflicted_keys,
    );

    let sort_set = &conflicted_events;

    merge_unconflicted_power_events(version, unconflicted_state, &mut resolved, empty_key);

    // Step 3: Build the power-level mainline for mainline sort
    let mainline = build_mainline_with_cache_with_rules::<R, Id, C, LeanEvent<Id, C, K>, K>(
        &resolved,
        &sort_context,
        caches.mainline_cache,
        empty_key,
        version,
    );

    let mut non_power_list: Vec<_> = non_power_events.values().collect();
    drop(R::screen_events(
        &mut non_power_list,
        &resolved,
        unconflicted_state,
        &sort_context,
    ));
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
            rules,
        },
        &mut resolved,
    );

    // Final step (Matrix v2 / MSC4297): apply unconflicted state after the
    // iterative result. Auth-difference events participate in authorization,
    // but agreed values take precedence in the final output.
    merge_final_resolved(unconflicted_state.clone(), resolved)
}

pub(crate) fn apply_non_power_phase<Id, C, K, S1, S2, R: Rules>(
    mut non_power_list: Vec<&LeanEvent<Id, C, K>>,
    mainline: &[Id],
    sort_context: &impl EventProvider<Id, C, LeanEvent<Id, C, K>>,
    version: StateResVersion,
    conflicted_keys: &crate::FastSet<(EventType, K)>,
    auth: IterativeAuthCheck<'_, Id, C, K, S1, S2, R>,
    resolved: &mut SharedState<Id, K>,
) where
    Id: EventId,
    C: EventContent + Clone,
    S1: BuildHasher,
    S2: BuildHasher,
    K: StateKey,
    for<'q> (EventType, K): Borrow<dyn crate::auth::StateKeyDyn + 'q>,
{
    let IterativeAuthCheck {
        auth_context,
        conflicted_events,
        local_auth_cache,
        create_ev,
        rules,
        ..
    } = auth;
    mainline_sort_with_rules::<R, Id, C, LeanEvent<Id, C, K>>(
        &mut non_power_list,
        mainline,
        sort_context,
        version,
    );

    for ev in non_power_list {
        if event_auth_ok(
            ev,
            resolved,
            IterativeAuthCheck {
                auth_context,
                conflicted_events,
                local_auth_cache,
                create_ev,
                version,
                rules,
            },
            false,
        ) {
            if let Some(sk) = &ev.state_key {
                let key = (EventType::from(ev.event_type.as_str()), sk.clone());
                // V2/V2.1 auth-difference events may update working state
                // during checks; their final merge restores unconflicted values.
                if decides_key(version, conflicted_keys, &key) {
                    resolved.insert(key, ev.event_id.clone());
                }
            }
        }
    }
}

/// Runs the non-power phase while recording one delta per state event.
/// `dropped` are the events the rules screened; each is recorded as rejected
/// at its mainline position without being authorized.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(crate) fn apply_non_power_phase_with_deltas<'a, 'e, Id, C, K, S1, S2, R: Rules>(
    mut non_power_list: Vec<&'e LeanEvent<Id, C, K>>,
    dropped: &[&'e LeanEvent<Id, C, K>],
    mainline: &[Id],
    sort_context: &impl EventProvider<Id, C, LeanEvent<Id, C, K>>,
    version: StateResVersion,
    conflicted_keys: &crate::FastSet<(EventType, K)>,
    auth_context: &'a HashMap<Id, LeanEvent<Id, C, K>, S1>,
    conflicted_events: &'a HashMap<Id, LeanEvent<Id, C, K>, S2>,
    local_auth_cache: &'a mut LocalAuthCache<Id, C, K>,
    create_ev: Option<&'a LeanEvent<Id, C, K>>,
    rules: R,
    resolved: &mut SharedState<Id, K>,
    deltas: &mut Vec<ResolutionDelta<Id, K>>,
) where
    Id: EventId,
    C: EventContent + Clone,
    K: StateKey,
    S1: BuildHasher,
    S2: BuildHasher,
    for<'q> (EventType, K): Borrow<dyn crate::auth::StateKeyDyn + 'q>,
{
    // TODO: extend can reallocate when events were dropped.
    let dropped_addrs: alloc::collections::BTreeSet<usize> = dropped
        .iter()
        .map(|d| core::ptr::from_ref(*d) as usize)
        .collect();
    non_power_list.extend(dropped.iter().copied());
    mainline_sort_with_rules::<R, Id, C, LeanEvent<Id, C, K>>(
        &mut non_power_list,
        mainline,
        sort_context,
        version,
    );

    for event in non_power_list {
        if dropped_addrs.contains(&(core::ptr::from_ref(event) as usize)) {
            record_screened_non_power_delta(event, resolved, deltas);
            continue;
        }
        apply_non_power_delta_event::<Id, C, K, S1, S2, R>(
            event,
            resolved,
            conflicted_keys,
            IterativeAuthCheck {
                auth_context,
                conflicted_events,
                local_auth_cache: &mut *local_auth_cache,
                create_ev,
                version,
                rules,
            },
            deltas,
        );
    }
}

/// Applies one non-power event and records its result in the delta stream.
pub(crate) fn apply_non_power_delta_event<Id, C, K, S1, S2, R: Rules>(
    event: &LeanEvent<Id, C, K>,
    resolved: &mut SharedState<Id, K>,
    conflicted_keys: &crate::FastSet<(EventType, K)>,
    auth: IterativeAuthCheck<'_, Id, C, K, S1, S2, R>,
    deltas: &mut Vec<ResolutionDelta<Id, K>>,
) where
    Id: EventId,
    C: EventContent + Clone,
    K: StateKey,
    S1: BuildHasher,
    S2: BuildHasher,
    for<'q> (EventType, K): Borrow<dyn crate::auth::StateKeyDyn + 'q>,
{
    let Some(state_key) = &event.state_key else {
        return;
    };
    let key = (
        EventType::from(event.event_type.as_str()),
        state_key.clone(),
    );
    let version = auth.version;
    let accepted = event_auth_ok(event, resolved, auth, false);
    let replaced = if accepted && decides_key(version, conflicted_keys, &key) {
        let old = resolved.get(&key).cloned();
        resolved.insert(key.clone(), event.event_id.clone());
        old
    } else {
        resolved.get(&key).cloned()
    };
    deltas.push(ResolutionDelta {
        event_id: event.event_id.clone(),
        accepted,
        key,
        replaced,
        phase: ResolvePhase::NonPower,
    });
}

/// Records the rejected delta for an event dropped by a version-specific
/// screening phase.
pub(crate) fn record_screened_non_power_delta<Id, C, K>(
    event: &LeanEvent<Id, C, K>,
    resolved: &SharedState<Id, K>,
    deltas: &mut Vec<ResolutionDelta<Id, K>>,
) where
    Id: EventId,
    K: StateKey,
{
    let Some(state_key) = &event.state_key else {
        return;
    };
    let key = (
        EventType::from(event.event_type.as_str()),
        state_key.clone(),
    );
    deltas.push(ResolutionDelta {
        event_id: event.event_id.clone(),
        accepted: false,
        replaced: resolved.get(&key).cloned(),
        key,
        phase: ResolvePhase::NonPower,
    });
}

/// Whether an accepted event may update `key` in the partially resolved state.
///
/// Every post-V1 algorithm applies auth-difference events during iterative
/// authorization checks. The final merge restores unconflicted values.
pub(crate) fn decides_key<K: Ord + core::hash::Hash>(
    version: StateResVersion,
    conflicted_keys: &crate::FastSet<(EventType, K)>,
    key: &(EventType, K),
) -> bool {
    version != StateResVersion::V1 || conflicted_keys.contains(key)
}

/// Merges the iterative result over the unconflicted base, then restores
/// unconflicted values in the final output for every version.
pub(crate) fn merge_final_resolved<Id, K>(
    unconflicted_state: SharedState<Id, K>,
    resolved: SharedState<Id, K>,
) -> SharedState<Id, K>
where
    Id: Clone,
    K: Clone + Ord,
{
    let mut f = unconflicted_state;
    for (k, v) in resolved {
        if !f.contains_key(&k) {
            f.insert(k, v);
        }
    }
    f
}

/// Like [`resolve_iterative_sort`], but also returns per-event
/// [`ResolutionDelta`]s showing what
/// changed (or was rejected) at each step.
///
/// The deltas are ordered: power-phase events first, then non-power events,
/// each in their sorted processing order. Both accepted and rejected events
/// produce a delta entry.
///
/// # Returns
///
/// A tuple of `(resolved_state, deltas)`.
///
/// # Panics
///
/// Same conditions as [`resolve_iterative_sort`].
/// Resolved state paired with the per-step deltas recorded while resolving.
pub type ResolvedWithDeltas<Id, K> = (
    SharedState<Id, K>,
    alloc::vec::Vec<crate::state::delta::ResolutionDelta<Id, K>>,
);

#[must_use]
#[allow(clippy::type_complexity, clippy::too_many_lines)]
#[allow(clippy::implicit_hasher)]
/// Resolves state and returns the per-step resolution deltas.
pub fn resolve_iterative_sort_with_deltas<
    Id: EventId,
    C: EventContent + Clone,
    S1: BuildHasher,
    S2: BuildHasher,
    Spl,
    K,
>(
    inputs: IterativeInputs<'_, Id, C, K, S1, S2, Spl>,
) -> ResolvedWithDeltas<Id, K>
where
    K: StateKey,
    Spl: BuildHasher,
    for<'q> (EventType, K): Borrow<dyn crate::auth::StateKeyDyn + 'q>,
{
    resolve_iterative_sort_with_cache_and_deltas::<Id, C, S1, S2, Spl, K>(
        inputs,
        ResolveOptions::new(None, None),
    )
}

/// Internal helper combining the functionality of [`resolve_iterative_sort_with_deltas`] and
/// [`resolve_iterative_sort_with_cache`].
///
/// When `conflicted_keys_override` is `Some`, the caller-supplied set is used
/// instead of deriving `conflicted_keys` from `conflicted_events` (see
/// `resolve_iterative_sort_with_cache` for motivation). This restricts state
/// updates only for V1; later versions may apply supplemental events to any
/// key during authorization. The final state restores unconflicted values;
/// the deltas describe processing steps and do not include that final merge.
/// Power events missing from both event maps or lacking a state key are skipped.
///
/// # Panics
/// Panics if `version` is [`crate::unstable::v2_1_1::cdo::VERSION`].
#[must_use]
#[allow(
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::implicit_hasher,
    clippy::too_many_arguments
)]
pub fn resolve_iterative_sort_with_cache_and_deltas<
    Id: EventId,
    C: EventContent + Clone,
    S1: BuildHasher,
    S2: BuildHasher,
    Spl,
    K,
>(
    inputs: IterativeInputs<'_, Id, C, K, S1, S2, Spl>,
    options: ResolveOptions<'_, Id, C, K>,
) -> ResolvedWithDeltas<Id, K>
where
    K: StateKey,
    Spl: BuildHasher,
    for<'q> (EventType, K): Borrow<dyn crate::auth::StateKeyDyn + 'q>,
{
    resolve_iterative_sort_with_cache_and_deltas_rules(Stable, inputs, options)
}

/// Rules-generic iterative resolver with cache and delta tracking.
///
/// # Panics
///
/// Panics if `version` is not admitted by `R`.
#[must_use]
#[allow(
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::implicit_hasher,
    clippy::too_many_arguments
)]
pub fn resolve_iterative_sort_with_cache_and_deltas_rules<
    R: Rules,
    Id: EventId,
    C: EventContent + Clone,
    S1: BuildHasher,
    S2: BuildHasher,
    Spl,
    K,
>(
    rules: R,
    inputs: IterativeInputs<'_, Id, C, K, S1, S2, Spl>,
    options: ResolveOptions<'_, Id, C, K>,
) -> ResolvedWithDeltas<Id, K>
where
    K: StateKey,
    Spl: BuildHasher,
    for<'q> (EventType, K): Borrow<dyn crate::auth::StateKeyDyn + 'q>,
{
    let IterativeInputs {
        unconflicted_state,
        conflicted_events,
        auth_context,
        version,
        pl_cache,
        empty_key,
    } = inputs;
    assert!(
        R::admits(version) && !R::has_dedicated_resolver(),
        "{version:?} does not run under these rules or needs its dedicated resolver"
    );
    let derived_conflicted_keys;
    let conflicted_keys = if let Some(ck) = options.conflicted_keys_override {
        ck
    } else {
        derived_conflicted_keys = derive_all_conflicted_keys(conflicted_events, empty_key);
        &derived_conflicted_keys
    };
    let original_conflicted_keys =
        prepare_conflicted_and_keys(conflicted_events, auth_context, version);

    let mut resolved = get_initial_resolved_state(unconflicted_state, version);
    let mut deltas = alloc::vec::Vec::new();

    // --- Power phase (with delta tracking) ---

    let (sort_context, power_events, non_power_events, create_ev) = execute_power_phase(
        unconflicted_state,
        conflicted_events,
        auth_context,
        &original_conflicted_keys,
        version,
        empty_key,
    );

    let mut fallback_cache = LocalAuthCache::new(version);
    let local_auth_cache = select_local_auth_cache::<R, _, _, _>(
        options.external_auth_cache,
        &mut fallback_cache,
        version,
    );

    let sort_set = &conflicted_events;

    let sorted_power_ids =
        KahnSortInputs::new(&power_events, &sort_context, create_ev, version, pl_cache)
            .sort_with_rules::<R>();
    for id in &sorted_power_ids {
        // Same graceful-skip contract as the non-delta power phase: every
        // power event is normally drawn from the conflicted set or the auth
        // context, but malformed input could still produce a sorted id
        // backed by neither map — skip it rather than panic.
        let Some(event) = sort_set.get(id).or_else(|| auth_context.get(id)) else {
            continue;
        };
        // Power events are usually state events, but malformed or
        // network-originated input may lack a state_key; skip those rather
        // than panic.
        let Some(sk) = event.state_key.as_ref() else {
            continue;
        };
        let key = (EventType::from(event.event_type.as_str()), sk.clone());
        let accepted = event_auth_ok(
            event,
            &resolved,
            IterativeAuthCheck {
                auth_context,
                conflicted_events: sort_set,
                local_auth_cache,
                create_ev,
                version,
                rules,
            },
            true,
        );
        let replaced = if accepted && decides_key(version, conflicted_keys, &key) {
            let old = resolved.get(&key).cloned();
            resolved.insert(key.clone(), event.event_id.clone());
            old
        } else {
            resolved.get(&key).cloned()
        };
        if original_conflicted_keys.contains(&event.event_id) {
            deltas.push(ResolutionDelta {
                event_id: event.event_id.clone(),
                accepted,
                key: key.clone(),
                replaced,
                phase: ResolvePhase::Power,
            });
        }
    }

    // --- Non-power phase (with delta tracking) ---

    merge_unconflicted_power_events(version, unconflicted_state, &mut resolved, empty_key);

    let mainline =
        build_mainline_with_rules::<R, _, _, _, _>(&resolved, &sort_context, empty_key, version);
    // Screening and delta recording are implemented by the selected rules'
    // complete non-power delta phase. Screened events remain in sorted order
    // there so their rejected deltas stay at their mainline positions.
    let mut non_power_list: Vec<&LeanEvent<Id, C, K>> = non_power_events.values().collect();
    let dropped = R::screen_events(
        &mut non_power_list,
        &resolved,
        unconflicted_state,
        &sort_context,
    );
    apply_non_power_phase_with_deltas::<Id, C, K, _, _, R>(
        non_power_list,
        &dropped,
        &mainline,
        &sort_context,
        version,
        conflicted_keys,
        auth_context,
        sort_set,
        local_auth_cache,
        create_ev,
        rules,
        &mut resolved,
        &mut deltas,
    );

    // Apply the same final unconflicted-state merge as the main resolver.
    let final_resolved = merge_final_resolved(unconflicted_state.clone(), resolved);
    (final_resolved, deltas)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::basespec::event_types::{EventType, MEM_BAN, MEM_JOIN, M_ROOM_MEMBER};
    use crate::basespec::rezzy_types::LeanEvent;
    use alloc::string::{String, ToString};
    use SharedState;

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

    #[test]
    fn derive_all_conflicted_keys_uses_supplied_empty_key_for_event_without_state_key() {
        let event: LeanEvent<String, crate::json::Value, String> = LeanEvent {
            event_id: "$message".into(),
            event_type: "m.room.message".into(),
            state_key: None,
            sender: "@alice:example.com".into(),
            ..Default::default()
        };
        let mut events = HashMap::new();
        events.insert(event.event_id.clone(), event);

        let keys = derive_all_conflicted_keys(&events, &"sentinel-empty-key".to_string());
        assert!(keys.contains(&(
            EventType::from("m.room.message"),
            "sentinel-empty-key".to_string()
        )));
    }

    /// A shared room for the resolved-state screening tests below: create,
    /// power levels (admin only), public join rule, two joins, and a ban of bob.
    /// Returns `(unconflicted, auth_context)` with only create agreed-upon.
    fn screening_room_fixture() -> (SharedState<String, String>, HashMap<String, LeanEvent>) {
        let create = LeanEvent {
            event_id: "$create".into(),
            event_type: "m.room.create".into(),
            state_key: Some(String::new()),
            sender: "@admin:example.com".into(),
            content: crate::json!({"room_version": "12.1", "creator": "@admin:example.com"}),
            ..Default::default()
        };
        let admin_join = member_ev(
            "$admin_join",
            "@admin:example.com",
            "@admin:example.com",
            MEM_JOIN,
        );
        let pl = LeanEvent {
            event_id: "$pl".into(),
            event_type: "m.room.power_levels".into(),
            state_key: Some(String::new()),
            sender: "@admin:example.com".into(),
            content: crate::json!({
                "users": { "@admin:example.com": 100 },
                "ban": 50,
                "state_default": 50
            }),
            auth_events: alloc::vec!["$create".to_string(), "$admin_join".to_string()],
            ..Default::default()
        };
        let join_rules = LeanEvent {
            event_id: "$jr".into(),
            event_type: "m.room.join_rules".into(),
            state_key: Some(String::new()),
            sender: "@admin:example.com".into(),
            content: crate::json!({"join_rule": "public"}),
            auth_events: alloc::vec![
                "$create".to_string(),
                "$admin_join".to_string(),
                "$pl".to_string()
            ],
            ..Default::default()
        };
        let bob_join = member_ev(
            "$bob_join",
            "@bob:example.com",
            "@bob:example.com",
            MEM_JOIN,
        );
        let carol_join = member_ev(
            "$carol_join",
            "@carol:example.com",
            "@carol:example.com",
            MEM_JOIN,
        );
        let ban_bob = LeanEvent {
            event_id: "$ban_bob".into(),
            event_type: M_ROOM_MEMBER.into(),
            state_key: Some("@bob:example.com".into()),
            sender: "@admin:example.com".into(),
            content: crate::json!({"membership": MEM_BAN}),
            auth_events: alloc::vec![
                "$create".to_string(),
                "$admin_join".to_string(),
                "$bob_join".to_string(),
                "$pl".to_string()
            ],
            ..Default::default()
        };

        let mut ac = HashMap::new();
        for e in [
            &create,
            &admin_join,
            &pl,
            &join_rules,
            &bob_join,
            &carol_join,
            &ban_bob,
        ] {
            ac.insert(e.event_id.clone(), e.clone());
        }
        let mut unconflicted = SharedState::new();
        unconflicted.insert(
            (EventType::from("m.room.create"), String::new()),
            "$create".to_string(),
        );
        (unconflicted, ac)
    }

    /// Runs the delta-tracking resolver with the standard test defaults and
    /// returns only the resulting deltas.
    fn deltas_for<R: Rules>(
        rules: R,
        unconflicted: &SharedState<String, String>,
        conflicted: &HashMap<String, LeanEvent>,
        auth_context: &HashMap<String, LeanEvent>,
        version: StateResVersion,
    ) -> Vec<ResolutionDelta<String, String>> {
        resolve_iterative_sort_with_cache_and_deltas_rules(
            rules,
            IterativeInputs::new(
                unconflicted,
                conflicted,
                auth_context,
                version,
                &mut HashMap::new(),
                &String::new(),
            ),
            ResolveOptions::new(None, None),
        )
        .1
    }

    /// Builds the `$pl -> $member` auth-chain fixture used by the
    /// `expand_v2_power_events_auth_chains` tests. When `member_in_non_power`
    /// is set, `$member` is also placed in `non_power_events`.
    fn expand_fixture(
        member_in_non_power: bool,
    ) -> (
        HashMap<String, LeanEvent>,
        HashMap<String, LeanEvent>,
        HashMap<String, LeanEvent>,
    ) {
        let mut pl = member_ev("$pl", "@admin:example.com", "@admin:example.com", MEM_JOIN);
        pl.auth_events = alloc::vec!["$member".to_string()];
        let member = member_ev("$member", "@a:example.com", "@a:example.com", MEM_JOIN);

        let mut power_events: HashMap<String, LeanEvent> = HashMap::new();
        let mut non_power_events: HashMap<String, LeanEvent> = HashMap::new();
        if member_in_non_power {
            non_power_events.insert("$member".to_string(), member.clone());
        }
        let mut sort_set: HashMap<String, LeanEvent> = HashMap::new();
        sort_set.insert("$pl".to_string(), pl.clone());
        sort_set.insert("$member".to_string(), member);
        power_events.insert("$pl".to_string(), pl);
        (power_events, non_power_events, sort_set)
    }

    /// Covers the V2.1.1+ resolved-state screening filter in the delta path
    /// (`resolve_iterative_sort_with_cache_and_deltas`): the
    /// `!is_sender_banned(...)` predicate must drop a non-power event whose
    /// sender is already banned in `resolved` (fixed by the power phase), while
    /// keeping an unbanned sender's event. V2.1 must NOT apply the filter.
    #[test]
    fn non_power_screening_filter_drops_banned_sender_in_v2_1_1() {
        let (unconflicted, ac) = screening_room_fixture();
        let bob_msg = LeanEvent {
            event_id: "$bob_msg".into(),
            event_type: "m.room.message".into(),
            state_key: Some(String::new()),
            sender: "@bob:example.com".into(),
            content: crate::json!({"body": "spam"}),
            auth_events: alloc::vec![
                "$create".to_string(),
                "$bob_join".to_string(),
                "$pl".to_string()
            ],
            ..Default::default()
        };
        let carol_msg = LeanEvent {
            event_id: "$carol_msg".into(),
            event_type: "m.room.message".into(),
            state_key: Some(String::new()),
            sender: "@carol:example.com".into(),
            content: crate::json!({"body": "hello"}),
            auth_events: alloc::vec![
                "$create".to_string(),
                "$carol_join".to_string(),
                "$pl".to_string()
            ],
            ..Default::default()
        };

        let mk_conflicted = || {
            let mut m = HashMap::new();
            m.insert("$ban_bob".to_string(), ac["$ban_bob"].clone());
            m.insert("$bob_msg".to_string(), bob_msg.clone());
            m.insert("$carol_msg".to_string(), carol_msg.clone());
            m
        };

        // V2.1.1's screening rule: bob's banned-sender message is
        // screened out of the resolved state but still surfaces as a rejected
        // per-event delta (the screening pass is part of the delta contract),
        // while carol's unbanned message survives.
        let deltas = deltas_for(
            crate::unstable::v2_1_1::V2_1_1,
            &unconflicted,
            &mk_conflicted(),
            &ac,
            crate::unstable::v2_1_1::VERSION,
        );
        let bob_delta = deltas
            .iter()
            .find(|d| d.event_id == "$bob_msg")
            .expect("a banned sender's non-power event must surface a rejected delta in V2.1.1");
        assert!(
            !bob_delta.accepted,
            "a banned sender's non-power event must be rejected in V2.1.1"
        );
        assert!(
            deltas.iter().any(|d| d.event_id == "$carol_msg"),
            "an unbanned sender's non-power event must survive the V2.1.1 screening filter"
        );

        // V2.1 predates the hardening: bob's message is processed, not screened.
        let deltas = deltas_for(
            Stable,
            &unconflicted,
            &mk_conflicted(),
            &ac,
            StateResVersion::V2_1,
        );
        assert!(
            deltas.iter().any(|d| d.event_id == "$bob_msg"),
            "V2.1 must not apply the ban-evasion screening filter"
        );
    }

    /// The delta path must record a screened event's rejected delta at its
    /// mainline position, not append it after the survivors, and the
    /// screen-once main path must agree with it. Both non-power events share a
    /// state key, so the screened event's `replaced` value reveals whether it
    /// was recorded before or after the surviving event.
    #[allow(clippy::too_many_lines)]
    #[test]
    fn screened_delta_keeps_mainline_position_and_matches_main_path() {
        let (unconflicted, ac) = screening_room_fixture();
        // An admin (power 100) can set the topic; bob cannot, and is screened
        // anyway. Sharing `(m.room.topic, "")` makes `replaced` reveal order.
        let topic = |id: &str, sender: &str, join: &str, ts: u64| LeanEvent {
            event_id: id.into(),
            event_type: "m.room.topic".into(),
            state_key: Some(String::new()),
            sender: sender.into(),
            origin_server_ts: ts,
            content: crate::json!({ "topic": id }),
            auth_events: alloc::vec!["$create".to_string(), join.to_string(), "$pl".to_string()],
            ..Default::default()
        };
        let conflicted = |bob_ts: u64, admin_ts: u64| {
            let mut events = HashMap::new();
            events.insert("$ban_bob".to_string(), ac["$ban_bob"].clone());
            events.insert(
                "$bob_topic".to_string(),
                topic("$bob_topic", "@bob:example.com", "$bob_join", bob_ts),
            );
            events.insert(
                "$admin_topic".to_string(),
                topic(
                    "$admin_topic",
                    "@admin:example.com",
                    "$admin_join",
                    admin_ts,
                ),
            );
            events
        };

        // Bob sorts first (earlier timestamp): his screened delta records the
        // key before the admin's accepted event lands.
        let first = conflicted(10, 20);
        // The hook itself must drop bob and keep the admin.
        let mut resolved = unconflicted.clone();
        resolved.insert(
            (
                EventType::from(M_ROOM_MEMBER),
                "@bob:example.com".to_string(),
            ),
            "$ban_bob".to_string(),
        );
        let mut candidates: Vec<&LeanEvent> = first.values().collect();
        let dropped = <crate::unstable::v2_1_1::V2_1_1 as Rules>::screen_events(
            &mut candidates,
            &resolved,
            &unconflicted,
            &ac,
        );
        assert!(dropped.iter().any(|e| e.event_id == "$bob_topic"));
        assert!(candidates.iter().any(|e| e.event_id == "$admin_topic"));
        assert!(candidates.iter().all(|e| e.event_id != "$bob_topic"));
        let deltas = deltas_for(
            crate::unstable::v2_1_1::V2_1_1,
            &unconflicted,
            &first,
            &ac,
            crate::unstable::v2_1_1::VERSION,
        );
        let bob = deltas
            .iter()
            .find(|d| d.event_id == "$bob_topic")
            .expect("screened event must surface a delta");
        let admin = deltas
            .iter()
            .find(|d| d.event_id == "$admin_topic")
            .expect("surviving event must surface a delta");
        assert!(!bob.accepted);
        assert!(admin.accepted);
        assert!(
            bob.replaced.is_none(),
            "bob sorts before the admin, so nothing had replaced the key yet"
        );
        let bob_pos = deltas
            .iter()
            .position(|d| d.event_id == "$bob_topic")
            .unwrap();
        let admin_pos = deltas
            .iter()
            .position(|d| d.event_id == "$admin_topic")
            .unwrap();
        assert!(
            bob_pos < admin_pos,
            "screened delta must keep mainline order"
        );

        // Flipped timestamps: the admin first, so bob's rejected delta records
        // the admin's event as the value it would have replaced.
        let second = conflicted(20, 10);
        let deltas = deltas_for(
            crate::unstable::v2_1_1::V2_1_1,
            &unconflicted,
            &second,
            &ac,
            crate::unstable::v2_1_1::VERSION,
        );
        let bob = deltas
            .iter()
            .find(|d| d.event_id == "$bob_topic")
            .expect("screened event must surface a delta");
        assert_eq!(bob.replaced.as_deref(), Some("$admin_topic"));
        let bob_pos = deltas
            .iter()
            .position(|d| d.event_id == "$bob_topic")
            .unwrap();
        let admin_pos = deltas
            .iter()
            .position(|d| d.event_id == "$admin_topic")
            .unwrap();
        assert!(
            admin_pos < bob_pos,
            "screened delta must keep mainline order"
        );

        // The screen-once main path and the delta path must agree.
        for conflicted in [&first, &second] {
            let mut pl_cache = HashMap::new();
            let main = resolve_iterative_sort_rules(
                crate::unstable::v2_1_1::V2_1_1,
                IterativeInputs::new(
                    &unconflicted,
                    conflicted,
                    &ac,
                    crate::unstable::v2_1_1::VERSION,
                    &mut pl_cache,
                    &String::new(),
                ),
            );
            let mut pl_cache = HashMap::new();
            let (delta_state, _) = resolve_iterative_sort_with_cache_and_deltas_rules(
                crate::unstable::v2_1_1::V2_1_1,
                IterativeInputs::new(
                    &unconflicted,
                    conflicted,
                    &ac,
                    crate::unstable::v2_1_1::VERSION,
                    &mut pl_cache,
                    &String::new(),
                ),
                ResolveOptions::new(None, None),
            );
            assert_eq!(main, delta_state, "main and delta paths must agree");
        }
    }

    /// Covers the `let Some(sk) = &ev.state_key else { continue }` guard in the
    /// delta path: a non-power event with no `state_key` is skipped (no delta,
    /// no insert) rather than panicking or polluting the resolved state.
    #[test]
    fn non_power_event_without_state_key_is_skipped() {
        let (unconflicted, ac) = screening_room_fixture();
        let alice_join = member_ev(
            "$alice_join",
            "@alice:example.com",
            "@alice:example.com",
            MEM_JOIN,
        );
        let stateless = LeanEvent {
            event_id: "$stateless".into(),
            event_type: "m.room.message".into(),
            state_key: None,
            sender: "@alice:example.com".into(),
            content: crate::json!({"body": "hi"}),
            auth_events: alloc::vec![
                "$create".to_string(),
                "$alice_join".to_string(),
                "$pl".to_string()
            ],
            ..Default::default()
        };
        let mut ac = ac;
        for e in [&alice_join, &stateless] {
            ac.insert(e.event_id.clone(), e.clone());
        }

        let mut conflicted = HashMap::new();
        conflicted.insert("$alice_join".to_string(), alice_join);
        conflicted.insert("$stateless".to_string(), stateless);

        let deltas = deltas_for(
            Stable,
            &unconflicted,
            &conflicted,
            &ac,
            StateResVersion::V2_1,
        );
        assert!(
            deltas.iter().any(|d| d.event_id == "$alice_join"),
            "the stateful non-power event should still be processed"
        );
        assert!(
            !deltas.iter().any(|d| d.event_id == "$stateless"),
            "a non-power event without a state_key must be skipped (continue), not inserted"
        );
    }

    /// Covers the `let Some(event) = ... else { continue }` guard in
    /// `run_power_phase_iterative_checks`: a power event id that `lean_kahn_sort`
    /// produced from `power_events` but that is absent from both
    /// `conflicted_events` and `auth_context` (e.g. a malformed/inconsistent
    /// `m.room.power_levels` event that slipped through routing without a
    /// backing entry) must be skipped rather than panicking via `.expect(...)`.
    #[test]
    fn power_phase_skips_power_event_missing_from_conflicted_and_auth_context() {
        let malformed_pl: LeanEvent = LeanEvent {
            event_id: "$malformed_pl".into(),
            event_type: "m.room.power_levels".into(),
            state_key: Some(String::new()),
            sender: "@admin:example.com".into(),
            // Malformed: not even a JSON object, so any content parsing on this
            // event would also have to tolerate garbage.
            content: crate::json!("not-an-object"),
            ..Default::default()
        };

        let mut power_events = HashMap::new();
        power_events.insert(malformed_pl.event_id.clone(), malformed_pl);

        // Deliberately empty: the event is reachable via `power_events` (and
        // thus via `lean_kahn_sort`'s output) but not via either lookup map,
        // simulating routing producing an inconsistent power-event set.
        let conflicted_events: HashMap<String, LeanEvent> = HashMap::new();
        let auth_context: HashMap<String, LeanEvent> = HashMap::new();
        let conflicted_keys = crate::FastSet::default();

        let mut resolved: SharedState<String, String> = SharedState::new();
        let mut local_auth_cache = LocalAuthCache::new(crate::unstable::v2_1_1::VERSION);
        let mut pl_cache = HashMap::new();

        // Must not panic.
        run_power_phase_iterative_checks(
            &mut resolved,
            &power_events,
            &auth_context,
            &auth_context,
            &conflicted_events,
            crate::unstable::v2_1_1::VERSION,
            &mut local_auth_cache,
            crate::unstable::v2_1_1::V2_1_1,
            None,
            &mut pl_cache,
            &conflicted_keys,
        );

        assert!(
            resolved.is_empty(),
            "an unresolvable power event must not contribute to the resolved state"
        );
    }

    #[test]
    fn expand_v2_skips_power_ids_absent_from_sort_set() {
        // A power event whose id is not present in `sort_set`: the loop's
        // `sort_set.get(id)` returns `None` and the event is left untouched
        // rather than having its auth chain expanded.
        let mut power_events: HashMap<String, LeanEvent> = HashMap::new();
        power_events.insert(
            "$orphan".to_string(),
            member_ev("$orphan", "@a:example.com", "@a:example.com", MEM_JOIN),
        );
        let mut non_power_events: HashMap<String, LeanEvent> = HashMap::new();
        let sort_set: HashMap<String, LeanEvent> = HashMap::new();

        expand_v2_power_events_auth_chains(&mut power_events, &mut non_power_events, &sort_set);

        assert!(
            power_events.contains_key("$orphan"),
            "an id missing from sort_set must be skipped, not dropped"
        );
        assert!(non_power_events.is_empty());
    }

    #[test]
    fn expand_v2_promotes_auth_chain_events_moving_owned_copy() {
        // `$pl` (in sort_set) auth-cites `$member`, present in BOTH
        // non_power_events and sort_set: the owned copy must be moved into
        // power_events (and removed from non_power_events), not deep-cloned.
        let (mut power_events, mut non_power_events, sort_set) = expand_fixture(true);

        expand_v2_power_events_auth_chains(&mut power_events, &mut non_power_events, &sort_set);

        assert!(
            power_events.contains_key("$member"),
            "the auth-chain state event must be promoted into power_events"
        );
        assert!(
            !non_power_events.contains_key("$member"),
            "the promoted event must be removed from non_power_events (moved, not cloned)"
        );
    }

    #[test]
    fn expand_v2_promotes_auth_chain_events_from_sort_set_fallback() {
        // `$member` is present ONLY in sort_set (absent from non_power_events):
        // the fallback must clone it into power_events rather than dropping it.
        let (mut power_events, mut non_power_events, sort_set) = expand_fixture(false);

        expand_v2_power_events_auth_chains(&mut power_events, &mut non_power_events, &sort_set);

        assert!(
            power_events.contains_key("$member"),
            "the fallback must clone the event from sort_set when absent from non_power_events"
        );
    }

    #[test]
    fn route_msc4297_skips_ancestry_ids_absent_from_auth_context() {
        // A power event whose auth chain cites `$missing`, which is absent from
        // `auth_context`: the ancestry walk reaches it and `auth_context.get`
        // returns `None`, so nothing is added to `power_events`.
        let mut power_events: HashMap<String, LeanEvent> = HashMap::new();
        power_events.insert(
            "$pl".to_string(),
            LeanEvent {
                event_id: "$pl".into(),
                event_type: "m.room.power_levels".into(),
                state_key: Some(String::new()),
                sender: "@a:example.com".into(),
                content: crate::json!({ "users": { "@a:example.com": 100 } }),
                auth_events: alloc::vec!["$missing".to_string()],
                ..Default::default()
            },
        );
        let auth_context: HashMap<String, LeanEvent> = HashMap::new();
        let original_conflicted_keys = alloc::collections::BTreeSet::new();

        route_msc4297_ancestral_power_events(
            &mut power_events,
            &auth_context,
            &original_conflicted_keys,
            StateResVersion::V2_1,
        );

        assert_eq!(
            power_events.len(),
            1,
            "an ancestry id absent from auth_context must add nothing"
        );
        assert!(power_events.contains_key("$pl"));
    }

    /// Synapse `test_state_reset_replay_conflicted_subgraph` (MSC4297 / V2.1):
    /// ME2 (cites old power1 + ME1) must be replayed before ME1 (cites power3),
    /// so ME1 wins Evelyn's slot.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn v2_1_replays_old_epoch_member_before_new_epoch_member() {
        const A: &str = "@alice:example.com";
        const B: &str = "@bob:example.com";
        const C: &str = "@charlie:example.com";
        const E: &str = "@evelyn:example.com";
        const Z: &str = "@zara:example.com";
        let ids = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let mk = |id: &str, ty: &str, sk: &str, sender: &str, content, auth: &[&str], ts: u64| {
            LeanEvent {
                event_id: id.into(),
                event_type: ty.into(),
                state_key: Some(sk.into()),
                sender: sender.into(),
                content,
                auth_events: ids(auth),
                origin_server_ts: ts,
                ..Default::default()
            }
        };
        let join = || crate::json!({ "membership": MEM_JOIN });
        let evs = [
            mk(
                "$e1",
                "m.room.create",
                "",
                A,
                crate::json!({"creator": "@alice:example.com", "room_version": "12"}),
                &[],
                1,
            ),
            mk("$e2", M_ROOM_MEMBER, A, A, join(), &[], 2),
            mk(
                "$e3",
                "m.room.power_levels",
                "",
                A,
                crate::json!({"users": {}}),
                &["$e2"],
                3,
            ),
            mk(
                "$e4",
                "m.room.join_rules",
                "",
                A,
                crate::json!({"join_rule": "public"}),
                &["$e2", "$e3"],
                4,
            ),
            mk("$e5", M_ROOM_MEMBER, B, B, join(), &["$e3", "$e4"], 5),
            mk("$e6", M_ROOM_MEMBER, C, C, join(), &["$e3", "$e4"], 6),
            mk(
                "$e7",
                "m.room.power_levels",
                "",
                A,
                crate::json!({"users": {"@bob:example.com": 50}}),
                &["$e2", "$e3"],
                7,
            ),
            mk(
                "$e8",
                "m.room.power_levels",
                "",
                B,
                crate::json!({"users": {"@bob:example.com": 50, "@charlie:example.com": 50}}),
                &["$e5", "$e7"],
                8,
            ),
            mk("$e9", M_ROOM_MEMBER, E, E, join(), &["$e8", "$e4"], 9),
            mk(
                "$e10",
                M_ROOM_MEMBER,
                E,
                E,
                join(),
                &["$e3", "$e4", "$e9"],
                10,
            ),
            mk("$e11", M_ROOM_MEMBER, Z, Z, join(), &["$e8", "$e4"], 11),
        ];
        let ac: HashMap<String, LeanEvent> = evs
            .iter()
            .map(|e| (e.event_id.clone(), e.clone()))
            .collect();
        let mut unconflicted = SharedState::new();
        for (ty, sk, id) in [
            ("m.room.create", "", "$e1"),
            ("m.room.join_rules", "", "$e4"),
            (M_ROOM_MEMBER, A, "$e2"),
            (M_ROOM_MEMBER, B, "$e5"),
            (M_ROOM_MEMBER, C, "$e6"),
        ] {
            unconflicted.insert((EventType::from(ty), sk.to_string()), id.to_string());
        }
        let conflicted: HashMap<String, LeanEvent> =
            ["$e3", "$e4", "$e5", "$e7", "$e8", "$e9", "$e10", "$e11"]
                .iter()
                .map(|id| ((*id).to_string(), ac[*id].clone()))
                .collect();

        let (resolved, deltas) = resolve_iterative_sort_with_cache_and_deltas(
            IterativeInputs::new(
                &unconflicted,
                &conflicted,
                &ac,
                StateResVersion::V2_1,
                &mut HashMap::new(),
                &String::new(),
            ),
            ResolveOptions::new(None, None),
        );
        let trace: Vec<_> = deltas
            .iter()
            .map(|d| (&d.event_id[..], d.accepted))
            .collect();
        assert_eq!(
            resolved
                .get(&(EventType::from(M_ROOM_MEMBER), E.to_string()))
                .map(String::as_str),
            Some("$e9"),
            "replay trace: {trace:?}"
        );
    }
}
