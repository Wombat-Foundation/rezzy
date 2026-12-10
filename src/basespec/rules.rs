//! Compile-time room-version rules.
//!
//! A resolver version is a zero-sized type implementing [`Rules`]. The leaf
//! decisions that differ between versions are *associated functions* with stock
//! defaults; a version overrides only what it changes and forwards the rest to
//! its parent. Resolver code is generic over the rules type, so each version
//! monomorphizes into a function whose calls are all direct: no version flags,
//! no runtime dispatch, and no unstable names in stable code.
//!
//! The runtime [`StateResVersion`](crate::StateResVersion) value stays as
//! metadata (algorithm, name); it no longer selects behaviour at the leaves.

use crate::auth::StateKeyDyn;
use crate::basespec::event_types::EventType;
use crate::basespec::rezzy_types::{EventContent, EventId, EventProvider, LeanEvent, StateKey};
use crate::state::at::SharedState;
use core::borrow::Borrow;

/// Admits `room_version` under `R`: the row exists and every required overlay
/// is implemented. Ingest and resolver edges run this so missing support fails closed.
///
/// # Errors
/// Returns a message naming the unknown version or the unmet overlays.
pub fn admit_room_version<R: Rules>(
    room_version: &str,
) -> Result<&'static crate::basespec::room_versions::RoomVersionSpec, alloc::string::String> {
    let spec = R::lookup(room_version)
        .ok_or_else(|| alloc::format!("no rules for unsupported room version {room_version}"))?;
    if !R::wire_format_matches(spec) {
        return Err(alloc::format!(
            "room version {room_version} does not use the wire format implemented by these rules"
        ));
    }
    spec.require_overlays(R::implemented_overlays())
        .map_err(|missing| {
            alloc::format!(
                "room version {room_version} requires unimplemented overlays: {:?}",
                missing.0
            )
        })?;
    Ok(spec)
}

/// What the local-auth fallback is being asked about.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug)]
pub struct LocalAuthQuery {
    /// Resolving the power phase (as opposed to the non-power phase).
    pub is_power_phase: bool,
    /// The queried key is `m.room.power_levels` or `m.room.join_rules`.
    pub is_required_type: bool,
    /// The resolved state already maps the queried key to an event id.
    pub in_resolved: bool,
    /// The event being authorized is a power-phase type
    /// (`power_levels`, `join_rules` or `member`).
    pub candidate_is_power: bool,
}

/// Leaf behaviour that differs between resolver versions.
///
/// `'static` is required so caches can identify the rules type with
/// [`core::any::TypeId::of`] instead of comparing `type_name` strings.
pub trait Rules: Copy + 'static {
    /// Whether `version` is the one these rules implement. Resolver entry
    /// points assert this so a version value can never run under another
    /// version's rules. Stock rules admit exactly the stable versions.
    #[must_use]
    fn admits(version: crate::StateResVersion) -> bool {
        version.is_stable()
    }

    /// Whether these rules resolve through their own entry point, never the
    /// iterative resolver.
    #[must_use]
    fn has_dedicated_resolver() -> bool {
        false
    }

    /// Whether the timeline-only streaming reconstruction API can represent
    /// the wire predecessors required by this ruleset.
    #[must_use]
    fn supports_timeline_streaming() -> bool {
        !Self::has_dedicated_resolver()
    }

    /// Resolves a wire room-version id to its registry row. Stock rules see
    /// only the stable table; unstable rules override this to also see their
    /// experimental rows, so stable code never reaches unstable rows.
    #[must_use]
    fn lookup(
        room_version: &str,
    ) -> Option<&'static crate::basespec::room_versions::RoomVersionSpec> {
        crate::basespec::room_versions::lookup(room_version)
    }

    /// Looks up a row only when its wire format is supported by this ruleset.
    #[must_use]
    fn lookup_compatible(
        room_version: &str,
    ) -> Option<&'static crate::basespec::room_versions::RoomVersionSpec> {
        Self::lookup(room_version).filter(|spec| Self::wire_format_matches(spec))
    }

    /// Whether the selected registry row uses the wire format these rules implement.
    #[must_use]
    fn wire_format_matches(_spec: &crate::basespec::room_versions::RoomVersionSpec) -> bool {
        true
    }

    /// Overlays these rules implement. Stock rules implement none; an overlay
    /// rules type declares the behavior it supplies so ingest can enforce
    /// `required_overlays ⊆ implemented_overlays`.
    #[must_use]
    fn implemented_overlays() -> crate::basespec::room_versions::Overlays {
        crate::basespec::room_versions::Overlays::NONE
    }

    /// The content-redaction table for `event_type` under the resolved row.
    ///
    /// The stock implementation derives the table from the row's declarative
    /// redaction profile. A version whose redaction differs from its declared
    /// profile overrides this whole operation, so no stock redaction code
    /// branches on that version. The row is resolved once at the edge; this
    /// hook never parses or dispatches on a version string.
    #[must_use]
    fn redaction_rule(
        spec: &crate::basespec::room_versions::RoomVersionSpec,
        event_type: &str,
    ) -> crate::basespec::rezzy_types::RedactionRule {
        crate::basespec::rezzy_types::redaction_rule_for_profile(spec.rules.redaction, event_type)
    }

    /// Rebuilds the preserved top-level fields of a redacted event.
    ///
    /// The stock implementation implements the spec's top-level whitelist. A
    /// version that carries extra top-level fields on the wire overrides the
    /// whole operation and adds them to the stock result. Any extra keys must
    /// also be listed by [`Self::preserved_top_level_keys`] so DOM redaction
    /// and streaming canonical hashing preserve the same fields.
    #[must_use]
    fn redact_top_level(
        value: &crate::json::Value,
        spec: &crate::basespec::room_versions::RoomVersionSpec,
    ) -> crate::json::Object {
        crate::basespec::rezzy_types::redact_top_level_for_spec(value, spec)
    }

    /// Extra top-level keys a redacted event keeps; stock rules keep none.
    /// Every key listed here must also be emitted by [`Self::redact_top_level`].
    #[must_use]
    fn preserved_top_level_keys() -> &'static [&'static str] {
        &[]
    }

    /// The event's `auth_events` edge list as this version's wire format spells it.
    ///
    /// # Errors
    /// Returns `Err` when the version forbids the field's presence.
    fn parse_auth_edges(
        value: &crate::json::Value,
    ) -> Result<alloc::vec::Vec<alloc::string::String>, alloc::string::String> {
        Ok(crate::basespec::rezzy_types::string_array_field(
            value,
            crate::basespec::event_types::FIELD_AUTH_EVENTS,
        ))
    }

    /// Reference hash for `room_version`; an overlay that owns hashing overrides this whole function.
    ///
    /// # Errors
    /// Returns `Err` when the version has no base reference hash.
    fn reference_hash(
        value: &crate::json::Value,
        room_version: &str,
    ) -> Result<alloc::string::String, alloc::string::String>
    where
        Self: Sized,
    {
        crate::basespec::rezzy_types::base_reference_hash::<Self>(value, room_version)
    }

    /// Event types an overlay adds to the auth-event whitelist beyond the
    /// stock v12 set.
    ///
    /// Stock rules add nothing. An overlay returns its own static list, so the
    /// registry row stays free of overlay-specific data.
    #[must_use]
    fn extra_auth_event_types() -> &'static [&'static str] {
        &[]
    }

    /// Whether this resolver adds the MSC4297 conflicted auth subgraph to
    /// resolution inputs. V2.1+ is the stock boundary; a version that
    /// resolves another way overrides this by returning false.
    #[must_use]
    fn includes_msc4297_conflicted_subgraph(version: crate::StateResVersion) -> bool {
        version.is_v2_1_plus()
    }

    /// Validate the two wire-level event-list limits used by auth. Stable
    /// rooms carry auth events; a version with an alternate wire format overrides.
    ///
    /// # Errors
    ///
    /// Returns an error message if `auth_events` exceeds the permitted limit.
    fn validate_auth_event_counts(
        auth_events: usize,
        prev_state_events: usize,
    ) -> Result<(), &'static str> {
        let _ = prev_state_events;
        if auth_events > 10 {
            Err("auth_events exceeds maximum allowed length of 10")
        } else {
            Ok(())
        }
    }

    /// Run the legacy auth-event context checks. A version whose predecessor list is not
    /// an auth chain overrides this whole operation.
    ///
    /// # Errors
    ///
    /// Returns whatever error `validate_legacy` produces when the legacy
    /// auth-event context checks fail.
    fn validate_auth_context<E>(validate_legacy: impl FnOnce() -> Result<(), E>) -> Result<(), E> {
        validate_legacy()
    }

    /// State predecessors used by graph traversal.
    fn state_predecessors<'a, Id>(prev_events: &'a [Id], _prev_state_events: &'a [Id]) -> &'a [Id] {
        prev_events
    }

    /// Auth-chain edges used by auth-chain traversal.
    fn auth_chain_events<Id>(auth_events: &[Id]) -> &[Id] {
        auth_events
    }

    /// Dependency edges used by state resolution.
    fn dag_edges<'a, Id>(auth_events: &'a [Id], prev_state_events: &'a [Id]) -> &'a [Id] {
        let _ = prev_state_events;
        auth_events
    }

    /// Whether the local-auth event may stand in for a key the resolved state
    /// does not supply. Stock behaviour always allows it.
    #[must_use]
    fn local_auth_allowed(_query: LocalAuthQuery) -> bool {
        true
    }

    /// Depth at which an event's own auth parents are enqueued during local
    /// auth traversal, or `None` to look only at immediate `auth_events`.
    #[must_use]
    fn parent_traversal_depth(_current: usize) -> Option<usize> {
        None
    }

    /// Depth at which a memoized ancestor's entries are merged on a cache hit,
    /// or `None` to ignore them.
    #[must_use]
    fn cached_ancestor_depth(_current: usize, _ancestor: usize) -> Option<usize> {
        None
    }

    /// Removes screened events from `events` and returns them; stock keeps all.
    fn screen_events<'a, Id, C, K>(
        _events: &mut alloc::vec::Vec<&'a LeanEvent<Id, C, K>>,
        _resolved: &SharedState<Id, K>,
        _unconflicted_state: &SharedState<Id, K>,
        _context: &impl EventProvider<Id, C, LeanEvent<Id, C, K>>,
    ) -> alloc::vec::Vec<&'a LeanEvent<Id, C, K>>
    where
        Id: EventId,
        C: EventContent,
        K: StateKey + Ord + Clone + AsRef<str>,
        for<'q> (EventType, K): Borrow<dyn StateKeyDyn + 'q>,
    {
        alloc::vec::Vec::new()
    }
}

/// Stock behaviour: V2.1 and everything stable below it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stable;

impl Rules for Stable {}
