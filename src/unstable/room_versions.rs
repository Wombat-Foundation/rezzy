//! Experimental room-version rows.
//!
//! These are physically separate from the stable table so the stability tier
//! is visible in the source tree. Stable [`crate::basespec::room_versions::lookup`]
//! never returns them; callers that must recognise experimental ids opt in
//! explicitly through [`lookup_any`].
//!
//! Behavior that differs from a row's declarative profile (MSC3389 redaction,
//! MSC4242 State-DAG edges, the Cygnus hash owner) is not stored here. It is
//! overridden as a whole function by each version's zero-sized
//! [`crate::basespec::rules::Rules`] type, so stock redaction/hash code never
//! branches on an experimental row.
//!
//! `tk.nutra.msc4511.12` is intentionally absent: it is an opt-in checkpoint
//! overlay on v12 and must not be recognised until the overlay admission path
//! and its redaction behavior ship together.

use crate::basespec::rezzy_types::StateResVersion;
use crate::basespec::room_versions::{rules_v10, rules_v12, Overlays, RoomVersionSpec, Stability};

const fn experimental(
    id: &'static str,
    parent: &'static str,
    resolver: StateResVersion,
    rules: crate::basespec::room_versions::Rules,
    required_overlays: Overlays,
) -> RoomVersionSpec {
    RoomVersionSpec {
        id,
        stability: Stability::Experimental,
        parent: Some(parent),
        resolver,
        rules,
        required_overlays,
    }
}

static EXPERIMENTAL: &[RoomVersionSpec] = &[
    // Room v12 with the rezzy-internal ban-evasion hardening resolver.
    experimental(
        "12.1",
        "12",
        crate::unstable::v2_1_1::VERSION,
        rules_v12(),
        Overlays::NONE,
    ),
    // MSC4242 State DAGs.
    experimental(
        "org.matrix.msc4242.12",
        "12",
        crate::unstable::msc4242::VERSION,
        rules_v12(),
        Overlays::NONE,
    ),
    // MSC3389 relation-preserving redaction (v10 base). Its redaction table is
    // a whole-function override on `unstable::msc3389::Msc3389`.
    experimental(
        "org.matrix.msc3389.10",
        "10",
        StateResVersion::V2,
        rules_v10(),
        Overlays::NONE,
    ),
    // MSC00FC Cygnus: v12 rules plus the caller-supplied identity overlay.
    // Its hash-ownership refusal is a whole-function override on
    // `unstable::cygnus::Cygnus`.
    experimental(
        "tk.nutra.cygnus.12",
        "12",
        StateResVersion::V2_1,
        crate::basespec::room_versions::Rules {
            principal_identifiers: true,
            ..rules_v12()
        },
        Overlays::CYGNUS_IDENTITY,
    ),
    // Rezzy V3 certified causal governance.
    experimental(
        "tk.nutra.cdo.12",
        "12",
        crate::unstable::v2_1_1::cdo::VERSION,
        rules_v12(),
        Overlays::NONE,
    ),
];

/// Looks up a wire room-version string in the stable table first, then the
/// experimental rows. This is the explicit opt-in for callers (CLI, harnesses,
/// Complement) that must recognise experimental ids; the stable
/// [`crate::basespec::room_versions::lookup`] never returns them.
#[must_use]
pub fn lookup_any(room_version: &str) -> Option<&'static RoomVersionSpec> {
    crate::basespec::room_versions::lookup(room_version).or_else(|| lookup(room_version))
}

/// Stable rows plus the experimental rows that run on `resolver`; what a
/// resolver-version rules type may see.
///
/// Stable rows stay visible so an experimental resolver can run over the
/// stable wire format, as differential tests do. Only other experimental
/// formats are hidden, since their overrides belong to a different rules type.
#[must_use]
pub(crate) fn lookup_for_resolver(
    room_version: &str,
    resolver: crate::StateResVersion,
) -> Option<&'static RoomVersionSpec> {
    lookup_any(room_version)
        .filter(|spec| spec.stability == Stability::Stable || spec.resolver == resolver)
}

/// Looks up an experimental wire room-version string.
#[must_use]
pub(crate) fn lookup(room_version: &str) -> Option<&'static RoomVersionSpec> {
    EXPERIMENTAL.iter().find(|spec| spec.id == room_version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn experimental_rows_are_marked() {
        for spec in EXPERIMENTAL {
            assert_eq!(spec.stability, Stability::Experimental, "{}", spec.id);
        }
    }

    #[test]
    fn experimental_rows_derive_from_a_known_row() {
        for spec in EXPERIMENTAL {
            let parent = spec.parent.expect("an experimental row has a parent");
            assert!(lookup_any(parent).is_some(), "{}", spec.id);
        }
    }

    #[test]
    fn cygnus_requires_its_overlay() {
        let cygnus = lookup("tk.nutra.cygnus.12").expect("cygnus");
        assert!(cygnus.required_overlays.contains(Overlays::CYGNUS_IDENTITY));
    }

    #[test]
    fn stable_lookup_never_returns_experimental_rows() {
        for spec in EXPERIMENTAL {
            assert!(
                crate::basespec::room_versions::lookup(spec.id).is_none(),
                "{}",
                spec.id
            );
            assert_eq!(lookup_any(spec.id).map(|s| s.id), Some(spec.id));
        }
    }

    #[test]
    fn experimental_capability_rows_are_pinned() {
        use crate::basespec::room_versions::{EventIds, RedactionProfile};
        // (id, resolver, principal_identifiers, overlays)
        let rows = [
            (
                "12.1",
                crate::unstable::v2_1_1::VERSION,
                false,
                Overlays::NONE,
            ),
            (
                "org.matrix.msc4242.12",
                crate::unstable::msc4242::VERSION,
                false,
                Overlays::NONE,
            ),
            (
                "tk.nutra.cygnus.12",
                StateResVersion::V2_1,
                true,
                Overlays::CYGNUS_IDENTITY,
            ),
            (
                "tk.nutra.cdo.12",
                crate::unstable::v2_1_1::cdo::VERSION,
                false,
                Overlays::NONE,
            ),
        ];
        for (id, resolver, principal, overlays) in rows {
            let spec = lookup(id).unwrap_or_else(|| panic!("{id} must be recognised"));
            assert_eq!(spec.stability, Stability::Experimental, "{id}");
            assert_eq!(spec.resolver, resolver, "{id}");
            assert!(spec.rules.strict_canonical_numbers, "{id}");
            assert_eq!(spec.rules.redaction, RedactionProfile::V11, "{id}");
            assert_eq!(spec.rules.event_ids, EventIds::ReferenceHash, "{id}");
            assert!(spec.rules.create_rules_v12, "{id}");
            assert_eq!(spec.rules.principal_identifiers, principal, "{id}");
            assert_eq!(spec.required_overlays, overlays, "{id}");
        }
    }

    #[test]
    fn msc3389_keeps_the_v10_declared_profile() {
        use crate::basespec::room_versions::RedactionProfile;
        let spec = lookup("org.matrix.msc3389.10").expect("msc3389");
        assert_eq!(spec.rules.redaction, RedactionProfile::V9);
        // Its relation-preserving table is a rules override, not row data.
        assert_eq!(
            <crate::unstable::msc3389::Msc3389 as crate::basespec::rules::Rules>::redaction_rule(
                spec,
                crate::basespec::event_types::M_ROOM_MESSAGE,
            ),
            crate::unstable::msc3389::msc3389_redaction_rule(
                crate::basespec::event_types::M_ROOM_MESSAGE
            ),
        );
    }

    #[test]
    fn overlay_admission_requires_declared_support() {
        use crate::basespec::room_versions::MissingOverlays;
        let cygnus = lookup("tk.nutra.cygnus.12").expect("cygnus");
        assert_eq!(
            cygnus.require_overlays(Overlays::NONE),
            Err(MissingOverlays(Overlays::CYGNUS_IDENTITY))
        );
        assert_eq!(cygnus.require_overlays(Overlays::CYGNUS_IDENTITY), Ok(()));
    }
}
