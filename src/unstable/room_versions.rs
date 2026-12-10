//! Experimental room-version rows.
//!
//! These are physically separate from the stable table so the stability tier
//! is visible in the source tree. Stable [`crate::basespec::room_versions::lookup`]
//! never returns them; callers that must recognise experimental ids opt in
//! explicitly through [`lookup_any`].
//!
//! Behavior that differs from a row's declarative profile (MSC3389 redaction)
//! is not stored here. It is overridden as a whole function by the version's
//! zero-sized [`crate::basespec::rules::Rules`] type, so stock redaction/hash
//! code never branches on an experimental row.
//!
//! `tk.nutra.msc4511.12` is intentionally absent: it is an opt-in checkpoint
//! overlay on v12 and must not be recognised until the overlay admission path
//! and its redaction behavior ship together.

use crate::basespec::rezzy_types::StateResVersion;
use crate::basespec::room_versions::{rules_v10, Overlays, RoomVersionSpec, Stability};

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
    // MSC3389 relation-preserving redaction (v10 base). Its redaction table is
    // a whole-function override on `unstable::msc3389::Msc3389`.
    experimental(
        "org.matrix.msc3389.10",
        "10",
        StateResVersion::V2,
        rules_v10(),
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
}
