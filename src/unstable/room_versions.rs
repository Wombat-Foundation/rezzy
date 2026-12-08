//! Experimental room-version rows.
//!
//! These are physically separate from the stable table so the stability tier
//! is visible in the source tree. [`crate::basespec::room_versions::lookup`]
//! falls back here for unrecognised stable ids.
//!
//! `tk.nutra.msc4511.12` is intentionally absent: it is an opt-in checkpoint
//! overlay on v12 and must not be recognised until the overlay admission path
//! and its redaction behavior ship together.

use crate::basespec::rezzy_types::{RoomVersionFormat, StateResVersion};
use crate::basespec::room_versions::{
    rules_msc3389, rules_v12, Overlays, RoomVersionSpec, Stability,
};

const fn experimental(
    id: &'static str,
    format: RoomVersionFormat,
    resolver: StateResVersion,
    rules: crate::basespec::room_versions::Rules,
    required_overlays: Overlays,
) -> RoomVersionSpec {
    RoomVersionSpec {
        id,
        format,
        stability: Stability::Experimental,
        resolver,
        rules,
        required_overlays,
    }
}

static EXPERIMENTAL: &[RoomVersionSpec] = &[
    // Room v12 with the rezzy-internal ban-evasion hardening resolver.
    experimental(
        "12.1",
        RoomVersionFormat::Numeric(12),
        StateResVersion::V2_1_1,
        rules_v12(),
        Overlays::NONE,
    ),
    // MSC4242 State DAGs.
    experimental(
        "org.matrix.msc4242.12",
        RoomVersionFormat::Msc4242,
        StateResVersion::V2_2,
        rules_v12(),
        Overlays::NONE,
    ),
    // MSC3389 relation-preserving redaction (v10 base).
    experimental(
        "org.matrix.msc3389.10",
        RoomVersionFormat::Msc3389,
        StateResVersion::V2,
        rules_msc3389(),
        Overlays::NONE,
    ),
    // MSC00FC Cygnus: v12 rules plus the caller-supplied identity overlay.
    experimental(
        "tk.nutra.cygnus.12",
        RoomVersionFormat::Cygnus,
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
        RoomVersionFormat::NutraCdo,
        StateResVersion::V3,
        rules_v12(),
        Overlays::NONE,
    ),
];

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
    fn cygnus_requires_its_overlay() {
        let cygnus = lookup("tk.nutra.cygnus.12").expect("cygnus");
        assert!(cygnus.required_overlays.contains(Overlays::CYGNUS_IDENTITY));
    }
}
