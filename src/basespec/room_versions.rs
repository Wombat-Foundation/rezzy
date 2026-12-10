//! Declarative room-version registry.
//!
//! Each wire-version string maps to one [`RoomVersionSpec`] with three
//! separate axes:
//!
//! - [`Rules`] — what the room's *declared* version requires (canonical
//!   numbers, redaction, create/auth rules, creator power).
//! - [`StateResVersion`] — which resolver algorithm runs.
//! - [`Overlays`] — optional behavior the caller must implement (for example
//!   the MSC4511 checkpoint or Cygnus identity). Recognition of an id never
//!   implies support; see [`RoomVersionSpec::require_overlays`].
//!
//! Unstable rows live under [`crate::unstable::room_versions`] so the
//! experimental formats stay physically separate. [`lookup`] sees only the
//! stable table; callers that must recognise experimental ids opt in through
//! `unstable::room_versions::lookup_any`.
//!
//! Each row records its `parent`, so the lineage is data. A design sketch for
//! generating the registry from a shared spec is in `docs/room_version_spec_sketch.md`.

use super::rezzy_types::StateResVersion;

/// Stability tier of a room version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stability {
    /// Accepted Matrix room version (including legacy v1/v2).
    Stable,
    /// Experimental, non-spec, or rezzy-internal.
    Experimental,
}

/// How event IDs are produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventIds {
    /// Server-assigned opaque strings (`$localpart:domain`); room versions 1–2.
    Opaque,
    /// Reference hash of the redacted PDU, computed by the receiver.
    ReferenceHash,
}

/// The base64 alphabet used for hash encodings (both unpadded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlphabet {
    /// Standard alphabet; room version 3 only.
    Standard,
    /// URL-safe alphabet; room versions 4 and later.
    UrlSafe,
}

/// Which redaction table a room version uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedactionProfile {
    /// `v1-redactions.txt` (room versions 1–5).
    V1,
    /// `v6-redactions.txt` (room versions 6–7).
    V6,
    /// `v8-redactions.txt` (room version 8).
    V8,
    /// `v9-redactions.txt` (room versions 9–10).
    V9,
    /// `v11-redactions.txt` (room version 11 and later).
    V11,
}

impl RedactionProfile {
    /// Returns `true` for the v11+ table.
    #[must_use]
    pub const fn is_v11_plus(self) -> bool {
        matches!(self, Self::V11)
    }

    /// Returns `true` for the v9+ table (member authorising-field support).
    #[must_use]
    pub const fn is_v9_plus(self) -> bool {
        matches!(self, Self::V9 | Self::V11)
    }

    /// Returns `true` for the v8+ table (`join_rule.allow`).
    #[must_use]
    pub const fn is_v8_plus(self) -> bool {
        matches!(self, Self::V8 | Self::V9 | Self::V11)
    }
}

/// Optional behavior an implementation must provide beyond the base rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Overlays(u16);

impl Overlays {
    /// No overlays.
    pub const NONE: Self = Self(0);
    /// MSC4511 checkpoint/event-root layer.
    pub const CHECKPOINT: Self = Self(1 << 0);
    /// Reserved for a future identity/link-chain overlay row; Cygnus was removed.
    pub const CYGNUS_IDENTITY: Self = Self(1 << 1);

    /// Union of two overlay sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` when every overlay in `required` is present.
    #[must_use]
    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }

    /// Returns `true` when no overlay is present.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Overlays a room version requires that the caller has not declared support
/// for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingOverlays(pub Overlays);

/// Capability set for a room's declared version.
///
/// These are deliberately rule-shaped, not version comparisons, so call sites
/// ask "does this room require X?" rather than "is this >= vN?".
// Independent, explicit capabilities are the point; a bitset would hide what
// the golden table pins.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rules {
    /// How event IDs are produced.
    pub event_ids: EventIds,
    /// Base64 alphabet for reference hashes and content hashes.
    pub hash_alphabet: HashAlphabet,
    /// Strict canonical JSON numbers (v6+).
    pub strict_canonical_numbers: bool,
    /// Redaction table in force.
    pub redaction: RedactionProfile,
    /// Reject a PDU with no top-level `room_id` (v1-v11; v12 derives it from the create event).
    pub create_room_id_required: bool,
    /// Create-event rules introduced by v12 (inherited by rows built from `rules_v12()`).
    pub create_rules_v12: bool,
    /// v12+ forbids citing `m.room.create` in `auth_events`.
    pub create_citation_forbidden: bool,
    /// v12+ grants the create sender and additional creators `i64::MAX`.
    pub creator_infinite_power: bool,
    /// Rule 10.4 (v12+): PL `users` must not name the create sender.
    pub rule_10_4: bool,
    /// Rules 10.1–10.3 (v10+): PL scalars and maps.
    pub pl_rules_v10: bool,
    /// `join_rule: restricted` is understood (v8+).
    pub restricted_join: bool,
    /// `join_rule: knock_restricted` is understood (v10+).
    pub knock_restricted: bool,
    /// Users are opaque principal identifiers. Reserved for a future row; the
    /// removed Cygnus row was the only implementation that enabled this.
    pub principal_identifiers: bool,
    /// `room_id` must be the create event's reference hash (v12+).
    pub room_id_is_create_hash: bool,
}

/// One room version's rules, resolver, and overlay requirements.
#[derive(Debug, Clone, Copy)]
pub struct RoomVersionSpec {
    /// Wire version string.
    pub id: &'static str,
    /// Stability tier.
    pub stability: Stability,
    /// The room version this row derives from; `None` only for v1.
    pub parent: Option<&'static str>,
    /// Resolver algorithm.
    pub resolver: StateResVersion,
    /// Declared-version rules.
    pub rules: Rules,
    /// Overlays the caller must implement.
    pub required_overlays: Overlays,
}

impl RoomVersionSpec {
    /// Returns the overlays this version needs that `supported` does not
    /// provide.
    #[must_use]
    pub const fn missing_overlays(&self, supported: Overlays) -> Overlays {
        Overlays(self.required_overlays.0 & !supported.0)
    }

    /// Fails when the caller has not declared support for every required
    /// overlay.
    ///
    /// Recognizing a version id must never imply that the caller implements
    /// its overlays; call this at the auth/ingest boundary before accepting
    /// events for an overlay-bearing room.
    ///
    /// # Errors
    ///
    /// Returns [`MissingOverlays`] with the unmet overlay set.
    pub const fn require_overlays(&self, supported: Overlays) -> Result<(), MissingOverlays> {
        let missing = self.missing_overlays(supported);
        if missing.is_empty() {
            Ok(())
        } else {
            Err(MissingOverlays(missing))
        }
    }
}

const NO_V12: Rules = Rules {
    event_ids: EventIds::Opaque,
    hash_alphabet: HashAlphabet::UrlSafe,
    strict_canonical_numbers: false,
    redaction: RedactionProfile::V1,
    create_room_id_required: true,
    create_rules_v12: false,
    create_citation_forbidden: false,
    creator_infinite_power: false,
    rule_10_4: false,
    pl_rules_v10: false,
    restricted_join: false,
    knock_restricted: false,
    principal_identifiers: false,
    room_id_is_create_hash: false,
};

const RULES_V1: Rules = NO_V12;
const RULES_V2: Rules = NO_V12;
const RULES_V3: Rules = Rules {
    event_ids: EventIds::ReferenceHash,
    hash_alphabet: HashAlphabet::Standard,
    ..RULES_V2
};

const RULES_V4: Rules = Rules {
    hash_alphabet: HashAlphabet::UrlSafe,
    ..RULES_V3
};

const RULES_V6: Rules = Rules {
    strict_canonical_numbers: true,
    redaction: RedactionProfile::V6,
    ..RULES_V4
};

const RULES_V8: Rules = Rules {
    redaction: RedactionProfile::V8,
    restricted_join: true,
    ..RULES_V6
};

const RULES_V9: Rules = Rules {
    redaction: RedactionProfile::V9,
    ..RULES_V8
};

const RULES_V10: Rules = Rules {
    pl_rules_v10: true,
    knock_restricted: true,
    ..RULES_V9
};

const RULES_V11: Rules = Rules {
    redaction: RedactionProfile::V11,
    ..RULES_V10
};

/// Rules for stock room v12 and every v12-derived experimental format.
#[must_use]
pub const fn rules_v12() -> Rules {
    Rules {
        create_rules_v12: true,
        create_citation_forbidden: true,
        creator_infinite_power: true,
        rule_10_4: true,
        room_id_is_create_hash: true,
        // V12 changed room-ID derivation and its create rule; the legacy v11
        // mandatory-field check does not carry forward to that format.
        create_room_id_required: false,
        ..RULES_V11
    }
}

/// Rules for the stock room v10 and versions derived from it.
#[must_use]
pub const fn rules_v10() -> Rules {
    RULES_V10
}

const V12: Rules = rules_v12();

const fn spec(
    id: &'static str,
    parent: Option<&'static str>,
    resolver: StateResVersion,
    rules: Rules,
    required_overlays: Overlays,
) -> RoomVersionSpec {
    RoomVersionSpec {
        id,
        stability: Stability::Stable,
        parent,
        resolver,
        rules,
        required_overlays,
    }
}

// `spec` is `const`, so these rows are compiled into the binary without any
// runtime allocation. Experimental rows are appended by
// `crate::unstable::room_versions`.
static STABLE: &[RoomVersionSpec] = &[
    spec("1", None, StateResVersion::V1, RULES_V1, Overlays::NONE),
    spec(
        "2",
        Some("1"),
        StateResVersion::V2,
        RULES_V2,
        Overlays::NONE,
    ),
    spec(
        "3",
        Some("2"),
        StateResVersion::V2,
        RULES_V3,
        Overlays::NONE,
    ),
    spec(
        "4",
        Some("3"),
        StateResVersion::V2,
        RULES_V4,
        Overlays::NONE,
    ),
    spec(
        "5",
        Some("4"),
        StateResVersion::V2,
        RULES_V4,
        Overlays::NONE,
    ),
    spec(
        "6",
        Some("5"),
        StateResVersion::V2,
        RULES_V6,
        Overlays::NONE,
    ),
    spec(
        "7",
        Some("6"),
        StateResVersion::V2,
        RULES_V6,
        Overlays::NONE,
    ),
    spec(
        "8",
        Some("7"),
        StateResVersion::V2,
        RULES_V8,
        Overlays::NONE,
    ),
    spec(
        "9",
        Some("8"),
        StateResVersion::V2,
        RULES_V9,
        Overlays::NONE,
    ),
    spec(
        "10",
        Some("9"),
        StateResVersion::V2,
        RULES_V10,
        Overlays::NONE,
    ),
    spec(
        "org.matrix.msc4014",
        Some("10"),
        StateResVersion::V2,
        RULES_V10,
        Overlays::NONE,
    ),
    spec(
        "11",
        Some("10"),
        StateResVersion::V2,
        RULES_V11,
        Overlays::NONE,
    ),
    spec("12", Some("11"), StateResVersion::V2_1, V12, Overlays::NONE),
];

/// Looks up a wire room-version string.
///
/// Stable rows are matched here; experimental rows live under
/// [`crate::unstable::room_versions`]. Unrecognised strings return `None`.
#[must_use]
pub fn lookup(room_version: &str) -> Option<&'static RoomVersionSpec> {
    STABLE.iter().find(|spec| spec.id == room_version)
}

/// Rule capabilities for the historical v1 default (missing `room_version`).
#[must_use]
pub const fn v1_default_rules() -> &'static Rules {
    &RULES_V1
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One row per wire id, asserting the capabilities directly rather than
    /// comparing two functions derived from the same table. A changed row must
    /// be accompanied by a changed expectation here.
    #[test]
    fn stable_lineage_is_a_single_chain_rooted_at_v1() {
        for spec in STABLE {
            let mut node = spec;
            for _ in 0..STABLE.len() {
                let Some(parent) = node.parent else { break };
                node = lookup(parent).expect("a stable parent is a stable row");
            }
            assert_eq!((spec.id, node.id, node.parent), (spec.id, "1", None));
        }
    }

    #[test]
    fn room_id_is_required_on_every_stable_version_before_v12() {
        for spec in STABLE {
            assert_eq!(
                spec.rules.create_room_id_required, !spec.rules.create_rules_v12,
                "{}",
                spec.id
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::struct_excessive_bools)]
    fn capability_matrix_is_pinned() {
        struct Row {
            id: &'static str,
            stability: Stability,
            resolver: StateResVersion,
            strict: bool,
            redaction: RedactionProfile,
            ref_hash: bool,
            create_room_id_required: bool,
            v12: bool,
            principal: bool,
            overlays: Overlays,
        }

        let rows = [
            Row {
                id: "1",
                stability: Stability::Stable,
                resolver: StateResVersion::V1,
                strict: false,
                redaction: RedactionProfile::V1,
                ref_hash: false,
                create_room_id_required: true,
                v12: false,
                principal: false,
                overlays: Overlays::NONE,
            },
            Row {
                id: "10",
                stability: Stability::Stable,
                resolver: StateResVersion::V2,
                strict: true,
                redaction: RedactionProfile::V9,
                ref_hash: true,
                create_room_id_required: true,
                v12: false,
                principal: false,
                overlays: Overlays::NONE,
            },
            Row {
                id: "11",
                stability: Stability::Stable,
                resolver: StateResVersion::V2,
                strict: true,
                redaction: RedactionProfile::V11,
                ref_hash: true,
                create_room_id_required: true,
                v12: false,
                principal: false,
                overlays: Overlays::NONE,
            },
            Row {
                id: "12",
                stability: Stability::Stable,
                resolver: StateResVersion::V2_1,
                strict: true,
                redaction: RedactionProfile::V11,
                ref_hash: true,
                create_room_id_required: false,
                v12: true,
                principal: false,
                overlays: Overlays::NONE,
            },
        ];

        for row in rows {
            let spec = lookup(row.id).unwrap_or_else(|| panic!("{} must be recognised", row.id));
            assert_eq!(spec.stability, row.stability, "{}", row.id);
            assert_eq!(spec.resolver, row.resolver, "{}", row.id);
            assert_eq!(
                spec.rules.strict_canonical_numbers, row.strict,
                "{}",
                row.id
            );
            assert_eq!(spec.rules.redaction, row.redaction, "{}", row.id);
            assert_eq!(
                spec.rules.event_ids == EventIds::ReferenceHash,
                row.ref_hash,
                "{}",
                row.id
            );
            assert_eq!(
                spec.rules.create_room_id_required, row.create_room_id_required,
                "{}",
                row.id
            );
            assert_eq!(spec.rules.create_rules_v12, row.v12, "{}", row.id);
            assert_eq!(
                spec.rules.principal_identifiers, row.principal,
                "{}",
                row.id
            );
            assert_eq!(spec.required_overlays, row.overlays, "{}", row.id);
        }
    }

    #[test]
    fn unknown_versions_are_rejected() {
        for id in [
            "",
            "0",
            "13",
            "12.0",
            "tk.nutra.msc4511.12",
            "12.1",
            "org.matrix.msc4242.12",
            "org.matrix.msc3389.10",
            "tk.nutra.cygnus.12",
            "tk.nutra.cdo.12",
            "not-a-version",
        ] {
            assert!(lookup(id).is_none(), "{id}");
        }
    }

    #[test]
    fn stable_rows_require_no_overlays() {
        let v12 = lookup("12").expect("v12");
        assert_eq!(v12.require_overlays(Overlays::NONE), Ok(()));
    }

    #[test]
    fn v1_default_has_no_v12_capabilities() {
        let rules = v1_default_rules();
        assert!(!rules.strict_canonical_numbers);
        assert!(!rules.create_rules_v12);
        assert!(!rules.creator_infinite_power);
        assert_eq!(rules.event_ids, EventIds::Opaque);
    }
}
