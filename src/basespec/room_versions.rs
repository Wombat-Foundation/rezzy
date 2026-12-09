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
//! experimental formats stay physically separate. [`lookup`] is the one entry
//! point and falls back to that module.
//!
//! # Direction: the spec as C headers
//!
//! **Status: planned, not implemented.** Everything in this section describes
//! where this registry is going. The table in this file is today's
//! hand-written form of it. Names, layout and contents below are illustrative.
//!
//! The goal is to put the spec at a developer's fingertips as *spec-as-code*:
//! the core room-version, redaction, auth and edge rules written once as plain
//! C headers (`.h`), so every server and client, in any language, reads the
//! same declarative tables instead of re-deriving them with messy, divergent
//! inheritance logic. In an IDE you could open the redaction rules for v11 and
//! see exactly what changed and which room versions it spans, or hover an enum
//! of every official edge type. C is the lowest common denominator: it is
//! easier for Rust, Go and JS to consume than a more special or less portable
//! language.
//!
//! This registry would then stop being the source of truth and become a
//! *consumer* of that spec. The binding of a version to its resolver id and
//! to the overlays it requires is a fact about that version, so both are
//! columns of the spec, not Rust-side logic. What stays in Rust is the
//! resolver *bodies* and the set of overlays this crate *implements*;
//! admission is `required ⊆ implemented`, computed from data.
//!
//! ## File tree
//!
//! ```text
//! spec/
//! ├── README.md                  how to read/consume this
//! ├── matrix_spec.h              umbrella: #includes everything below
//! ├── versions/
//! │   ├── room_versions.h        ids, wire strings, stability, parent (lineage)
//! │   └── capabilities.h         flattened per-version capability table
//! ├── redaction/
//! │   ├── redaction_rules.h      per event type, per version: preserved keys
//! │   └── redaction_profiles.h   v1, v6, v8, v9, v11, msc3389 (named, shared)
//! ├── auth/
//! │   ├── auth_rules.h           rule glossary: 1.2, 2.4, 10.4 ... with "since"
//! │   └── power_levels.h         PL keys, defaults, scalar vs map
//! ├── events/
//! │   ├── event_types.h          m.room.* enum + state/auth flags
//! │   └── edges.h                edge registry (prev_events, auth_events, ...)
//! ├── overlays.h                 CHECKPOINT, CYGNUS_IDENTITY, ...
//! ├── tools/
//! │   └── dump.c                 compiles the headers, prints canonical JSON
//! └── generated/                 (not hand-edited)
//!     ├── spec.json              the one machine-readable form
//!     ├── rezzy_spec.rs          Rust consts, produced from the JSON
//!     ├── spec.go
//!     └── spec.ts
//! ```
//!
//! ## Logical tree: room-version lineage
//!
//! The tree is documentation. Every row stores its own explicit capabilities,
//! and no code walks the tree to compute inheritance.
//!
//! ```text
//! v1 ── v2 ── v3 ── v4 ── v5 ── v6 ── v7 ── v8 ── v9 ── v10 ── v11 ── v12   [stable]
//!                                                        │       │      ├── 12.1                 (V2.1.1 hardening)   [unstable]
//!                                                        │       │      ├── msc4242.12           (State DAGs)         [unstable]
//!                                                        │       │      ├── tk.nutra.cdo.12      (V3)                 [unstable]
//!                                                        │       │      ├── tk.nutra.cygnus.12   (+CYGNUS overlay)    [unstable]
//!                                                        │       │      └── tk.nutra.msc4511.12  (+CHECKPOINT)        [planned]
//!                                                        │       └── (none)
//!                                                        ├── msc3389.10   (relation-preserving redaction)
//!                                                        └── msc4014      (pseudonymous IDs)
//! ```
//!
//! ## What the headers would look like
//!
//! `versions/room_versions.h` is the enum a developer hovers over:
//!
//! ```c
//! typedef enum {
//!     MX_ROOM_V1, MX_ROOM_V2, /* ... */ MX_ROOM_V11, MX_ROOM_V12,
//!     MX_ROOM_V12_1, MX_ROOM_MSC4242_12, MX_ROOM_CDO_12, MX_ROOM_CYGNUS_12,
//! } mx_room_version;
//!
//! /* X(id, wire_string, stability, lineage_parent) */
//! #define MX_ROOM_VERSIONS(X)                                           \
//!     X(MX_ROOM_V11,       "11",                 STABLE,   MX_ROOM_V10) \
//!     X(MX_ROOM_V12,       "12",                 STABLE,   MX_ROOM_V11) \
//!     X(MX_ROOM_CYGNUS_12, "tk.nutra.cygnus.12", UNSTABLE, MX_ROOM_V12)
//! ```
//!
//! `versions/capabilities.h` is flattened: every row is complete, so no reader
//! chases a parent.
//!
//! ```c
//! /* X(version, strict_nums, event_ids, create_citation, restricted_join, pl_10x, ...) */
//! #define MX_CAPABILITIES(X)                                                      \
//!     X(MX_ROOM_V11, true, REF_HASH, REQUIRED,  true, true /* since v6 .. */)     \
//!     X(MX_ROOM_V12, true, REF_HASH, FORBIDDEN, true, true /* since v12   */)
//! ```
//!
//! `redaction/redaction_rules.h` answers "show me v11 redaction":
//!
//! ```c
//! /* X(version, event_type, keep_mode, keys...)  -- "since" noted per row */
//! X(V11, "m.room.create", KEEP_ALL)                    /* since v11 */
//! X(V11, "m.room.member", KEEP_KEYS, "membership",
//!       "join_authorised_via_users_server",            /* since v9  */
//!       "third_party_invite.signed")                   /* since v11 */
//! ```
//!
//! `events/edges.h` lets a developer iterate every edge type or hover to see
//! them all:
//!
//! ```c
//! typedef enum {
//!     MX_EDGE_PREV_EVENTS,       /* all versions: DAG parent */
//!     MX_EDGE_AUTH_EVENTS,       /* citation; create forbidden from v12 */
//!     MX_EDGE_PREV_STATE_EVENTS, /* msc4242.12 only */
//!     MX_EDGE_REDACTS,           /* redaction target */
//!     /* ... relations ... */
//!     MX_EDGE_COUNT
//! } mx_edge_type;
//! ```
//!
//! ## How code consumes it: one parser, many consumers
//!
//! Rust, Go and JS never parse C. The C compiler is the only parser; they read
//! the JSON it produces.
//!
//! ```text
//!  spec/*.h  ──compile──▶  tools/dump.c  ──run──▶  generated/spec.json
//!  (human-authored,         (the C compiler is        │
//!   IDE-browsable)           the only "parser")       ├──▶ rezzy_spec.rs → RoomVersionSpec table
//!                                                     ├──▶ spec.go
//!                                                     └──▶ spec.ts
//!                                           CI: regenerate, diff must be empty
//! ```
//!
//! ## What this means for this module
//!
//! - The hand-written rows below become generated (`rezzy_spec.rs`), or are
//!   checked against the header's own values so drift fails CI.
//! - The golden capability table in the tests stays the literal pin; it is
//!   what the header's rows are compared with.
//! - Auth code keeps reading capabilities by name (`rules.create_citation_forbidden`),
//!   never by comparing version numbers.
//! - The resolver id and required overlays are columns of the spec. Rust
//!   supplies only the resolver bodies and the implemented-overlay set.
//!
//! ## Open questions
//!
//! - Flattened rows versus deltas: flattened rows are redundant but trivially
//!   readable. A "what changed since the previous version" view would be
//!   generated from them, not maintained by hand.
//! - Where `spec/` lives: a standalone repository other projects can vendor,
//!   or a directory inside this one.
//! - Scope of the first cut: `versions/` and `capabilities.h` only, or
//!   redaction and edges from the start.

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
    /// MSC3389 relation-preserving redaction (v10 base).
    Msc3389,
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
    /// MSC00FC Cygnus identity/link-chain layer.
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
    /// A v11 PDU must carry a top-level `room_id`.
    pub create_room_id_required: bool,
    /// v12+ create-event rules (create redaction, auth-event set).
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
    /// Users are opaque principal identifiers (Cygnus).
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
    create_room_id_required: false,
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
    create_room_id_required: true,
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

/// Rules for the MSC3389 format: v10 base with its own redaction profile.
#[must_use]
pub const fn rules_msc3389() -> Rules {
    Rules {
        redaction: RedactionProfile::Msc3389,
        ..RULES_V10
    }
}

const V12: Rules = rules_v12();

const fn spec(
    id: &'static str,
    resolver: StateResVersion,
    rules: Rules,
    required_overlays: Overlays,
) -> RoomVersionSpec {
    RoomVersionSpec {
        id,
        stability: Stability::Stable,
        resolver,
        rules,
        required_overlays,
    }
}

// `spec` is `const`, so these rows are compiled into the binary without any
// runtime allocation. Experimental rows are appended by
// `crate::unstable::room_versions`.
static STABLE: &[RoomVersionSpec] = &[
    spec("1", StateResVersion::V1, RULES_V1, Overlays::NONE),
    spec("2", StateResVersion::V2, RULES_V2, Overlays::NONE),
    spec("3", StateResVersion::V2, RULES_V3, Overlays::NONE),
    spec("4", StateResVersion::V2, RULES_V4, Overlays::NONE),
    spec("5", StateResVersion::V2, RULES_V4, Overlays::NONE),
    spec("6", StateResVersion::V2, RULES_V6, Overlays::NONE),
    spec("7", StateResVersion::V2, RULES_V6, Overlays::NONE),
    spec("8", StateResVersion::V2, RULES_V8, Overlays::NONE),
    spec("9", StateResVersion::V2, RULES_V9, Overlays::NONE),
    spec("10", StateResVersion::V2, RULES_V10, Overlays::NONE),
    spec(
        "org.matrix.msc4014",
        StateResVersion::V2,
        RULES_V10,
        Overlays::NONE,
    ),
    spec("11", StateResVersion::V2, RULES_V11, Overlays::NONE),
    spec("12", StateResVersion::V2_1, V12, Overlays::NONE),
];

/// Looks up a wire room-version string.
///
/// Stable rows are matched here; experimental rows live under
/// [`crate::unstable::room_versions`]. Unrecognised strings return `None`.
#[must_use]
pub fn lookup(room_version: &str) -> Option<&'static RoomVersionSpec> {
    STABLE
        .iter()
        .find(|spec| spec.id == room_version)
        .or_else(|| crate::unstable::room_versions::lookup(room_version))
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
                create_room_id_required: false,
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
                create_room_id_required: false,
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
            Row {
                id: "12.1",
                stability: Stability::Experimental,
                resolver: crate::unstable::v2_1_1::VERSION,
                strict: true,
                redaction: RedactionProfile::V11,
                ref_hash: true,
                create_room_id_required: false,
                v12: true,
                principal: false,
                overlays: Overlays::NONE,
            },
            Row {
                id: "org.matrix.msc4242.12",
                stability: Stability::Experimental,
                resolver: crate::unstable::v2_1_1::msc4242::VERSION,
                strict: true,
                redaction: RedactionProfile::V11,
                ref_hash: true,
                create_room_id_required: false,
                v12: true,
                principal: false,
                overlays: Overlays::NONE,
            },
            Row {
                id: "tk.nutra.cygnus.12",
                stability: Stability::Experimental,
                resolver: StateResVersion::V2_1,
                strict: true,
                redaction: RedactionProfile::V11,
                ref_hash: true,
                create_room_id_required: false,
                v12: true,
                principal: true,
                overlays: Overlays::CYGNUS_IDENTITY,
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
            "not-a-version",
        ] {
            assert!(lookup(id).is_none(), "{id}");
        }
    }

    #[test]
    fn overlay_admission_requires_declared_support() {
        let cygnus = lookup("tk.nutra.cygnus.12").expect("cygnus");
        assert_eq!(
            cygnus.require_overlays(Overlays::NONE),
            Err(MissingOverlays(Overlays::CYGNUS_IDENTITY))
        );
        assert_eq!(cygnus.require_overlays(Overlays::CYGNUS_IDENTITY), Ok(()));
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
