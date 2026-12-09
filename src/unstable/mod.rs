//! Experimental and non-spec code, separated by source location.
//!
//! These modules are intentionally outside the stable auth/state APIs until the
//! corresponding MSC is accepted and a room version opts in. Separation is
//! **physical, not feature-gated**: the directory is always compiled so the
//! code cannot silently drift away from the rest of the crate, and the
//! `rezzy::unstable::…` path is itself the stability marker.
//!
//! Modules are declared in lineage order, matching the room-version tree in
//! `crate::basespec::room_versions`: each resolver variant derives from its
//! parent and overrides only its own capabilities.
//!
//! The module tree mirrors the resolver / room-version lineage; a child lives
//! under the node it derives from:
//!
//! ```text
//! unstable/
//! ├── v2_1_1/            V2.1.1 hardening (room version 12.1), child of stable V2.1
//! │   └── cdo/           V3 certified causal governance (tk.nutra.cdo.12), child of V2.1.1;
//! │                      the retired CDO filter is kept as design history
//! ├── msc4242/           V2.2 State DAGs (child of stable V2.1)
//! ├── msc4511/           tk.nutra.msc4511.12 checkpoint overlay on v12 (experimental)
//! ├── room_versions.rs   registry rows for the unstable room versions
//! └── cli.rs             CLI parsing of the unstable resolver names
//! ```
//!
//! See `docs/unstable_room_versions.md` for the policy and the full
//! room-version status table.

#[cfg(feature = "cli")]
mod cli;
pub mod cuckoo_verify;
pub mod cygnus;
pub mod msc3389;
pub mod msc4242;
pub mod msc4511;
pub mod room_versions;
pub mod semilattice;
pub mod v2_1_1;

/// A resolver version that has no rules type to dispatch to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedVersion(pub &'static str);

impl core::fmt::Display for UnsupportedVersion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "no rules type for resolver version {}", self.0)
    }
}

/// Like [`with_rules!`], but an unknown version is an `Err` instead of a panic.
///
/// Each arm is a separate instantiation of `$body`; the value is wrapped in `Ok`.
#[macro_export]
macro_rules! try_with_rules {
    ($version:expr, $r:ident => $body:expr) => {{
        let __version: $crate::StateResVersion = $version;
        match __version.name() {
            "V2_1_1" => {
                let $r = $crate::unstable::v2_1_1::V2_1_1;
                Ok($body)
            }
            "V3" => {
                let $r = $crate::unstable::v2_1_1::cdo::V3;
                Ok($body)
            }
            "V2_2" => {
                let $r = $crate::unstable::msc4242::V2_2;
                Ok($body)
            }
            _ if __version.is_stable() => {
                let $r = $crate::basespec::rules::Stable;
                Ok($body)
            }
            other => Err($crate::unstable::UnsupportedVersion(other)),
        }
    }};
}

/// Runs `$body` with `$r` bound to the zero-sized [`Rules`](crate::basespec::rules::Rules)
/// value for `$version`; panics on an unknown version (see [`try_with_rules!`]).
///
/// This is the one place a runtime version value is mapped to a rules type; it
/// belongs to callers at the edge (CLI, tests), never to resolver code.
#[macro_export]
macro_rules! with_rules {
    ($version:expr, $r:ident => $body:expr) => {
        match $crate::try_with_rules!($version, $r => $body) {
            Ok(value) => value,
            Err(error) => panic!("with_rules!: {error}"),
        }
    };
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod stable_hard_cut_tests {
    use crate::basespec::rezzy_types::{LeanEvent, RedactionRule};
    use crate::json::{json, Value};
    use alloc::string::String;

    const EXPERIMENTAL: &[&str] = &[
        "12.1",
        "org.matrix.msc4242.12",
        "org.matrix.msc3389.10",
        "tk.nutra.cygnus.12",
        "tk.nutra.cdo.12",
    ];

    #[test]
    fn stable_redaction_treats_experimental_ids_as_unknown() {
        let ev = json!({
            "type": "m.room.message",
            "content": {"body": "hi"},
            "origin": "o",
        });
        for id in EXPERIMENTAL {
            assert_eq!(
                crate::basespec::rezzy_types::redact_json(&ev, id),
                json!({}),
                "stable redaction must fail closed for {id}"
            );
            assert_eq!(
                crate::basespec::rezzy_types::redaction_preserved_keys("m.room.message", id),
                RedactionRule::None,
                "stable redaction table must not recognise {id}"
            );
        }
    }

    #[test]
    fn stable_hashing_rejects_experimental_ids() {
        let ev = json!({"type": "m.room.message", "content": {"body": "hi"}});
        for id in EXPERIMENTAL {
            assert!(
                crate::basespec::rezzy_types::reference_hash(&ev, id).is_err(),
                "stable reference hash must reject {id}"
            );
            assert!(
                crate::basespec::rezzy_types::compute_content_hash(&ev, id).is_err(),
                "stable content hash must reject {id}"
            );
            assert!(
                crate::basespec::rezzy_types::verify_content_hash(&ev, id).is_err(),
                "stable verification must reject {id}"
            );
        }
    }

    #[test]
    fn stable_parsing_and_ingest_reject_experimental_ids() {
        let ev: LeanEvent<String, Value, String> = LeanEvent {
            event_id: "$e".into(),
            event_type: "m.room.message".into(),
            sender: "@a:example.com".into(),
            content: json!({"body": "hi"}),
            ..Default::default()
        };
        for id in EXPERIMENTAL {
            assert!(
                ev.validate_syntactic(id).is_err(),
                "stable syntactic validation must reject {id}"
            );
            assert!(
                crate::ingest_events(&[], id, None).is_err(),
                "stable ingest must reject {id}"
            );
        }

        // Deriving an event id needs the version's hash rules, which stable
        // parsing does not have for an experimental id.
        let raw = json!({
            "type": "m.room.message",
            "sender": "@a:example.com",
            "content": {"body": "hi"},
        });
        for id in EXPERIMENTAL {
            assert!(
                LeanEvent::from_value(&raw, Some(id)).is_err(),
                "stable parsing must reject {id}"
            );
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod try_with_rules_tests {
    use crate::StateResVersion;

    #[test]
    fn known_versions_dispatch() {
        for version in [
            StateResVersion::V2_1,
            crate::unstable::v2_1_1::VERSION,
            crate::unstable::msc4242::VERSION,
            crate::unstable::v2_1_1::cdo::VERSION,
        ] {
            assert!(crate::try_with_rules!(version, _r => ()).is_ok());
        }
    }

    #[test]
    fn unknown_version_is_an_error_not_a_panic() {
        let version = StateResVersion::V2_1.derive("V9_9");
        let result = crate::try_with_rules!(version, _r => ());
        assert_eq!(result, Err(crate::unstable::UnsupportedVersion("V9_9")));
    }
}
