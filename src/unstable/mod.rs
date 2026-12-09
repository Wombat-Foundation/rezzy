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
//! ├── msc4242/           V2.2 State DAGs (derives from V2.1.1)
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

/// Runs `$body` with `$r` bound to the zero-sized [`Rules`](crate::basespec::rules::Rules)
/// value for `$version`: the unstable rules for the unstable versions, stock
/// rules otherwise. Each arm is a separate instantiation of `$body`.
///
/// This is the one place a runtime version value is mapped to a rules type; it
/// belongs to callers at the edge (CLI, tests), never to resolver code.
#[macro_export]
macro_rules! with_rules {
    ($version:expr, $r:ident => $body:expr) => {{
        let __version: $crate::StateResVersion = $version;
        match __version.name() {
            "V2_1_1" => {
                let $r = $crate::unstable::v2_1_1::V2_1_1;
                $body
            }
            "V3" => {
                let $r = $crate::unstable::v2_1_1::cdo::V3;
                $body
            }
            "V2_2" => {
                let $r = $crate::unstable::msc4242::V2_2;
                $body
            }
            _ => {
                let $r = $crate::basespec::rules::Stable;
                $body
            }
        }
    }};
}
