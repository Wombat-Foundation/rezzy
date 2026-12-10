#![no_std]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]
//! # Rezzy — Matrix State Resolution Engine
//!
//! Spec-compliant implementation of Matrix state resolution versions
//! **V1**, **V2**, and **V2.1** ([MSC4297]). The **V2.1.1**, **V2.2**
//! ([MSC4242]), and **V3** (`tk.nutra.cdo.12`) paths are experimental and
//! unstable. Non-spec code that can live in its own module is under
//! [`unstable`] (see `docs/unstable_room_versions.md`); its presence there is
//! the stability contract, not a feature gate.
//! Runs in `#![no_std]` environments with `alloc`.
//!
//! ## Feature Flags
//!
//! | Feature     | Default | Description |
//! |-------------|:-------:|-------------|
//! | `std`       | ✓       | Enables `std::collections::{HashMap, HashSet}` and thread-parallel lattice resolution. |
//! | `logging`   | ✓       | Enables `tracing` events in auth and MSC4521 reconciliation (requires `std`). |
//! | `cli`       | ✗       | Builds the `rezzy` CLI binary and merge utilities. |
//! | `mock-ruma` | ✗       | Enables Ruma SDK interop for upstream parity testing. |
//! | `regen`     | ✗       | Builds the `regen-oracles` snapshot regeneration binary. |
//! | `signing`   | ✗       | Signature-verification traits (`SignatureVerifier` et al.), backend-agnostic. |
//! | `signing-core` | ✗    | Backend-agnostic signature verification (`SignatureVerifier` et al.). |
//! | `signing-consensus` | ✗   | `ed25519-zebra`-backed (ZIP 215) `SignatureVerifier` implementation. |
//!
//! Canonical-JSON SHA-256 hashing is always compiled in — see [`reference_hash`]
//! and [`verify_content_hash`].
//!
//! ## Spec References
//!
//! - [Matrix Spec — Server-Server API §3: State Resolution (V1)](https://spec.matrix.org/v1.13/server-server-api/#room-state-resolution)
//! - [Matrix Spec — Room Versions](https://spec.matrix.org/v1.13/rooms/)
//! - [MSC1693 — State Resolution V2][MSC1693]
//! - [MSC4297 — State Resolution V2.1][MSC4297]
//! - [MSC4242 — State DAGs (V2.2)][MSC4242]
//!
//! [MSC1693]: https://github.com/matrix-org/matrix-spec-proposals/pull/1693
//! [MSC4297]: https://github.com/matrix-org/matrix-spec-proposals/pull/4297
//! [MSC4242]: https://github.com/matrix-org/matrix-spec-proposals/pull/4242

#[cfg(feature = "std")]
extern crate std;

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

extern crate alloc;

/// Install Rezzy's compact stderr tracing subscriber, filtered by a bare level in `RUST_LOG`
/// (`off`, `error`, `warn`, `info`, `debug`, `trace`; default `info`).
///
/// This is opt-in because libraries should generally let their host own the
/// process-wide subscriber. Applications can call this once during startup.
#[cfg(feature = "logging")]
pub fn init_logging() {
    rezzy_log::init();
}

pub use rezzy_log::{debug, error, info, trace, warn};

pub use rezzy_json as json;
pub use rezzy_json::json;

use alloc::string::String;
use alloc::vec::Vec;

pub mod auth;
pub mod basespec;
pub mod bitmap;
pub mod event;
pub mod format;
pub mod hamt;
pub use rezzy_recon::incremental;
pub mod resolve;
#[cfg(feature = "signing-core")]
pub mod signing;
pub mod state;
pub mod unstable;

// Keep the original root module paths while grouping implementation files.
pub use basespec::warnings;
pub use bitmap::dense_index;
pub use event::raw_event;
#[cfg(feature = "std")]
pub use format::event_report;

pub use basespec::event_types::EventType;
pub use basespec::rezzy_types::*;
pub use basespec::warnings::{Outcome, Warning};
pub use bitmap::dense_index::{DenseIndex, IndexTooLarge};
pub use event::raw_event::*;
pub use resolve::*;
pub use rezzy_json::{
    to_canonical_bytes, to_canonical_string, to_canonical_string_filtered,
    write_raw_canonical_filtered, write_string_value_filtered, CanonicalError, Error as JsonError,
    FieldMask, MemberSpan, Number as JsonNumber, Object as JsonObject, Token, Tokenizer,
    TokenizerError, Value as JsonValue, ValueRef, ValueType as JsonValueType,
};
pub use state::*;

/// Selects the presentation shape for resolved room data.
///
/// This is a library-level input so downstream callers can choose between
/// timeline-oriented output and the raw resolved-state view without depending
/// on the CLI binary.
#[derive(Debug, Clone, Copy, Default)]
pub enum OutputFormat {
    #[default]
    Events,
    Default,
    Deltas,
    Federation,
    Summary,
    Timeline,
    TimelineChronological,
    ResolveState,
    Hamt,
}

#[cfg(feature = "cli")]
impl clap::ValueEnum for OutputFormat {
    fn value_variants<'a>() -> &'a [Self] {
        &[
            Self::Events,
            Self::Default,
            Self::Deltas,
            Self::Federation,
            Self::Summary,
            Self::Timeline,
            Self::TimelineChronological,
            Self::ResolveState,
            Self::Hamt,
        ]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Events => clap::builder::PossibleValue::new("events"),
            Self::Default => clap::builder::PossibleValue::new("default"),
            Self::Deltas => clap::builder::PossibleValue::new("deltas"),
            Self::Federation => clap::builder::PossibleValue::new("federation"),
            Self::Summary => clap::builder::PossibleValue::new("summary"),
            Self::Timeline => clap::builder::PossibleValue::new("timeline"),
            Self::TimelineChronological => {
                clap::builder::PossibleValue::new("timeline-chronological")
            }
            Self::ResolveState => {
                clap::builder::PossibleValue::new("resolve-state").alias("resolve_state")
            }
            Self::Hamt => clap::builder::PossibleValue::new("hamt"),
        })
    }
}

/// One resolved-state entry in `(type, state_key, event_id)` form.
#[derive(Debug, PartialEq, Eq)]
pub struct ResolvedStateEntry<Id = String, K = String> {
    pub event_type: EventType,
    pub state_key: K,
    pub event_id: Id,
}

/// Converts a resolved state map into a stable, sorted list of entries.
#[must_use]
pub fn resolved_state_entries<Id, K>(
    final_state_map: &crate::state::at::SharedState<Id, K>,
) -> Vec<ResolvedStateEntry<Id, K>>
where
    Id: basespec::rezzy_types::EventId,
    K: basespec::rezzy_types::StateKey,
{
    let mut entries = final_state_map
        .iter()
        .map(|((event_type, state_key), event_id)| ResolvedStateEntry {
            event_type: event_type.clone(),
            state_key: state_key.clone(),
            event_id: event_id.clone(),
        })
        .collect::<Vec<_>>();
    entries.sort_by(|a, b| {
        a.event_type
            .cmp(&b.event_type)
            .then_with(|| a.state_key.cmp(&b.state_key))
    });
    entries
}

/// Re-exported hashmap and hashset — uses `std::collections` when `std` is
/// enabled, falls back to `hashbrown` for `no_std` targets.
///
/// All resolution functions are generic over `BuildHasher`, so this is
/// purely a convenience for callers who don't need a specific hasher.
#[cfg(feature = "std")]
pub use std::collections::{HashMap, HashSet};

/// See the `std` variant's documentation.
#[cfg(not(feature = "std"))]
pub use hashbrown::{HashMap, HashSet};

/// Internal-only hashmap/hashset for maps rezzy builds and owns entirely
/// (never a caller-supplied parameter or a public field), keyed with
/// `hashbrown`'s `foldhash`-based `DefaultHashBuilder` instead of
/// `std::collections`'s `SipHash13`.
///
/// State keys and event IDs handled by resolution originate from federation
/// input an attacker can choose, so these maps still benefit from a randomized
/// hasher. `foldhash` gives us a fast, minimally DoS-resistant, non-cryptographic
/// default; that is appropriate here because the maps are internal-only, but we
/// do not treat it as a security boundary. Not part of the public API:
/// swapping the hasher on a caller-visible `HashMap<K, V, S>` parameter would
/// silently break every external caller that passes a
/// `std::collections::HashMap` there, since `S: BuildHasher` genericity only
/// covers the hasher, not the underlying map type. See `benches/state_backend.rs`
/// and the perf investigation this followed for how that was found out the hard
/// way.
pub(crate) type FastMap<K, V> = hashbrown::HashMap<K, V, hashbrown::DefaultHashBuilder>;

/// A hash set using rezzy's default randomized hasher.
///
/// This is public because the narrow-conflict override APIs accept it. Most
/// callers should not need it: their state resolution entry point derives the
/// conflicted-key set itself.
pub type FastSet<K> = hashbrown::HashSet<K, hashbrown::DefaultHashBuilder>;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn resolved_state_entries_orders_by_type_then_state_key() {
        let mut state: state::at::SharedState<String> = state::at::SharedState::new();
        state.insert(("m.room.member".into(), "@bob:x".into()), "$b".into());
        state.insert(("m.room.create".into(), String::new()), "$c".into());
        state.insert(("m.room.member".into(), "@alice:x".into()), "$a".into());

        let entries = resolved_state_entries(&state);
        assert_eq!(
            entries,
            vec![
                ResolvedStateEntry {
                    event_type: EventType::RoomCreate,
                    state_key: String::new(),
                    event_id: "$c".into(),
                },
                ResolvedStateEntry {
                    event_type: EventType::RoomMember,
                    state_key: "@alice:x".into(),
                    event_id: "$a".into(),
                },
                ResolvedStateEntry {
                    event_type: EventType::RoomMember,
                    state_key: "@bob:x".into(),
                    event_id: "$b".into(),
                },
            ]
        );
    }
}
