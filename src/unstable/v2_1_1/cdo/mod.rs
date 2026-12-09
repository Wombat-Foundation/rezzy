//! CDO / Certified Causal Governance (V3) — experimental, non-spec code.
//!
//! Everything in this directory belongs to the `tk.nutra.cdo.12` lineage and
//! is **not** part of any accepted Matrix specification or stable room
//! version. It lives under [`crate::unstable`] so its status is visible in the
//! module path (`rezzy::unstable::v2_1_1::cdo::…`) and in the source tree.
//!
//! | Module | Status | Notes |
//! |---|---|---|
//! | [`v3`] | Experimental | The V3 resolver (certified causal governance) selected for `tk.nutra.cdo.12`. |
//! | [`filter`] | Retired | The unsound Causal Domination Operator (CDO) pre-filter, retained as design history and as the reference the live screening pass replaced. |
//!
//! Do not depend on these APIs as stable. Their names, signatures and
//! semantics may change without notice. See
//! `docs/unstable_room_versions.md` for the full policy.

pub mod filter;
pub mod v3;

use crate::basespec::rezzy_types::{HardeningOverrides, StateResVersion};

/// The V3 (certified causal governance) resolver version: V2.1.1 without
/// transitive traversal, resolved by its own dedicated resolver.
pub const VERSION: StateResVersion = crate::unstable::v2_1_1::VERSION.derive(
    "V3",
    HardeningOverrides {
        transitive_auth_traversal: Some(false),
        dedicated_resolver: Some(true),
        ..HardeningOverrides::NONE
    },
);
