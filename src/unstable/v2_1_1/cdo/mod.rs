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

use crate::basespec::rezzy_types::{EventContent, StateResVersion};

/// CDO content extension carried by `tk.nutra.cdo` events.
///
/// The signed active-membership witness lives at
/// `content["tk.nutra.cdo"]["active_member"]`. It is not part of the stable
/// [`EventContent`] contract; only CDO-aware code asks for it.
pub trait CdoContent: EventContent {
    /// Returns the signed active-membership witness, when present.
    fn get_cdo_active_member(&self) -> Option<&str> {
        None
    }
}

impl CdoContent for crate::json::Value {
    fn get_cdo_active_member(&self) -> Option<&str> {
        self.get("tk.nutra.cdo")?.get("active_member")?.as_str()
    }
}

/// The V3 (certified causal governance) resolver version: V2.1.1 without
/// transitive traversal, resolved by its own dedicated resolver.
pub const VERSION: StateResVersion = crate::unstable::v2_1_1::VERSION.derive("V3");

/// V3 rules: inherit V2.1.1 behavior and admit only the V3 version.
#[derive(Clone, Copy, Debug, Default)]
pub struct V3;

impl crate::basespec::rules::Rules for V3 {
    fn lookup(
        room_version: &str,
    ) -> Option<&'static crate::basespec::room_versions::RoomVersionSpec> {
        crate::unstable::room_versions::lookup_for_resolver(room_version, VERSION)
    }

    fn admits(version: StateResVersion) -> bool {
        version.name() == VERSION.name()
    }

    fn has_dedicated_resolver() -> bool {
        true
    }

    fn local_auth_allowed(query: crate::basespec::rules::LocalAuthQuery) -> bool {
        crate::unstable::v2_1_1::V2_1_1::local_auth_allowed(query)
    }

    fn parent_traversal_depth(current: usize) -> Option<usize> {
        crate::unstable::v2_1_1::V2_1_1::parent_traversal_depth(current)
    }

    fn cached_ancestor_depth(current: usize, ancestor: usize) -> Option<usize> {
        crate::unstable::v2_1_1::V2_1_1::cached_ancestor_depth(current, ancestor)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::CdoContent;
    use crate::json::{json, Value};

    fn content(value: Value) -> Value {
        value
    }

    #[test]
    fn cdo_active_member_is_optional_and_string_typed() {
        let with_witness = content(json!({"tk.nutra.cdo": {"active_member": "$join"}}));
        assert_eq!(with_witness.get_cdo_active_member(), Some("$join"));

        assert_eq!(content(json!({})).get_cdo_active_member(), None);
        assert_eq!(
            content(json!({"tk.nutra.cdo": {"active_member": ["$join"]}})).get_cdo_active_member(),
            None
        );
    }
}
