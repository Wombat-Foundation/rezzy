//! Experimental V2.1.1 resolver variant (ban-evasion hardening).
//!
//! Lineage node: V2.1 → **V2.1.1** → { [`msc4242`] (V2.2), [`cdo`] (V3) }.
//! The children live below this module, mirroring the tree; each derives from
//! its parent and overrides only what it changes.
//!
//! A child of stable V2.1: it overrides only the flags below and inherits the
//! rest. Stable code reads the resulting flags and never names this variant.

pub mod cdo;
pub mod msc4242;
pub(crate) mod pipeline;

use crate::basespec::rezzy_types::{HardeningOverrides, StateResVersion};

/// V2.1.1 drops events from senders already banned in the resolved state.
///
/// The unconflicted state is the fallback membership source because V2.1+
/// starts resolution from an empty working state. Power events are complete
/// before screening, so removing a banned sender's non-power events is
/// equivalent to their later authorization failure.
fn screen_banned(membership: Option<&str>) -> bool {
    membership == Some(crate::basespec::event_types::MEM_BAN)
}

/// The V2.1.1 resolver version.
pub const VERSION: StateResVersion = StateResVersion::V2_1.derive(
    "V2_1_1",
    HardeningOverrides {
        restrict_power_phase_local_auth: Some(true),
        sender_screen: Some(screen_banned),
        transitive_auth_traversal: Some(true),
        ..HardeningOverrides::NONE
    },
);
