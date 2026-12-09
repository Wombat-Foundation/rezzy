//! MSC00FC "Cygnus" (`tk.nutra.cygnus.12`): v12 rules plus the caller-supplied
//! principal-identity overlay.
//!
//! Cygnus resolves with the stock V2.1 algorithm; only room-version recognition
//! (the experimental registry row, its required overlay, and the overlay-owned
//! reference hash) differs, so this rules type overrides those whole
//! operations.

use crate::basespec::rezzy_types::StateResVersion;
use crate::basespec::rules::Rules;

/// Auth-event types Cygnus adds beyond the base v12 whitelist.
pub const EXTRA_AUTH_EVENT_TYPES: &[&str] = &[
    "m.room.user_epoch",
    "m.room.server_epoch",
    "m.room.server_seal",
    "m.room.server_acl",
];

/// Cygnus rules: stock V2.1 behavior, plus recognition of the Cygnus rows.
#[derive(Clone, Copy, Debug, Default)]
pub struct Cygnus;

impl Rules for Cygnus {
    fn admits(version: StateResVersion) -> bool {
        version == StateResVersion::V2_1
    }

    fn lookup(
        room_version: &str,
    ) -> Option<&'static crate::basespec::room_versions::RoomVersionSpec> {
        crate::unstable::room_versions::lookup_any(room_version)
            .filter(|s| s.id == "tk.nutra.cygnus.12")
    }

    fn implemented_overlays() -> crate::basespec::room_versions::Overlays {
        crate::basespec::room_versions::Overlays::CYGNUS_IDENTITY
    }

    /// Cygnus's overlay owns the redaction whitelist for hashing, so the stock
    /// reference-hash pipeline must not run on its events.
    fn reference_hash(
        _value: &crate::json::Value,
        room_version: &str,
    ) -> Result<alloc::string::String, alloc::string::String> {
        Err(alloc::format!(
            "no base reference hash for room version {room_version}: the room's overlay owns the hashing rules"
        ))
    }

    fn extra_auth_event_types() -> &'static [&'static str] {
        EXTRA_AUTH_EVENT_TYPES
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{check_auth_with_overlays_with_rules, AuthError, RoomState};
    use crate::basespec::event_types::M_ROOM_CREATE;
    use crate::basespec::room_versions::Overlays;
    use crate::json::json;

    fn create(sender: &str) -> crate::LeanEvent {
        crate::LeanEvent {
            event_id: "$create".into(),
            event_type: M_ROOM_CREATE.into(),
            sender: sender.into(),
            content: json!({ "room_version": "tk.nutra.cygnus.12" }),
            ..Default::default()
        }
    }

    #[test]
    fn create_accepts_principal_sender() {
        let principal = alloc::format!("@{}", "A".repeat(43));
        let result = check_auth_with_overlays_with_rules::<Cygnus, _>(
            &create(&principal),
            &RoomState::new(),
            StateResVersion::V2_1,
            None,
            Overlays::CYGNUS_IDENTITY,
        );
        assert!(
            result.is_ok(),
            "Cygnus principals are not MXIDs but are valid senders: {result:?}"
        );
    }

    #[test]
    fn create_requires_declared_overlay_support() {
        let principal = alloc::format!("@{}", "A".repeat(43));
        let result = check_auth_with_overlays_with_rules::<Cygnus, _>(
            &create(&principal),
            &RoomState::new(),
            StateResVersion::V2_1,
            None,
            Overlays::NONE,
        );
        assert!(
            matches!(result, Err(AuthError::UnsupportedOverlays { .. })),
            "ordinary auth must reject an undeclared Cygnus overlay: {result:?}"
        );
    }

    #[test]
    fn stable_auth_does_not_recognise_cygnus() {
        let principal = alloc::format!("@{}", "A".repeat(43));
        let result = crate::auth::check_auth(
            &create(&principal),
            &RoomState::new(),
            StateResVersion::V2_1,
            None,
        );
        assert!(result.is_err(), "{result:?}");
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod ingest_tests {
    use super::Cygnus;

    #[test]
    fn ingest_admits_the_overlay_only_under_cygnus_rules() {
        assert!(
            crate::ingest_events_with_rules::<Cygnus>(&[], "tk.nutra.cygnus.12", None).is_ok(),
            "Cygnus rules implement the required identity overlay"
        );
        assert!(
            crate::ingest_events(&[], "tk.nutra.cygnus.12", None).is_err(),
            "the stable ingest path must not recognise an overlay room"
        );
    }

    #[test]
    fn stable_rows_still_ingest_under_stable_rules() {
        assert!(crate::ingest_events(&[], "12", None).is_ok());
    }
}
