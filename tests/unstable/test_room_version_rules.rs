//! Integration tests for experimental room-version validation and hashing.

use rezzy::basespec::rezzy_types::{
    is_valid_principal_identifier, reference_hash, reference_hash_with_rules, LeanEvent,
};

#[test]
fn cygnus_validation_accepts_principals_and_rejects_base_reference_hash() {
    let principal = format!("@{}", "A".repeat(43));
    assert!(is_valid_principal_identifier(&principal));
    assert!(!is_valid_principal_identifier("@alice:example.com"));
    assert!(!is_valid_principal_identifier("@"));

    let create = rezzy::json!({
        "type": "m.room.create", "state_key": "", "sender": principal.clone(),
        "content": {"room_version": "tk.nutra.cygnus.12", "additional_creators": [principal]},
        "origin_server_ts": 1, "depth": 1, "prev_events": [], "auth_events": []
    });
    let mut event: LeanEvent<String, rezzy::JsonValue, String> = LeanEvent {
        event_id: "$cygnus".into(),
        event_type: "m.room.create".into(),
        sender: create["sender"].as_str().unwrap().into(),
        content: create["content"].clone(),
        ..Default::default()
    };
    assert!(event
        .validate_syntactic_with_rules::<rezzy::unstable::cygnus::Cygnus>("tk.nutra.cygnus.12")
        .is_ok());

    event.content = rezzy::json!({
        "room_version": "tk.nutra.cygnus.12", "additional_creators": ["@alice:example.com"]
    });
    assert!(event
        .validate_syntactic_with_rules::<rezzy::unstable::cygnus::Cygnus>("tk.nutra.cygnus.12")
        .is_err());
    event.sender = "@alice:example.com".into();
    assert!(event
        .validate_syntactic_with_rules::<rezzy::unstable::cygnus::Cygnus>("tk.nutra.cygnus.12")
        .is_err());

    // Cygnus owns the event-hash rules; the base pipeline refuses the row.
    assert!(
        reference_hash_with_rules::<rezzy::unstable::cygnus::Cygnus>(&create, "tk.nutra.cygnus.12")
            .is_err()
    );
    assert!(reference_hash(&create, "tk.nutra.cygnus.12").is_err());
}

#[test]
fn admission_fails_closed_for_missing_support() {
    use rezzy::basespec::rules::{admit_room_version, Stable};
    use rezzy::unstable::{cygnus::Cygnus, v2_1_1::V2_1_1};

    assert!(admit_room_version::<Stable>("tk.nutra.cygnus.12").is_err());
    assert!(admit_room_version::<V2_1_1>("tk.nutra.cygnus.12").is_err());
    assert!(admit_room_version::<Cygnus>("tk.nutra.cygnus.12").is_ok());
    assert!(admit_room_version::<Stable>("12").is_ok());
}
