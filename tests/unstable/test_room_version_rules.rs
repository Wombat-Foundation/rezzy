//! Integration tests for experimental room-version validation and hashing.

use rezzy::basespec::rezzy_types::{
    is_valid_principal_identifier, reference_hash, reference_hash_with_rules, LeanEvent,
};

struct SortEvent {
    id: String,
    auth_events: Vec<String>,
    prev_state_events: Vec<String>,
    timestamp: u64,
    content: rezzy::JsonValue,
}

impl rezzy::DagNode for SortEvent {
    type Id = String;

    fn event_id(&self) -> &Self::Id {
        &self.id
    }

    fn depth(&self) -> u64 {
        0
    }

    fn prev_events(&self) -> &[Self::Id] {
        &[]
    }

    fn auth_events(&self) -> &[Self::Id] {
        &self.auth_events
    }

    fn prev_state_events(&self) -> &[Self::Id] {
        &self.prev_state_events
    }
}

impl rezzy::EventLike for SortEvent {
    type Content = rezzy::JsonValue;

    fn event_type(&self) -> std::borrow::Cow<'_, str> {
        std::borrow::Cow::Borrowed("m.room.message")
    }

    fn sender(&self) -> &'static str {
        "@alice:example.org"
    }

    fn state_key(&self) -> Option<&str> {
        None
    }

    fn power_level(&self) -> i64 {
        0
    }

    fn origin_server_ts(&self) -> u64 {
        self.timestamp
    }

    fn content(&self) -> &Self::Content {
        &self.content
    }
}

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
    use rezzy::unstable::{cygnus::Cygnus, msc4242::V2_2, v2_1_1::V2_1_1};

    assert!(admit_room_version::<Stable>("tk.nutra.cygnus.12").is_err());
    assert!(admit_room_version::<V2_1_1>("tk.nutra.cygnus.12").is_err());
    assert!(admit_room_version::<Cygnus>("tk.nutra.cygnus.12").is_ok());
    assert!(admit_room_version::<Stable>("12").is_ok());
    assert!(admit_room_version::<V2_2>("12").is_err());
    assert!(admit_room_version::<V2_2>("org.matrix.msc4242.12").is_ok());
    assert!(rezzy::ingest_events_with_rules::<V2_2>(&[], "12", None).is_err());
    assert!(rezzy::ingest_events_with_rules::<V2_2>(&[], "org.matrix.msc4242.12", None).is_ok());
}

#[test]
fn authorized_redaction_uses_selected_room_rules() {
    use rezzy::auth::RoomState;
    use rezzy::auth::{apply_authorized_redactions, apply_authorized_redactions_with_rules};

    let sender = "@alice:example.org";
    let target: LeanEvent<String, rezzy::JsonValue, String> = LeanEvent {
        event_id: "$target".to_owned(),
        event_type: "m.room.message".to_owned(),
        sender: sender.to_owned(),
        content: rezzy::json!({
            "body": "hello",
            "m.relates_to": {"rel_type": "m.annotation", "event_id": "$parent", "key": "x"}
        }),
        ..Default::default()
    };
    let redaction: LeanEvent<String, rezzy::JsonValue, String> = LeanEvent {
        event_id: "$redaction".to_owned(),
        event_type: "m.room.redaction".to_owned(),
        sender: sender.to_owned(),
        content: rezzy::json!({"redacts": "$target"}),
        ..Default::default()
    };
    let state: RoomState<String, rezzy::JsonValue, String> = RoomState::new();
    let mut experimental = vec![target.clone(), redaction.clone()];
    let report = apply_authorized_redactions_with_rules::<rezzy::unstable::msc3389::Msc3389, _, _, _>(
        &mut experimental,
        &state,
        rezzy::StateResVersion::V2,
        "org.matrix.msc3389.10",
    );
    assert_eq!(report.applied.len(), 1);
    assert_eq!(
        experimental[0].content["m.relates_to"],
        rezzy::json!({"rel_type": "m.annotation", "event_id": "$parent"})
    );

    let mut stable = vec![target, redaction];
    let report = apply_authorized_redactions::<_, _, _>(
        &mut stable,
        &state,
        rezzy::StateResVersion::V2,
        "org.matrix.msc3389.10",
    );
    assert!(report.applied.is_empty());
    assert_eq!(stable[0].content["body"], "hello");
}

#[test]
fn v2_2_sort_orders_prev_state_only_dependencies() {
    use rezzy::resolve::sorting::KahnSortInputs;
    use rezzy::unstable::msc4242::{V2_2, VERSION};

    let parent = SortEvent {
        id: "$parent".into(),
        auth_events: vec![],
        prev_state_events: vec![],
        timestamp: 1,
        content: rezzy::json!({}),
    };
    let child = SortEvent {
        id: "$child".into(),
        auth_events: vec![],
        prev_state_events: vec!["$parent".into()],
        timestamp: 2,
        content: rezzy::json!({}),
    };
    let mut events = std::collections::HashMap::new();
    events.insert(parent.id.clone(), parent);
    events.insert(child.id.clone(), child);
    let mut power_cache = std::collections::HashMap::new();

    let sorted = KahnSortInputs::new(&events, &events, None, VERSION, &mut power_cache)
        .sort_with_rules::<V2_2>();
    assert_eq!(sorted, ["$parent", "$child"]);
}
