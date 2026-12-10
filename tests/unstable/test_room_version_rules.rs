//! Integration tests for experimental room-version validation and hashing.

use rezzy::basespec::rezzy_types::LeanEvent;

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
