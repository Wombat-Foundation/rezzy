//! Integration tests for V2.1.1-specific iterative resolution behavior.

use rezzy::basespec::event_types::{EventType, M_ROOM_CREATE, M_ROOM_MEMBER, M_ROOM_POWER_LEVELS};
use rezzy::{json, LeanEvent};
use std::collections::HashMap;

fn create(sender: &str) -> LeanEvent {
    LeanEvent {
        event_id: "$create".into(),
        event_type: M_ROOM_CREATE.into(),
        state_key: Some(String::new()),
        sender: sender.into(),
        origin_server_ts: 100,
        ..Default::default()
    }
}

fn power_levels(sender: &str, content: rezzy::JsonValue, auth_events: &[&str]) -> LeanEvent {
    LeanEvent {
        event_id: "$pl".into(),
        event_type: M_ROOM_POWER_LEVELS.into(),
        state_key: Some(String::new()),
        sender: sender.into(),
        origin_server_ts: 200,
        content,
        auth_events: auth_events.iter().map(ToString::to_string).collect(),
        ..Default::default()
    }
}

fn member(
    event_id: &str,
    state_key: &str,
    sender: &str,
    origin_server_ts: u64,
    membership: &str,
    auth_events: &[&str],
) -> LeanEvent {
    LeanEvent {
        event_id: event_id.into(),
        event_type: M_ROOM_MEMBER.into(),
        state_key: Some(state_key.into()),
        sender: sender.into(),
        origin_server_ts,
        content: json!({"membership": membership}),
        auth_events: auth_events.iter().map(ToString::to_string).collect(),
        ..Default::default()
    }
}

#[test]
fn ancient_prev_event_is_allowed() {
    let create = create("@creator:example.com");
    let pl = power_levels(
        "@creator:example.com",
        json!({"users": {"@alice:example.com": 100}, "state_default": 50}),
        &["$create"],
    );
    let alice_join = member(
        "$join",
        "@alice:example.com",
        "@alice:example.com",
        300,
        "join",
        &["$create", "$pl"],
    );
    let alice_name = LeanEvent {
        event_id: "$name".into(),
        event_type: "m.room.name".into(),
        state_key: Some(String::new()),
        sender: "@alice:example.com".into(),
        origin_server_ts: 1000,
        content: json!({"name": "Alice's Room"}),
        auth_events: vec!["$create".into(), "$join".into(), "$pl".into()],
        prev_events: vec!["$create".into()],
        ..Default::default()
    };
    let bob_name = LeanEvent {
        event_id: "$bob_name".into(),
        event_type: "m.room.name".into(),
        state_key: Some(String::new()),
        sender: "@bob:example.com".into(),
        origin_server_ts: 1100,
        content: json!({"name": "Bob's Room"}),
        auth_events: vec!["$create".into()],
        prev_events: vec!["$create".into()],
        ..Default::default()
    };

    let mut event_context = HashMap::new();
    for event in [create, pl, alice_join, alice_name, bob_name] {
        event_context.insert(event.event_id.clone(), event);
    }

    let mut base_state = rezzy::PersistentOrdMap::new();
    for id in ["$create", "$pl", "$join"] {
        let event = &event_context[id];
        let state_key = event.state_key.as_ref().expect("state event");
        base_state.insert(
            (
                EventType::from(event.event_type.as_str()),
                state_key.clone(),
            ),
            event.event_id.clone(),
        );
    }

    let name_key = (EventType::from("m.room.name"), String::new());
    let mut alice_state = base_state.clone();
    alice_state.insert(name_key.clone(), "$name".into());
    let mut bob_state = base_state;
    bob_state.insert(name_key, "$bob_name".into());

    let resolved =
        rezzy::unstable::v2_1_1::resolve_v2_1_1(&[alice_state, bob_state], &event_context);
    assert!(resolved.contains_key(&(EventType::from("m.room.name"), String::new())));
}
