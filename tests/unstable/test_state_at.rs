//! Unstable-only state-at coverage moved out of the stable unit tests.

use crate::utils;
use rezzy::state::lthash::FromState;
use rezzy::LeanEvent;
use std::collections::HashMap;

fn event_map(jsonl: &str) -> HashMap<String, LeanEvent> {
    utils::parse_jsonl_events(jsonl)
        .into_iter()
        .map(|e| (e.event_id.clone(), e))
        .collect()
}

fn event_map_lines(lines: &[&str]) -> HashMap<String, LeanEvent> {
    event_map(&lines.join("\n"))
}

#[test]
fn test_resolve_merge_fast_path_hashed_mismatch() {
    use rezzy::state::at::{HashedState, LocalAuthCache};

    let creator = "@admin:example.com".to_string();

    let mut hs1 = HashedState::new();
    hs1.insert(
        (
            rezzy::basespec::event_types::EventType::from("m.room.create"),
            String::new(),
        ),
        "create_event".to_string(),
    );
    hs1.insert(
        (
            rezzy::basespec::event_types::EventType::from("m.room.member"),
            creator.clone(),
        ),
        "join_event_1".to_string(),
    );
    // Will be removed (rejected during resolution)
    hs1.insert(
        (
            rezzy::basespec::event_types::EventType::from("m.room.topic"),
            String::new(),
        ),
        "topic_event".to_string(),
    );

    let mut hs2 = HashedState::new();
    hs2.insert(
        (
            rezzy::basespec::event_types::EventType::from("m.room.create"),
            String::new(),
        ),
        "create_event".to_string(),
    );
    hs2.insert(
        (
            rezzy::basespec::event_types::EventType::from("m.room.member"),
            creator.clone(),
        ),
        "join_event_2".to_string(),
    );
    // Will be added (accepted during resolution)
    hs2.insert(
        (
            rezzy::basespec::event_types::EventType::from("m.room.name"),
            String::new(),
        ),
        "name_event".to_string(),
    );

    let events_map = event_map_lines(&[
        r#"{"event_id":"create_event","type":"m.room.create","state_key":"","sender":"@admin:example.com","depth":1,"content":{"room_version":"11"},"prev_events":[],"auth_events":[]}"#,
        r#"{"event_id":"join_event_1","type":"m.room.member","state_key":"@admin:example.com","sender":"@admin:example.com","depth":2,"content":{"membership":"join"},"prev_events":["create_event"],"auth_events":["create_event"],"origin_server_ts":1000}"#,
        r#"{"event_id":"join_event_2","type":"m.room.member","state_key":"@admin:example.com","sender":"@admin:example.com","depth":2,"content":{"membership":"join"},"prev_events":["create_event"],"auth_events":["create_event"],"origin_server_ts":2000}"#,
        r#"{"event_id":"name_event","type":"m.room.name","state_key":"","sender":"@admin:example.com","depth":3,"content":{"name":"Room Name"},"prev_events":["join_event_2"],"auth_events":["create_event","join_event_2"],"origin_server_ts":3000}"#,
        r#"{"event_id":"topic_event","type":"m.room.topic","state_key":"","sender":"@evil:example.com","depth":3,"content":{"topic":"Evil Topic"},"prev_events":["create_event"],"auth_events":["create_event"],"origin_server_ts":3000}"#,
    ]);

    let mut global_auth_cache = LocalAuthCache::new(rezzy::unstable::v2_1_1::VERSION);
    let prev_states = vec![hs1, hs2];

    let merged = rezzy::with_rules!(rezzy::unstable::v2_1_1::VERSION, r => rezzy::resolve_merge_fast_path_hashed_with(r,
        &prev_states,
        &events_map,
        &mut global_auth_cache,
        rezzy::unstable::v2_1_1::VERSION,
        &String::new(),
    )).expect("supported resolver version");

    // Verify member state: join_event_2 wins
    let val_member = merged.state.get(&(
        rezzy::basespec::event_types::EventType::from("m.room.member"),
        creator.clone(),
    ));
    assert_eq!(val_member, Some(&"join_event_2".to_string()));

    // Verify added key ("m.room.name") is present
    let val_name = merged.state.get(&(
        rezzy::basespec::event_types::EventType::from("m.room.name"),
        String::new(),
    ));
    assert_eq!(val_name, Some(&"name_event".to_string()));

    // Verify removed key ("m.room.topic") is NOT present (since it was rejected)
    let val_topic = merged.state.get(&(
        rezzy::basespec::event_types::EventType::from("m.room.topic"),
        String::new(),
    ));
    assert_eq!(val_topic, None);

    // Verify incremental LtHash correctness against fresh LtHash from resolved state
    let expected_hash = rezzy::incremental::LtHash::from_state(&merged.state);
    assert_eq!(merged.hash, expected_hash);
}
