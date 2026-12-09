#![allow(clippy::too_many_lines)]
use crate::utils;
use rezzy::basespec::event_types::EventType;
use rezzy::{LeanEvent, StateResVersion};
use std::collections::HashMap;

fn events_by_id(events: Vec<LeanEvent>) -> HashMap<String, LeanEvent> {
    events
        .into_iter()
        .map(|ev| (ev.event_id.clone(), ev))
        .collect()
}

fn pl_key() -> (EventType, String) {
    (EventType::RoomPowerLevels, String::new())
}

fn resolve(
    unconflicted: &rezzy::PersistentOrdMap<(EventType, String), String>,
    conflicted: &HashMap<String, LeanEvent>,
    auth: &HashMap<String, LeanEvent>,
    version: StateResVersion,
) -> rezzy::PersistentOrdMap<(EventType, String), String> {
    rezzy::with_rules!(version, r => rezzy::resolve_iterative_sort_rules(r, rezzy::IterativeInputs::new(
        unconflicted,
        conflicted,
        auth,
        version,
        &mut HashMap::new(),
        &String::new(),
    ))).expect("supported resolver version")
}

/// V2.2 power-event ordering uses power level, then `origin_server_ts`, then
/// `event_id` (the redundant `auth_chain_distance` tie-break was removed). This
/// constructs two competing topic events with equal power level (0) and equal
/// `origin_server_ts`, forcing the final `event_id` lexicographic tie-break:
/// `$topic_a` sorts first and `$topic_b` (larger id) wins via last-write-wins.
#[test]
fn test_v2_2_event_id_tiebreak() {
    let auth_evs = utils::parse_jsonl_events(
        r#"
        {"event_id": "$create",     "type": "m.room.create",       "state_key": "", "sender": "@admin:x", "origin_server_ts": 100, "content": {"room_version": "org.matrix.msc4242.12", "creator": "@admin:x"}}
        {"event_id": "$admin_join", "type": "m.room.member",       "state_key": "@admin:x", "sender": "@admin:x", "origin_server_ts": 200, "content": {"membership": "join"}, "auth_events": ["$create"]}
        {"event_id": "$pl",         "type": "m.room.power_levels", "state_key": "", "sender": "@admin:x", "origin_server_ts": 300, "content": {"users": {"@admin:x": 100, "@bob:x": 50}, "state_default": 50}, "auth_events": ["$create", "$admin_join"]}
        {"event_id": "$bob_join",   "type": "m.room.member",       "state_key": "@bob:x", "sender": "@bob:x", "origin_server_ts": 400, "content": {"membership": "join"}, "auth_events": ["$create", "$pl"]}
        {"event_id": "$jr",         "type": "m.room.join_rules",   "state_key": "", "sender": "@admin:x", "origin_server_ts": 450, "content": {"join_rule": "public"}, "auth_events": ["$create", "$pl", "$admin_join"]}
    "#,
    );

    let conflicted_evs = utils::parse_jsonl_events(
        r#"
        {"event_id": "$topic_a", "type": "m.room.topic", "state_key": "", "sender": "@admin:x", "origin_server_ts": 500, "content": {"topic": "Admin's topic"}, "auth_events": ["$create", "$pl", "$admin_join", "$jr"]}
        {"event_id": "$topic_b", "type": "m.room.topic", "state_key": "", "sender": "@bob:x",   "origin_server_ts": 500, "content": {"topic": "Bob's topic"},   "auth_events": ["$create", "$pl", "$bob_join"]}
    "#,
    );

    let auth_context = events_by_id(auth_evs);

    let conflicted = events_by_id(conflicted_evs);

    let unconflicted = utils::build_unconflicted_state_test_helper(&auth_context);

    // Resolve with V2.2
    let resolved = resolve(
        &unconflicted,
        &conflicted,
        &auth_context,
        rezzy::unstable::msc4242::VERSION,
    );

    // $topic_b wins: both events have equal PL (0), empty mainline (position 0),
    // equal origin_server_ts (500). Tiebreak: $topic_a < $topic_b lexicographically,
    // so $topic_a sorts first -> $topic_b is applied last -> last-write-wins.
    let topic_key = (
        rezzy::basespec::event_types::EventType::from("m.room.topic"),
        String::new(),
    );
    assert_eq!(
        resolved.get(&topic_key),
        Some(&"$topic_b".to_string()),
        "V2.2: $topic_b must win via lexicographic event_id tiebreak (last-write-wins)"
    );
}

/// Rule 10.4 (V12): PL event with creator in `users` map is rejected during
/// state resolution. A competing PL without the creator wins.
#[test]
fn test_v2_1_1_creator_in_users_map_rejected() {
    let auth_evs = utils::parse_jsonl_events(
        r#"
{"event_id": "$create",     "type": "m.room.create",       "state_key": "", "sender": "@admin:x", "origin_server_ts": 100, "content": {"room_version": "12", "creator": "@admin:x"}}
{"event_id": "$admin_join", "type": "m.room.member",       "state_key": "@admin:x", "sender": "@admin:x", "origin_server_ts": 200, "content": {"membership": "join"}, "auth_events": ["$create"]}
{"event_id": "$pl",         "type": "m.room.power_levels", "state_key": "", "sender": "@admin:x", "origin_server_ts": 300, "content": {"state_default": 50}, "auth_events": ["$create", "$admin_join"]}
"#,
    );
    // Fork A: creator in users (forbidden in V12) vs Fork B: valid
    let conflicted_evs = utils::parse_jsonl_events(
        r#"
{"event_id": "$pl_bad",  "type": "m.room.power_levels", "state_key": "", "sender": "@admin:x", "origin_server_ts": 400, "content": {"users": {"@admin:x": 100}, "state_default": 50}, "auth_events": ["$create", "$admin_join", "$pl"]}
{"event_id": "$pl_good", "type": "m.room.power_levels", "state_key": "", "sender": "@admin:x", "origin_server_ts": 500, "content": {"state_default": 50}, "auth_events": ["$create", "$admin_join", "$pl"]}
"#,
    );

    let auth_context = events_by_id(auth_evs);
    let conflicted = events_by_id(conflicted_evs);

    let unconflicted = utils::build_unconflicted_state_test_helper(&auth_context);
    let resolved = resolve(
        &unconflicted,
        &conflicted,
        &auth_context,
        rezzy::unstable::v2_1_1::VERSION,
    );

    let pl_key = pl_key();
    assert_eq!(
        resolved.get(&pl_key),
        Some(&"$pl_good".to_string()),
        "V12 Rule 10.4: PL with creator in users must be rejected; valid PL wins"
    );
}
