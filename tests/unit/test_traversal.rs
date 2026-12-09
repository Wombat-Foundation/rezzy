#![allow(clippy::too_many_lines, clippy::type_complexity, clippy::similar_names)]
use crate::utils;
use crate::utils_extra;
use rezzy::basespec::event_types::EventType;
use rezzy::json;
use rezzy::{resolve_iterative_sort, LeanEvent, StateResVersion};
use std::collections::HashMap;

fn events_by_id(events: Vec<LeanEvent>) -> HashMap<String, LeanEvent> {
    events
        .into_iter()
        .map(|ev| (ev.event_id.clone(), ev))
        .collect()
}

fn resolve(
    unconflicted: &rezzy::PersistentOrdMap<(EventType, String), String>,
    conflicted: &HashMap<String, LeanEvent>,
    auth: &HashMap<String, LeanEvent>,
    version: StateResVersion,
) -> rezzy::PersistentOrdMap<(EventType, String), String> {
    rezzy::with_rules!(version, r => rezzy::resolve_iterative_sort_rules(r,rezzy::IterativeInputs::new(
        unconflicted,
        conflicted,
        auth,
        version,
        &mut HashMap::new(),
        &String::new(),
    )))
}

fn create_for(sender: &str) -> LeanEvent {
    LeanEvent {
        event_id: "$create".to_string(),
        event_type: "m.room.create".to_string(),
        state_key: Some(String::new()),
        sender: sender.to_string(),
        origin_server_ts: 100,
        ..Default::default()
    }
}

fn create_for_v12(sender: &str) -> LeanEvent {
    let mut create = create_for(sender);
    create.content = rezzy::json!({ "room_version": "12" });
    create
}

fn join_rules_for(
    event_id: &str,
    sender: &str,
    origin_server_ts: u64,
    auth_events: &[&str],
) -> LeanEvent {
    LeanEvent {
        event_id: event_id.to_string(),
        event_type: "m.room.join_rules".to_string(),
        state_key: Some(String::new()),
        sender: sender.to_string(),
        origin_server_ts,
        content: json!({ "join_rule": "public" }),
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
        event_id: event_id.to_string(),
        event_type: "m.room.member".to_string(),
        state_key: Some(state_key.to_string()),
        sender: sender.to_string(),
        origin_server_ts,
        content: json!({ "membership": membership }),
        auth_events: auth_events.iter().map(ToString::to_string).collect(),
        ..Default::default()
    }
}

/// The creator's own join. No room version treats a creator without a
/// membership event as joined, so creator-sent fixtures must include one.
fn creator_join(creator: &str) -> LeanEvent {
    member("$creator_join", creator, creator, 150, "join", &["$create"])
}

fn power_levels(
    event_id: &str,
    sender: &str,
    origin_server_ts: u64,
    content: rezzy::JsonValue,
    auth_events: &[&str],
) -> LeanEvent {
    LeanEvent {
        event_id: event_id.to_string(),
        event_type: "m.room.power_levels".to_string(),
        state_key: Some(String::new()),
        sender: sender.to_string(),
        origin_server_ts,
        content,
        auth_events: auth_events.iter().map(ToString::to_string).collect(),
        ..Default::default()
    }
}

fn pl_key() -> (EventType, String) {
    (EventType::from("m.room.power_levels"), String::new())
}

fn state_map_with_member(member_id: &str) -> rezzy::PersistentOrdMap<(EventType, String), String> {
    vec![
        (
            (EventType::from("m.room.create"), String::new()),
            "$create".to_string(),
        ),
        (
            (EventType::from("m.room.power_levels"), String::new()),
            "$pl".to_string(),
        ),
        (
            (EventType::from("m.room.join_rules"), String::new()),
            "$jr".to_string(),
        ),
        (
            (
                EventType::from("m.room.member"),
                "@charlie:example.com".to_string(),
            ),
            member_id.to_string(),
        ),
    ]
    .into_iter()
    .collect()
}

/// Drops every key a conflicted event names from `unconflicted`. Partitioning
/// real forks puts each key in exactly one of the two; a key in both is an
/// input no state maps produce, and the final step would restore its stale
/// unconflicted value over the resolved one.
fn without_conflicted_keys(
    mut unconflicted: rezzy::PersistentOrdMap<(EventType, String), String>,
    conflicted: &HashMap<String, LeanEvent>,
) -> rezzy::PersistentOrdMap<(EventType, String), String> {
    for ev in conflicted.values() {
        if let Some(sk) = &ev.state_key {
            unconflicted.remove(&(EventType::from(ev.event_type.as_str()), sk.clone()));
        }
    }
    unconflicted
}

fn unconflicted_from_auth(
    auth: &HashMap<String, LeanEvent>,
) -> rezzy::PersistentOrdMap<(EventType, String), String> {
    let mut unconflicted = rezzy::PersistentOrdMap::new();
    let mut sorted_auth: Vec<_> = auth.values().collect();
    sorted_auth.sort_by_key(|ev| ev.origin_server_ts);
    for ev in sorted_auth {
        if let Some(sk) = &ev.state_key {
            unconflicted.insert(
                (EventType::from(ev.event_type.as_str()), sk.clone()),
                ev.event_id.clone(),
            );
        }
    }
    unconflicted
}

fn run_auth_lookup_scenario(join_auth_includes_pl: bool, exp_v21: bool, exp_v211: bool) {
    let create_ev = create_for("@creator:example.com");

    let pl_ev = power_levels(
        "$pl",
        "@creator:example.com",
        200,
        json!({
            "users": { "@alice:example.com": 100 },
            "state_default": 50
        }),
        &["$create"],
    );

    let mut join_auth = vec!["$create".to_string()];
    if join_auth_includes_pl {
        join_auth.push("$pl".to_string());
    }

    let alice_join = LeanEvent {
        event_id: "$join".to_string(),
        event_type: "m.room.member".to_string(),
        state_key: Some("@alice:example.com".to_string()),
        sender: "@alice:example.com".to_string(),
        origin_server_ts: 300,
        content: json!({ "membership": "join" }),
        auth_events: join_auth,
        ..Default::default()
    };

    // The name event. It requires PL 50.
    // It lists the join in auth_events, but OMITS the PL event.
    let alice_name = LeanEvent {
        event_id: "$name".to_string(),
        event_type: "m.room.name".to_string(),
        state_key: Some(String::new()),
        sender: "@alice:example.com".to_string(),
        origin_server_ts: 400,
        content: json!({ "name": "Alice's Room" }),
        // OMIT the PL event directly. It's only 1-hop if we put it here, which we don't.
        auth_events: vec!["$create".to_string(), "$join".to_string()],
        ..Default::default()
    };

    let mut auth_context = HashMap::new();
    auth_context.insert(create_ev.event_id.clone(), create_ev);
    auth_context.insert(pl_ev.event_id.clone(), pl_ev);
    auth_context.insert(alice_join.event_id.clone(), alice_join);

    let mut conflicted_events = HashMap::new();
    conflicted_events.insert(alice_name.event_id.clone(), alice_name);

    // V2.1: Should FAIL to resolve the name change.
    // It doesn't see the PL event, so it uses default PL 0 for Alice.
    let resolved_v21 = resolve(
        &utils::build_unconflicted_state_test_helper(&auth_context),
        &conflicted_events,
        &auth_context,
        StateResVersion::V2_1,
    );
    let ok_v21 = resolved_v21.contains_key(&(
        rezzy::basespec::event_types::EventType::from("m.room.name"),
        String::new(),
    ));
    assert_eq!(
        ok_v21, exp_v21,
        "V2.1 success expectation mismatched: got {ok_v21}, expected {exp_v21}"
    );

    let resolved_v211 = resolve(
        &utils::build_unconflicted_state_test_helper(&auth_context),
        &conflicted_events,
        &auth_context,
        rezzy::unstable::v2_1_1::VERSION,
    );
    let ok_v211 = resolved_v211.contains_key(&(
        rezzy::basespec::event_types::EventType::from("m.room.name"),
        String::new(),
    ));
    assert_eq!(
        ok_v211, exp_v211,
        "V2.1.1 success expectation mismatched: got {ok_v211}, expected {exp_v211}"
    );
}

#[test]
fn test_v2_1_vs_v2_1_1_recursive_auth_lookup() {
    // Join event includes PL. PL is in the auth ancestry (depth 2).
    // V2.1 fails because it only checks 1-hop (depth 1).
    // V2.1.1 PASSES because it introduces BFS transitive context gathering.
    run_auth_lookup_scenario(true, false, true);
}

/// A banned user's message must be **hard-rejected** (never soft-failed) when
/// the ban is present in the resolved state before the message. This is *not*
/// the soft-failure mechanism (which is about an event passing auth against
/// its own local state-at-event but failing against the later resolved
/// state). Here the ban is genuinely in the state-before, so rejecting the
/// message is unconditional -- the sender's membership resolves to the ban.
///
/// Both V2.1 and V2.1.1 hard-reject here: the ban is a power event that
/// resolves before the non-power message in either version. The V2.1 vs
/// V2.1.1 distinction (transitive auth-context gathering for `power_levels` / `join_rules`)
/// is a separate mechanism, exercised by `run_auth_lookup_scenario`, not this
/// one.
#[test]
fn test_banned_sender_message_is_hard_rejected() {
    let create_ev = LeanEvent {
        event_id: "$create".to_string(),
        event_type: "m.room.create".to_string(),
        state_key: Some(String::new()),
        sender: "@admin:example.com".to_string(),
        origin_server_ts: 100,
        content: json!({ "room_version": "12.1", "creator": "@admin:example.com" }),
        ..Default::default()
    };
    let admin_join = member(
        "$admin_join",
        "@admin:example.com",
        "@admin:example.com",
        200,
        "join",
        &["$create"],
    );
    let pl_ev = power_levels(
        "$pl",
        "@admin:example.com",
        300,
        json!({ "users": { "@admin:example.com": 100, "@bob:example.com": 50 }, "ban": 50, "state_default": 50 }),
        &["$create", "$admin_join"],
    );
    // A public join rule, so bob's self-join is authorized. Without it the
    // default is `invite`, and bob (never invited) cannot validly join -- which
    // would make the hard-reject below trivially true for the wrong reason
    // (bob never a valid member), not because of the ban.
    let join_rules = join_rules_for(
        "$join_rules",
        "@admin:example.com",
        350,
        &["$create", "$admin_join", "$pl"],
    );
    let bob_join = member(
        "$bob_join",
        "@bob:example.com",
        "@bob:example.com",
        400,
        "join",
        &["$create", "$pl", "$join_rules"],
    );
    // The ban of bob. Bob's message does not cite this ban directly: the ban
    // is not reachable transitively from the message's own auth_events
    // ($create, $bob_join -> $create, $pl). It surfaces because the required
    // sender-membership key for the message's auth is supplemented from the
    // resolved state (MSC4297 in V2.1), where the ban wins over bob's join.
    let ban_bob = member(
        "$ban_bob",
        "@bob:example.com",
        "@admin:example.com",
        500,
        "ban",
        &["$create", "$admin_join", "$bob_join", "$pl"],
    );
    // Bob's message. It omits the ban from its own auth_events, so whether the
    // auth check sees bob as banned depends on the resolved state supplying the
    // required sender-membership key (which resolves to the ban).
    let bob_msg = LeanEvent {
        event_id: "$bob_msg".to_string(),
        event_type: "m.room.message".to_string(),
        state_key: Some(String::new()),
        sender: "@bob:example.com".to_string(),
        origin_server_ts: 600,
        content: json!({ "body": "hello" }),
        auth_events: vec![
            "$create".to_string(),
            "$bob_join".to_string(),
            "$pl".to_string(),
        ],
        ..Default::default()
    };

    let mut auth_context = HashMap::new();
    for ev in [
        &create_ev,
        &admin_join,
        &pl_ev,
        &join_rules,
        &bob_join,
        &ban_bob,
        &bob_msg,
    ] {
        auth_context.insert(ev.event_id.clone(), ev.clone());
    }

    // Control: with no ban, bob is a valid public-rule member and his message
    // must resolve. This proves the hard-reject below is caused by the ban,
    // not by an otherwise-invalid fixture.
    for version in [StateResVersion::V2_1, rezzy::unstable::v2_1_1::VERSION] {
        let mut control_conflicted = HashMap::new();
        control_conflicted.insert("$bob_join".to_string(), bob_join.clone());
        control_conflicted.insert("$bob_msg".to_string(), bob_msg.clone());
        let resolved = resolve(
            &utils::build_unconflicted_state_test_helper(&auth_context),
            &control_conflicted,
            &auth_context,
            version,
        );
        assert!(
            resolved.contains_key(&(
                rezzy::basespec::event_types::EventType::from("m.room.message"),
                String::new()
            )),
            "{version:?} control must accept bob's message when he is joined and not banned"
        );
    }

    let mut conflicted = HashMap::new();
    conflicted.insert("$ban_bob".to_string(), ban_bob);
    conflicted.insert("$bob_msg".to_string(), bob_msg.clone());

    for version in [StateResVersion::V2_1, rezzy::unstable::v2_1_1::VERSION] {
        let resolved = resolve(
            &utils::build_unconflicted_state_test_helper(&auth_context),
            &conflicted,
            &auth_context,
            version,
        );
        // The ban must win the member key...
        assert_eq!(
            resolved.get(&(
                rezzy::basespec::event_types::EventType::from("m.room.member"),
                "@bob:example.com".to_string()
            )),
            Some(&"$ban_bob".to_string()),
            "ban must be the resolved membership for {version:?}"
        );
        // ...and bob's message must be hard-rejected (absent from resolved).
        assert!(
            !resolved.contains_key(&(
                rezzy::basespec::event_types::EventType::from("m.room.message"),
                String::new()
            )),
            "{version:?} must hard-reject the banned sender's message (no soft-fail)"
        );
    }
}

#[test]
fn test_v2_1_1_xfail_disconnected_auth() {
    // Join event DOES NOT include PL. PL is disconnected from auth graph.
    // V2.1 fails.
    // V2.1.1 also fails, correctly expected.
    run_auth_lookup_scenario(false, false, false);
}

#[test]
fn test_v2_1_1_ancient_prev_event_allowed() {
    // SCENARIO: Alice sends a state event (m.room.name) where her client
    // sets `prev_events` to the VERY FIRST event in the room ($create),
    // effectively skipping the entire timeline graph.
    // This proves that State Resolution doesn't care about `prev_events`.

    let create_ev = create_for("@creator:example.com");

    let pl_ev = power_levels(
        "$pl",
        "@creator:example.com",
        200,
        rezzy::json!({
            "users": { "@alice:example.com": 100 },
            "state_default": 50
        }),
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

    let mut auth_context = HashMap::new();
    auth_context.insert(create_ev.event_id.clone(), create_ev.clone());
    auth_context.insert(pl_ev.event_id.clone(), pl_ev.clone());
    auth_context.insert(alice_join.event_id.clone(), alice_join.clone());

    // Alice changes the room name, but references the ancient $create event in prev_events.
    let alice_name = LeanEvent {
        event_id: "$name".to_string(),
        event_type: "m.room.name".to_string(),
        state_key: Some(String::new()),
        sender: "@alice:example.com".to_string(),
        origin_server_ts: 1000,
        content: rezzy::json!({ "name": "Alice's Room" }),
        auth_events: vec![
            "$create".to_string(),
            "$join".to_string(),
            "$pl".to_string(),
        ],
        prev_events: vec!["$create".to_string()], // <-- Ancient prev_event!
        ..Default::default()
    };

    let mut conflicted_events = HashMap::new();
    conflicted_events.insert(alice_name.event_id.clone(), alice_name);

    let resolved_v211 = resolve(
        &utils::build_unconflicted_state_test_helper(&auth_context),
        &conflicted_events,
        &auth_context,
        rezzy::unstable::v2_1_1::VERSION,
    );

    // State resolution still passes because the auth_events are valid.
    assert!(
        resolved_v211.contains_key(&(
            rezzy::basespec::event_types::EventType::from("m.room.name"),
            String::new()
        )),
        "V2.1.1 should allow the event even with an ancient prev_event"
    );
}

#[test]
fn test_kahn_tiebreak_power_level_overwrites_via_auth() {
    // This test explicitly proves how the tie-breaker works for Power Events.
    // High Power Levels pop FIRST in Kahn's sort. Wait, if they pop first, don't they lose to Last-Write-Wins?
    // No! Power Events are special. They set the authorization rules for the rest of the loop!
    // If Alice (PL 100) bans Bob, her event pops first and sets the ban in the state map.
    // When Bob's conflicting PL 0 join pops later, the state already contains the ban.
    // `iterative_auth_ok` evaluates Bob's join, sees he is banned, and completely rejects his event.
    // So Alice's ban stays.

    let create_ev = create_for("@alice:example.com");

    let pl_ev = power_levels(
        "$pl",
        "@alice:example.com",
        200,
        json!({
            "users": { "@alice:example.com": 100 },
            "events_default": 0,
            "state_default": 50
        }),
        &["$create", "$creator_join"],
    );

    // A public join rule, so Bob's self-join is authorized. Without it the
    // default is `invite`, and Bob (never invited) cannot validly join -- which
    // would make the ban-win assertion below trivially true for the wrong
    // reason (Bob never a valid member), not because of the power tie-break.
    let join_rules = join_rules_for(
        "$join_rules",
        "@alice:example.com",
        250,
        &["$create", "$pl", "$creator_join"],
    );

    // Alice (PL 100) bans Bob.
    let alice_ban = member(
        "$alice_ban",
        "@bob:example.com",
        "@alice:example.com",
        300,
        "ban",
        &["$create", "$pl", "$creator_join"],
    );

    // Bob (PL 0) attempts to join.
    // Exact same origin_server_ts as the ban to force a pure Power Level tie-break.
    let bob_join = member(
        "$bob_join",
        "@bob:example.com",
        "@bob:example.com",
        300,
        "join",
        &["$create", "$pl", "$join_rules"],
    );

    let alice_join = creator_join("@alice:example.com");

    let mut auth_context = HashMap::new();
    auth_context.insert(create_ev.event_id.clone(), create_ev);
    auth_context.insert(alice_join.event_id.clone(), alice_join);
    auth_context.insert(pl_ev.event_id.clone(), pl_ev);
    auth_context.insert(join_rules.event_id.clone(), join_rules);

    let mut conflicted_events = HashMap::new();
    conflicted_events.insert(alice_ban.event_id.clone(), alice_ban);
    conflicted_events.insert(bob_join.event_id.clone(), bob_join);

    let resolved = resolve(
        &utils::build_unconflicted_state_test_helper(&auth_context),
        &conflicted_events,
        &auth_context,
        rezzy::unstable::v2_1_1::VERSION,
    );

    // The resolved state should contain the ban, not the join
    let member_key = (
        rezzy::basespec::event_types::EventType::from("m.room.member"),
        "@bob:example.com".to_string(),
    );
    assert_eq!(
        &resolved[&member_key], "$alice_ban",
        "Alice's ban should win against Bob's concurrent join because her higher PL forces it to pop first, setting the auth rules."
    );
}

#[test]
fn test_kahn_tiebreak_mods_banning_each_other() {
    // Two moderators ban each other on concurrent forks. Both PL events come
    // from `@admin`, the creator, who never joined: no version treats a
    // creator without a membership event as joined, so both are rejected and
    // neither fork's PL reaches the state. V2.1 pulls those PL events into
    // the power pass (MSC4297 ancestry), so it used to accept them and let
    // `$pl_bob` hand Bob the win. Synapse's v2 and v2.1 resolvers both pick
    // Alice's ban here.
    let auth_evs = utils::parse_jsonl_events(
        r#"
        {"event_id": "$create",     "type": "m.room.create",       "state_key": "", "sender": "@admin:example.com", "origin_server_ts": 100}
        {"event_id": "$jr",         "type": "m.room.join_rules",   "state_key": "", "sender": "@admin:example.com", "origin_server_ts": 150, "content": {"join_rule": "public"}, "auth_events": ["$create"]}
        {"event_id": "$pl_alice",   "type": "m.room.power_levels", "state_key": "", "sender": "@admin:example.com", "origin_server_ts": 200, "content": {"users": {"@alice:example.com": 60, "@bob:example.com": 50}, "events_default": 0, "state_default": 50}, "auth_events": ["$create"]}
        {"event_id": "$pl_bob",     "type": "m.room.power_levels", "state_key": "", "sender": "@admin:example.com", "origin_server_ts": 200, "content": {"users": {"@alice:example.com": 50, "@bob:example.com": 60}, "events_default": 0, "state_default": 50}, "auth_events": ["$create"]}
        {"event_id": "$alice_join", "type": "m.room.member",       "state_key": "@alice:example.com", "sender": "@alice:example.com", "origin_server_ts": 250, "content": {"membership": "join"}, "auth_events": ["$create", "$jr"]}
        {"event_id": "$bob_join",   "type": "m.room.member",       "state_key": "@bob:example.com", "sender": "@bob:example.com", "origin_server_ts": 250, "content": {"membership": "join"}, "auth_events": ["$create", "$jr"]}
        "#,
    );
    let conflicted_evs = utils::parse_jsonl_events(
        r#"
        {"event_id": "$A_alice_ban", "type": "m.room.member", "state_key": "@bob:example.com", "sender": "@alice:example.com", "origin_server_ts": 300, "content": {"membership": "ban"}, "auth_events": ["$create", "$pl_alice", "$alice_join", "$bob_join"]}
        {"event_id": "$Z_bob_ban",   "type": "m.room.member", "state_key": "@alice:example.com", "sender": "@bob:example.com", "origin_server_ts": 300, "content": {"membership": "ban"}, "auth_events": ["$create", "$pl_bob", "$alice_join", "$bob_join"]}
        "#,
    );

    let auth_context = events_by_id(auth_evs);
    let mut conflicted_events = events_by_id(conflicted_evs);
    // The joins are also conflicted (join vs ban), but they are already parsed
    // above; reuse those events instead of duplicating the JSONL.
    for id in ["$alice_join", "$bob_join"] {
        conflicted_events.insert(id.to_string(), auth_context[id].clone());
    }

    let mut unconflicted = rezzy::PersistentOrdMap::new();
    unconflicted.insert(
        (
            rezzy::basespec::event_types::EventType::from("m.room.create"),
            String::new(),
        ),
        "$create".to_string(),
    );
    unconflicted.insert(
        (
            rezzy::basespec::event_types::EventType::from("m.room.join_rules"),
            String::new(),
        ),
        "$jr".to_string(),
    );
    unconflicted.insert(
        (
            rezzy::basespec::event_types::EventType::from("m.room.member"),
            "@alice:example.com".to_string(),
        ),
        "$alice_join".to_string(),
    );
    unconflicted.insert(
        (
            rezzy::basespec::event_types::EventType::from("m.room.member"),
            "@bob:example.com".to_string(),
        ),
        "$bob_join".to_string(),
    );

    let unconflicted = without_conflicted_keys(unconflicted, &conflicted_events);

    let bob_member_key = (
        rezzy::basespec::event_types::EventType::from("m.room.member"),
        "@bob:example.com".to_string(),
    );
    let alice_member_key = (
        rezzy::basespec::event_types::EventType::from("m.room.member"),
        "@alice:example.com".to_string(),
    );

    for version in [
        rezzy::StateResVersion::V2,
        rezzy::StateResVersion::V2_1,
        rezzy::unstable::v2_1_1::VERSION,
    ] {
        let resolved = resolve(&unconflicted, &conflicted_events, &auth_context, version);
        assert_eq!(
            &resolved[&bob_member_key], "$A_alice_ban",
            "{version:?}: Alice's ban wins"
        );
        assert_eq!(
            &resolved[&alice_member_key], "$alice_join",
            "{version:?}: Bob's ban is rejected"
        );
        assert_eq!(
            resolved.get(&pl_key()),
            None,
            "{version:?}: a PL from a creator who never joined is rejected"
        );
    }
}

#[test]
fn test_v2_1_1_cve_demotion_evasion() {
    let create_ev = create_for_v12("@alice:example.com");

    // Alice makes Eve an Admin (PL 100)
    let pl_promo = power_levels(
        "$pl_promo",
        "@alice:example.com",
        200,
        rezzy::json!({
            "users": { "@eve:evil.com": 100 },
            "state_default": 50
        }),
        &["$create", "$creator_join"],
    );

    // A public join rule, so Eve's self-join is authorized. Without it the
    // default is `invite`, and Eve (never invited) cannot validly join -- which
    // would make the demotion-rejection below trivially true for the wrong
    // reason (Eve never a valid member), not because of the demotion.
    let join_rules = join_rules_for(
        "$join_rules",
        "@alice:example.com",
        250,
        &["$create", "$creator_join", "$pl_promo"],
    );

    // Eve joins (auths against the PL where she is Admin)
    let eve_join = member(
        "$eve_join",
        "@eve:evil.com",
        "@eve:evil.com",
        300,
        "join",
        &["$create", "$pl_promo", "$join_rules"],
    );

    // Alice realizes Eve is evil, DEMOTES her to PL 0
    let pl_demote = power_levels(
        "$pl_demote",
        "@alice:example.com",
        400,
        rezzy::json!({
            "users": { "@eve:evil.com": 0 },
            "state_default": 50
        }),
        &["$create", "$creator_join", "$pl_promo"],
    );

    // THE ATTACK: Eve maliciously changes the room name.
    // She intentionally OMITS the demotion from her 1-hop auth_events,
    // trying to hide it.
    let eve_attack = LeanEvent {
        event_id: "$eve_attack".to_string(),
        event_type: "m.room.name".to_string(),
        state_key: Some(String::new()),
        sender: "@eve:evil.com".to_string(),
        origin_server_ts: 500,
        content: rezzy::json!({ "name": "Hacked by Eve" }),
        // OMITTED: "$pl_demote"
        auth_events: vec!["$create".to_string(), "$eve_join".to_string()],
        ..Default::default()
    };

    let auth_context = events_by_id(vec![
        create_ev,
        creator_join("@alice:example.com"),
        pl_promo.clone(),
        join_rules.clone(),
        eve_join.clone(),
        pl_demote.clone(),
    ]);

    let unconflicted = utils_extra::build_unconflicted_state_from_ids(
        &auth_context,
        &[
            "$create",
            "$creator_join",
            "$pl_promo",
            "$join_rules",
            "$eve_join",
        ],
    );

    let conflicted_events = events_by_id(vec![pl_demote, eve_attack.clone()]);

    let name_key = (
        rezzy::basespec::event_types::EventType::from("m.room.name"),
        String::new(),
    );

    // Control: with no demotion, Eve (a valid public-rule member at PL 100 from
    // the promo) CAN change the room name. This proves the rejection below is
    // caused by the demotion, not by Eve being an invalid member.
    let control_conflicted = events_by_id(vec![eve_attack]);
    let resolved_control = resolve(
        &unconflicted,
        &control_conflicted,
        &auth_context,
        rezzy::StateResVersion::V2_1,
    );
    assert!(
        resolved_control.contains_key(&name_key),
        "control: with Eve promoted (PL 100) and validly joined, the name change must resolve"
    );

    // --- V2.1 SECURELY BLOCKS THE ATTACK ---
    // V2.1 resolves PLs first (picking the demotion). When validating Eve's attack,
    // V2.1 overlays the consensus PL (demotion). Eve is PL 0. Name change requires 50. REJECTED.
    let resolved_v21 = resolve(
        &unconflicted,
        &conflicted_events,
        &auth_context,
        rezzy::StateResVersion::V2_1,
    );
    assert!(
        !resolved_v21.contains_key(&name_key),
        "V2.1 Rightly Rejected the attack because Eve was demoted."
    );

    // --- V2.1.1 DEFEATS THE ATTACK ---
    // V2.1.1 strictly enforces 1-hop security and supplements the demotion.
    // Therefore, Eve is caught and her attack is rightfully rejected!
    let resolved_v211 = resolve(
        &unconflicted,
        &conflicted_events,
        &auth_context,
        rezzy::unstable::v2_1_1::VERSION,
    );
    assert!(
        !resolved_v211.contains_key(&name_key),
        "SUCCESS: V2.1.1 successfully protected against Demotion Evasion!"
    );
}

/// Shared fixture: Alice bans Bob on Fork A while Bob concurrently changes a
/// state key on Fork B. A public join rule keeps Bob a validly-joined member,
/// so the rejection under test is attributable to the concurrent ban rather
/// than Bob never being a valid member.
fn bob_ban_concurrent_change_fixture(
    change_id: &str,
    change_type: &str,
    change_content: rezzy::JsonValue,
) -> (
    HashMap<String, LeanEvent>,
    rezzy::PersistentOrdMap<(EventType, String), String>,
    HashMap<String, LeanEvent>,
    LeanEvent,
) {
    let create_ev = create_for_v12("@alice:example.com");
    let pl_ev = power_levels(
        "$pl",
        "@alice:example.com",
        200,
        rezzy::json!({
            "users": { "@bob:example.com": 50 },
            "state_default": 50
        }),
        &["$create", "$creator_join"],
    );
    let join_rules = join_rules_for(
        "$join_rules",
        "@alice:example.com",
        250,
        &["$create", "$creator_join", "$pl"],
    );
    let bob_join = member(
        "$bob_join",
        "@bob:example.com",
        "@bob:example.com",
        300,
        "join",
        &["$create", "$pl", "$join_rules"],
    );
    let alice_bans_bob = member(
        "$alice_bans_bob",
        "@bob:example.com",
        "@alice:example.com",
        400,
        "ban",
        &["$create", "$creator_join", "$pl", "$bob_join"],
    );
    let change = LeanEvent {
        event_id: change_id.to_string(),
        event_type: change_type.to_string(),
        state_key: Some(String::new()),
        sender: "@bob:example.com".to_string(),
        origin_server_ts: 405,
        content: change_content,
        // Bob's local auth chain knows nothing of the ban on Fork A.
        auth_events: vec![
            "$create".to_string(),
            "$bob_join".to_string(),
            "$pl".to_string(),
        ],
        ..Default::default()
    };

    let auth_context = events_by_id(vec![
        create_ev,
        creator_join("@alice:example.com"),
        pl_ev,
        join_rules.clone(),
        bob_join.clone(),
    ]);
    let unconflicted = utils_extra::build_unconflicted_state_from_ids(
        &auth_context,
        &[
            "$create",
            "$creator_join",
            "$pl",
            "$join_rules",
            "$bob_join",
        ],
    );
    // Bob's membership is the conflict: join on one fork, ban on the other.
    let conflicted_events = events_by_id(vec![bob_join, alice_bans_bob, change.clone()]);
    let unconflicted = without_conflicted_keys(unconflicted, &conflicted_events);
    (auth_context, unconflicted, conflicted_events, change)
}

fn control_resolves(
    unconflicted: &rezzy::PersistentOrdMap<(EventType, String), String>,
    auth: &HashMap<String, LeanEvent>,
    change: LeanEvent,
) -> bool {
    let key = (
        EventType::from(change.event_type.as_str()),
        change.state_key.clone().unwrap_or_default(),
    );
    let control_conflicted = events_by_id(vec![change]);
    let resolved_control = resolve(
        unconflicted,
        &control_conflicted,
        auth,
        StateResVersion::V2_1,
    );
    resolved_control.contains_key(&key)
}

#[test]
fn test_v2_1_flaw_concurrent_ban_evasion() {
    // SCENARIO: The "Phantom State" Flaw in V2.1
    // If Alice bans Bob on Fork A, and Bob concurrently changes the room name on Fork B,
    // Bob's name change will NOT see the ban during resolution, because V2.1 isolated
    // memberships to the local auth chain. Bob's state event will be accepted
    // into the final resolved state despite him being banned!

    let (auth_context, unconflicted, conflicted_events, bob_name_change) =
        bob_ban_concurrent_change_fixture(
            "$bob_name_change",
            "m.room.name",
            rezzy::json!({ "name": "Bob Rules" }),
        );

    // Control: with no ban, Bob (a valid public-rule member at PL 50) CAN change
    // the room name. This proves the name rejection below is caused by the
    // concurrent ban, not by Bob being an invalid member.
    assert!(
        control_resolves(&unconflicted, &auth_context, bob_name_change),
        "control: with Bob validly joined and not banned, the name change must resolve"
    );

    // Run V2.1 Resolution (Stock)
    let resolved_v21 = resolve(
        &unconflicted,
        &conflicted_events,
        &auth_context,
        rezzy::StateResVersion::V2_1,
    );

    // The membership key is conflicted, so Alice's ban survives the final
    // unconflicted-state merge.
    assert_eq!(
        &resolved_v21[&(
            rezzy::basespec::event_types::EventType::from("m.room.member"),
            "@bob:example.com".to_string()
        )],
        "$alice_bans_bob",
        "Bob's conflicted membership key resolves to the ban"
    );

    // V2.1 now correctly REJECTS Bob's concurrent name change!
    assert!(
        !resolved_v21.contains_key(&(
            rezzy::basespec::event_types::EventType::from("m.room.name"),
            String::new()
        )),
        "V2.1 now correctly rejects Bob's name change because it evaluates his concurrent ban!"
    );

    // Run V2.1.1 Resolution (The V3 Fix)
    let resolved_v211 = resolve(
        &unconflicted,
        &conflicted_events,
        &auth_context,
        rezzy::unstable::v2_1_1::VERSION,
    );

    // V2.1.1 REJECTS Bob's concurrent name change!
    assert!(
        !resolved_v211.contains_key(&(rezzy::basespec::event_types::EventType::from("m.room.name"), String::new())),
        "V2.1.1 Fixed: Rightfully rejected Bob's name change because it supplemented the concurrent ban!"
    );
}

#[test]
fn test_v2_1_strictness_future_v2_2_should_pass() {
    let create_ev = create_for("@alice:example.com");

    // Join Rules: Public
    let join_rules = join_rules_for("$jr", "@alice:example.com", 200, &["$create"]);

    // Bob joins. He is allowed because the room is public.
    // BUT a client bug caused him to omit `$jr` from his auth_events!
    let bob_join = LeanEvent {
        event_id: "$bob_join".to_string(),
        event_type: "m.room.member".to_string(),
        state_key: Some("@bob:example.com".to_string()),
        sender: "@bob:example.com".to_string(),
        origin_server_ts: 300,
        content: rezzy::json!({ "membership": "join" }),
        // BUG: Missing "$jr"
        auth_events: vec!["$create".to_string()],
        ..Default::default()
    };

    let auth_context = events_by_id(vec![create_ev, join_rules]);

    let conflicted_events = events_by_id(vec![bob_join]);

    let resolved_v21 = resolve(
        &utils::build_unconflicted_state_test_helper(&auth_context),
        &conflicted_events,
        &auth_context,
        rezzy::StateResVersion::V2_1,
    );

    // V2.1 Rightfully Fails: It enforces the 1-hop strictness. Without "$jr" in the auth chain,
    // it defaults to Invite-Only and rejects the join.
    assert!(
        !resolved_v21.contains_key(&(
            rezzy::basespec::event_types::EventType::from("m.room.member"),
            "@bob:example.com".to_string()
        )),
        "V2.1 rightfully rejected the event because the 1-hop auth list was incomplete."
    );

    // A future State-DAGs algorithm (reserved as `rezzy::unstable::msc4242::VERSION`, MSC4242)
    // could theoretically pass this by validating the room state via
    // `prev_state_events` instead of relying on the fragile string array.
}

fn make_ghost_moderator_events() -> (
    HashMap<String, LeanEvent>,
    HashMap<String, LeanEvent>,
    rezzy::PersistentOrdMap<(rezzy::basespec::event_types::EventType, String), String>,
) {
    let auth_evs = utils::parse_jsonl_events(
        r#"
        {"event_id": "$create",          "type": "m.room.create",       "state_key": "", "sender": "@admin:example.com", "origin_server_ts": 100}
        {"event_id": "$creator_join",    "type": "m.room.member",       "state_key": "@admin:example.com", "sender": "@admin:example.com", "origin_server_ts": 150, "content": {"membership": "join"}, "auth_events": ["$create"]}
        {"event_id": "$pl",              "type": "m.room.power_levels", "state_key": "", "sender": "@admin:example.com", "origin_server_ts": 200, "content": {"users": {"@admin:example.com": 100}}, "auth_events": ["$create", "$creator_join"]}
        {"event_id": "$jr_pub",          "type": "m.room.join_rules",   "state_key": "", "sender": "@admin:example.com", "origin_server_ts": 300, "content": {"join_rule": "public"}, "auth_events": ["$create", "$creator_join", "$pl"]}
        {"event_id": "$charlie_join",    "type": "m.room.member",       "state_key": "@charlie:example.com", "sender": "@charlie:example.com", "origin_server_ts": 400, "content": {"membership": "join"}, "auth_events": ["$create", "$pl", "$jr_pub"]}
        "#,
    );
    let conflicted_evs = utils::parse_jsonl_events(
        r#"
        {"event_id": "$admin_lock",        "type": "m.room.join_rules",   "state_key": "", "sender": "@admin:example.com", "origin_server_ts": 500, "content": {"join_rule": "invite"}, "auth_events": ["$create", "$creator_join", "$pl"]}
        {"event_id": "$nexy_join",         "type": "m.room.member",       "state_key": "@nexy:example.com", "sender": "@nexy:example.com", "origin_server_ts": 450, "content": {"membership": "join"}, "auth_events": ["$create", "$pl", "$jr_pub"]}
        {"event_id": "$nexy_promo",        "type": "m.room.power_levels", "state_key": "", "sender": "@admin:example.com", "origin_server_ts": 460, "content": {"users": {"@admin:example.com": 100, "@nexy:example.com": 50}}, "auth_events": ["$create", "$creator_join", "$pl", "$nexy_join"]}
        {"event_id": "$nexy_bans_spammer", "type": "m.room.member",       "state_key": "@spammer:example.com", "sender": "@nexy:example.com", "origin_server_ts": 470, "content": {"membership": "ban"}, "auth_events": ["$create", "$nexy_promo", "$nexy_join"]}
        "#,
    );

    let auth_context = events_by_id(auth_evs);

    let conflicted_events = events_by_id(conflicted_evs);

    let unconflicted_state = utils_extra::build_unconflicted_state_from_ids(
        &auth_context,
        &["$create", "$creator_join", "$pl", "$jr_pub"],
    );
    let unconflicted_state = without_conflicted_keys(unconflicted_state, &conflicted_events);

    (auth_context, conflicted_events, unconflicted_state)
}

/// Covers the anomaly where ghost-moderator propagation changes membership resolution.
#[test]
fn test_v2_1_1_anomaly_06b_ghost_moderator() {
    // Anomaly 06b: Moderator Membership Evaporation / Ghost Moderator
    // A moderator (Nexy) joins and gets promoted on a public fork, then bans a spammer.
    // Concurrently, an Admin locks the room to "invite".
    // Phase 1 evaluates the lockdown and Nexy\'s promotion and ban first (because they are Power Events).
    // Phase 2 evaluates Nexy\'s join. Nexy\'s join is rejected due to the lockdown.
    // In unpatched v2.1, her promotion and ban survive, leaving a "Ghost Moderator".
    // Under V2.1.1 resolution the outcome is the same: Nexy's join is rejected
    // against the resolved (invite) join rules and her member key is absent,
    // while her ban of the spammer and her promotion still resolve. Only the
    // join evaporates; her promotion and ban are not transitively dropped.

    let (auth_context, conflicted_events, unconflicted_state) = make_ghost_moderator_events();

    // Run V2.1.1 (State Res v2.2)
    let resolved_v211 = resolve(
        &unconflicted_state,
        &conflicted_events,
        &auth_context,
        rezzy::unstable::v2_1_1::VERSION,
    );

    let nexy_member_key = (
        rezzy::basespec::event_types::EventType::from("m.room.member"),
        "@nexy:example.com".to_string(),
    );
    let spammer_member_key = (
        rezzy::basespec::event_types::EventType::from("m.room.member"),
        "@spammer:example.com".to_string(),
    );
    let pl_key = pl_key();

    // Per the spec, nexy's join is auth-checked against the resolved join_rules
    // (which resolves to invite); nexy is not invited, so her join is rejected
    // and her member key is absent. Her ban on the spammer and her promotion
    // (admin's power_levels) are separate power events that still resolve.
    assert_eq!(
        resolved_v211.get(&nexy_member_key).map(String::as_str),
        None
    );
    assert_eq!(
        resolved_v211.get(&spammer_member_key).map(String::as_str),
        Some("$nexy_bans_spammer")
    );
    assert_eq!(resolved_v211.get(&pl_key), Some(&"$nexy_promo".to_string()));
}

/// Covers the admin lockout anomaly fixture under V2.1.1 traversal.
#[test]
fn test_v2_1_1_anomaly_02_admin_lockout() {
    // Anomaly 02: Admin Lockout / Lockdown Evasion
    // Alice (Admin) locks the room to "invite-only".
    // Concurrently, Bob (Spammer) joins the room under the old "public" join rules.
    // Under stock v2.1, Bob's join is evaluated against Fork B's local public rules and accepted,
    // evading the lock.
    // Under V2.1.1, the concurrent lockdown dominates and drops Bob's join.

    let create_ev = create_for("@admin:example.com");

    let pl_ev = power_levels(
        "$pl",
        "@admin:example.com",
        200,
        rezzy::json!({
            "users": { "@admin:example.com": 100 },
        }),
        &["$create", "$creator_join"],
    );

    let jr_pub = join_rules_for(
        "$jr_pub",
        "@admin:example.com",
        300,
        &["$create", "$creator_join", "$pl"],
    );

    // FORK A: Admin locks the room to "invite"
    let admin_lock = LeanEvent {
        event_id: "$admin_lock".to_string(),
        event_type: "m.room.join_rules".to_string(),
        state_key: Some(String::new()),
        sender: "@admin:example.com".to_string(),
        origin_server_ts: 400,
        content: rezzy::json!({ "join_rule": "invite" }),
        auth_events: vec![
            "$create".to_string(),
            "$creator_join".to_string(),
            "$pl".to_string(),
        ],
        ..Default::default()
    };

    // FORK B: Spammer concurrently joins under public rules
    let spammer_join = member(
        "$spammer_join",
        "@spammer:example.com",
        "@spammer:example.com",
        450,
        "join",
        &["$create", "$pl", "$jr_pub"],
    );

    let auth_context = events_by_id(vec![
        create_ev,
        creator_join("@admin:example.com"),
        pl_ev,
        jr_pub,
    ]);

    let conflicted_events = events_by_id(vec![admin_lock, spammer_join]);

    let unconflicted_state = utils_extra::build_unconflicted_state_from_ids(
        &auth_context,
        &["$create", "$creator_join", "$pl", "$jr_pub"],
    );
    let unconflicted_state = without_conflicted_keys(unconflicted_state, &conflicted_events);

    // Run V2.1.1 Resolution
    let resolved_v211 = resolve(
        &unconflicted_state,
        &conflicted_events,
        &auth_context,
        rezzy::unstable::v2_1_1::VERSION,
    );

    let spammer_key = (
        rezzy::basespec::event_types::EventType::from("m.room.member"),
        "@spammer:example.com".to_string(),
    );

    // Per the spec, spammer's join is auth-checked against the resolved
    // join_rules (which resolves to invite); spammer is not invited, so the
    // join is rejected and spammer's member key is absent from the result.
    assert_eq!(resolved_v211.get(&spammer_key).map(String::as_str), None);
    assert_eq!(
        resolved_v211.get(&(
            rezzy::basespec::event_types::EventType::from("m.room.join_rules"),
            String::new()
        )),
        Some(&"$admin_lock".to_string())
    );
}

#[test]
fn test_v2_1_spec_compliant_step_4_supplementation() {
    // This test explicitly verifies that in the spec-compliant V2.1 implementation,
    // lookups in Step 4 of non-power events (like m.room.topic) successfully supplement
    // from the partially resolved state (S), which correctly blocks banned users from
    // sending state changes concurrently.

    let (auth_context, unconflicted, conflicted_events, bob_topic_change) =
        bob_ban_concurrent_change_fixture(
            "$bob_topic_change",
            "m.room.topic",
            rezzy::json!({ "topic": "Bob's Space" }),
        );

    // Control: with no ban, Bob (a valid public-rule member at PL 50) CAN change
    // the room topic. This proves the topic rejection below is caused by the
    // concurrent ban, not by Bob being an invalid member.
    assert!(
        control_resolves(&unconflicted, &auth_context, bob_topic_change),
        "control: with Bob validly joined and not banned, the topic change must resolve"
    );

    // Run V2.1 Resolution (Fixed & Spec-Compliant)
    let resolved_v21 = resolve(
        &unconflicted,
        &conflicted_events,
        &auth_context,
        rezzy::StateResVersion::V2_1,
    );

    // Bob's ban must be resolved first in Step 2.
    assert_eq!(
        &resolved_v21[&(
            rezzy::basespec::event_types::EventType::from("m.room.member"),
            "@bob:example.com".to_string()
        )],
        "$alice_bans_bob",
        "Bob's conflicted membership key resolves to the ban"
    );

    // Bob's topic change must be REJECTED in Step 4 because Step 4 correctly
    // supplements Bob's membership status (which is 'ban' in the partially resolved state S).
    assert!(
        !resolved_v21.contains_key(&(
            rezzy::basespec::event_types::EventType::from("m.room.topic"),
            String::new()
        )),
        "V2.1 must reject Bob's topic change because he is banned in the partially resolved state"
    );
}
#[test]
fn test_missing_auth_diff_mainline_distortion() {
    let mut events_map: HashMap<&'static str, LeanEvent<&'static str, rezzy::JsonValue>> =
        HashMap::new();

    let create_ev = LeanEvent {
        rejected: false,
        soft_fail: false,
        event_id: "CREATE",
        event_type: "m.room.create".to_string(),
        state_key: Some(String::new()),
        sender: "alice".to_string(),
        depth: 0,
        origin_server_ts: 0,
        power_level: 100,
        prev_events: vec![],
        auth_events: vec![],
        content: rezzy::JsonValue::Null,
        room_id: None,
    };
    events_map.insert("CREATE", create_ev);

    let pl0 = LeanEvent {
        rejected: false,
        soft_fail: false,
        event_id: "PL0",
        event_type: "m.room.power_levels".to_string(),
        state_key: Some(String::new()),
        sender: "alice".to_string(),
        depth: 1,
        origin_server_ts: 1,
        power_level: 100,
        prev_events: vec!["CREATE"],
        auth_events: vec!["CREATE"],
        content: rezzy::json!({ "users": { "alice": 100, "bob": 100 } }),
        room_id: None,
    };
    events_map.insert("PL0", pl0);

    let pl1 = LeanEvent {
        rejected: false,
        soft_fail: false,
        event_id: "PL1",
        event_type: "m.room.power_levels".to_string(),
        state_key: Some(String::new()),
        sender: "alice".to_string(),
        depth: 2,
        origin_server_ts: 2,
        power_level: 100,
        prev_events: vec!["PL0"],
        auth_events: vec!["PL0"],
        content: rezzy::json!({ "users": { "alice": 100, "bob": 100 } }),
        room_id: None,
    };
    events_map.insert("PL1", pl1);

    let sa1 = LeanEvent {
        rejected: false,
        soft_fail: false,
        event_id: "S_A1",
        event_type: "m.room.topic".to_string(),
        state_key: Some(String::new()),
        sender: "alice".to_string(),
        depth: 3,
        origin_server_ts: 3,
        power_level: 0,
        prev_events: vec!["PL1"],
        auth_events: vec!["PL1"],
        content: rezzy::JsonValue::Null,
        room_id: None,
    };
    events_map.insert("S_A1", sa1);

    let pl2 = LeanEvent {
        rejected: false,
        soft_fail: false,
        event_id: "PL2",
        event_type: "m.room.power_levels".to_string(),
        state_key: Some(String::new()),
        sender: "alice".to_string(),
        depth: 4,
        origin_server_ts: 4,
        power_level: 100,
        prev_events: vec!["S_A1"],
        auth_events: vec!["PL1"],
        content: rezzy::json!({ "users": { "alice": 100, "bob": 100 } }),
        room_id: None,
    };
    events_map.insert("PL2", pl2);

    let sb1 = LeanEvent {
        rejected: false,
        soft_fail: false,
        event_id: "S_B1",
        event_type: "m.room.topic".to_string(),
        state_key: Some(String::new()),
        sender: "alice".to_string(),
        depth: 2,
        origin_server_ts: 2,
        power_level: 0,
        prev_events: vec!["PL0"],
        auth_events: vec!["PL0"],
        content: rezzy::JsonValue::Null,
        room_id: None,
    };
    events_map.insert("S_B1", sb1);

    let pl_b = LeanEvent {
        rejected: false,
        soft_fail: false,
        event_id: "PL_B",
        event_type: "m.room.power_levels".to_string(),
        state_key: Some(String::new()),
        sender: "bob".to_string(),
        depth: 3,
        origin_server_ts: 3,
        power_level: 100,
        prev_events: vec!["S_B1"],
        auth_events: vec!["PL0"],
        content: rezzy::json!({ "users": { "alice": 100, "bob": 100 } }),
        room_id: None,
    };
    events_map.insert("PL_B", pl_b);

    // Both senders must be joined: a public join rule and a join for each,
    // cited by every event they send.
    let jr = LeanEvent {
        event_id: "JR",
        event_type: "m.room.join_rules".to_string(),
        state_key: Some(String::new()),
        sender: "alice".to_string(),
        content: rezzy::json!({ "join_rule": "public" }),
        auth_events: vec!["CREATE", "PL0", "JOIN_alice"],
        ..Default::default()
    };
    events_map.insert("JR", jr);
    for (id, user, auth) in [
        ("JOIN_alice", "alice", vec!["CREATE"]),
        ("JOIN_bob", "bob", vec!["CREATE", "PL0", "JR"]),
    ] {
        events_map.insert(
            id,
            LeanEvent {
                event_id: id,
                event_type: "m.room.member".to_string(),
                state_key: Some(user.to_string()),
                sender: user.to_string(),
                content: rezzy::json!({ "membership": "join" }),
                auth_events: auth,
                ..Default::default()
            },
        );
    }
    for id in ["PL0", "PL1", "S_A1", "PL2", "S_B1", "PL_B"] {
        let ev = events_map.get_mut(id).unwrap();
        let join = if ev.sender == "alice" {
            "JOIN_alice"
        } else {
            "JOIN_bob"
        };
        ev.auth_events.push(join);
    }

    // Call resolve_iterative_sort directly
    let mut unconflicted_state = rezzy::PersistentOrdMap::new();
    for (event_type, state_key, id) in [
        ("m.room.join_rules", "", "JR"),
        ("m.room.member", "alice", "JOIN_alice"),
        ("m.room.member", "bob", "JOIN_bob"),
    ] {
        unconflicted_state.insert(
            (
                rezzy::basespec::event_types::EventType::from(event_type),
                state_key.to_string(),
            ),
            id,
        );
    }
    unconflicted_state.insert(
        (
            rezzy::basespec::event_types::EventType::from("m.room.power_levels"),
            String::new(),
        ),
        "PL0",
    );

    unconflicted_state.insert(
        (
            rezzy::basespec::event_types::EventType::from("m.room.create"),
            String::new(),
        ),
        "CREATE",
    );
    let mut conflicted_buggy = HashMap::new();
    conflicted_buggy.insert("PL2", events_map["PL2"].clone());
    conflicted_buggy.insert("S_A1", events_map["S_A1"].clone());
    conflicted_buggy.insert("PL_B", events_map["PL_B"].clone());
    conflicted_buggy.insert("S_B1", events_map["S_B1"].clone());

    let (resolved_buggy, _) = rezzy::with_rules!(StateResVersion::V2, r => rezzy::resolve::resolve_iterative_sort_with_cache_and_deltas_rules(r,
        rezzy::IterativeInputs::new(
            &unconflicted_state,
            &conflicted_buggy,
            &events_map,
            StateResVersion::V2,
            &mut std::collections::HashMap::new(),
            &String::new(),
        ),
        rezzy::ResolveOptions::new(None, None),
    ));

    // Test the "correct auth diff" scenario (FIXED)
    let mut conflicted_fixed = HashMap::new();
    conflicted_fixed.insert("PL1", events_map["PL1"].clone()); // Added auth_difference!
    conflicted_fixed.insert("PL2", events_map["PL2"].clone());
    conflicted_fixed.insert("S_A1", events_map["S_A1"].clone());
    conflicted_fixed.insert("PL_B", events_map["PL_B"].clone());
    conflicted_fixed.insert("S_B1", events_map["S_B1"].clone());

    let (resolved_fixed, _) = rezzy::with_rules!(StateResVersion::V2, r => rezzy::resolve::resolve_iterative_sort_with_cache_and_deltas_rules(r,
        rezzy::IterativeInputs::new(
            &unconflicted_state,
            &conflicted_fixed,
            &events_map,
            StateResVersion::V2,
            &mut std::collections::HashMap::new(),
            &String::new(),
        ),
        rezzy::ResolveOptions::new(None, None),
    ));

    // Both scenarios resolve to the same winner because the mainline ordering is
    // dominated by PL0 (the unconflicted power-levels event).
    // Adding PL1 to the conflicted set doesn't change the mainline walk result.
    let topic_key = (
        rezzy::basespec::event_types::EventType::from("m.room.topic"),
        String::new(),
    );

    // Pin the concrete winner: S_A1 wins via mainline sort (higher depth/ts)
    assert_eq!(
        resolved_buggy.get(&topic_key),
        Some(&"S_A1"),
        "Resolved topic should be S_A1"
    );
    assert_eq!(
        resolved_buggy.get(&topic_key),
        resolved_fixed.get(&topic_key),
        "Buggy and fixed paths should agree when auth_diff doesn't alter mainline"
    );
}

/// Coverage: V2.1.1 power-phase ban supplementation (at.rs:130).
///
/// During V2.1.1 power phase, `OverlayState::get_event` filters member events
/// from resolved state — only returning bans and kicks (not joins/invites).
/// This test constructs a scenario where a conflicted PL event's sender has
/// `membership: "ban"` in the unconflicted resolved state. The auth check
/// for that PL event calls `state.get_event("m.room.member", sender)`,
/// triggering the ban supplementation return at line 130.
#[test]
fn test_v2_1_1_power_phase_ban_supplementation() {
    // Room creator sets up the room
    let create = LeanEvent {
        event_id: "$create".to_string(),
        event_type: "m.room.create".to_string(),
        state_key: Some(String::new()),
        sender: "@admin:x".to_string(),
        origin_server_ts: 100,
        content: json!({"room_version": "10", "creator": "@admin:x"}),
        ..Default::default()
    };
    let admin_join = member(
        "$admin_join",
        "@admin:x",
        "@admin:x",
        200,
        "join",
        &["$create"],
    );
    let pl = power_levels(
        "$pl",
        "@admin:x",
        300,
        json!({
            "users": { "@mallory:x": 50 },
            "state_default": 50
        }),
        &["$create", "$admin_join"],
    );
    // A public join rule, so Mallory's self-join is a genuinely valid membership
    // (the default `invite` rule would make her never-a-member). Her ban below is
    // what rejects her PL event, so this keeps the fixture valid without changing
    // the assertion -- no separate "control" is possible here, since Mallory also
    // lacks the power level to send PL events even if unbanned.
    let join_rules = join_rules_for(
        "$join_rules",
        "@admin:x",
        350,
        &["$create", "$admin_join", "$pl"],
    );
    let mallory_join = member(
        "$mallory_join",
        "@mallory:x",
        "@mallory:x",
        400,
        "join",
        &["$create", "$pl", "$join_rules"],
    );

    // Admin bans Mallory — this is unconflicted state
    let mallory_ban = member(
        "$mallory_ban",
        "@mallory:x",
        "@admin:x",
        500,
        "ban",
        &["$create", "$pl", "$admin_join", "$mallory_join"],
    );

    // Conflicted: Mallory somehow sends a PL event (will fail auth because banned,
    // but the OverlayState still returns the ban via line 130).
    let mallory_pl = power_levels(
        "$mallory_pl",
        "@mallory:x",
        600,
        json!({
            "users": { "@mallory:x": 100 }
        }),
        &["$create", "$mallory_join", "$pl"],
    );

    // Admin's competing PL event (should win)
    let admin_pl = power_levels(
        "$admin_pl",
        "@admin:x",
        700,
        json!({
            "state_default": 50
        }),
        &["$create", "$admin_join", "$pl"],
    );

    // Auth context: unconflicted events
    let mut auth_context: HashMap<String, LeanEvent> = HashMap::new();
    auth_context.insert("$create".to_string(), create.clone());
    auth_context.insert("$admin_join".to_string(), admin_join.clone());
    auth_context.insert("$pl".to_string(), pl.clone());
    auth_context.insert("$join_rules".to_string(), join_rules.clone());
    auth_context.insert("$mallory_join".to_string(), mallory_join.clone());
    auth_context.insert("$mallory_ban".to_string(), mallory_ban.clone());

    let unconflicted = utils_extra::build_unconflicted_state_from_ids(
        &auth_context,
        &[
            "$create",
            "$admin_join",
            "$pl",
            "$join_rules",
            "$mallory_ban",
        ],
    );

    // Conflicted: two competing PL events
    let mut conflicted: HashMap<String, LeanEvent> = HashMap::new();
    conflicted.insert("$mallory_pl".to_string(), mallory_pl);
    conflicted.insert("$admin_pl".to_string(), admin_pl);

    let resolved = resolve(
        &unconflicted,
        &conflicted,
        &auth_context,
        rezzy::unstable::v2_1_1::VERSION,
    );

    // Mallory's PL event must not win while she is banned. The auth-difference
    // predecessor may remain the final PL event under the full-set merge.
    let pl_key = pl_key();
    assert_ne!(
        resolved.get(&pl_key),
        Some(&"$mallory_pl".to_string()),
        "Mallory's PL must be rejected while she is banned"
    );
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

/// Coverage: V2.1.1 power-phase ban supplementation return (at.rs:134-135).
///
/// During V2.1.1's power phase, `OverlayState::get_event` only supplements
/// bans and kicks from the resolved state (not joins/invites). This test
/// creates a scenario where:
/// - The **unconflicted** resolved state contains a ban for `@mallory:x`
/// - A conflicted PL event from `@mallory:x` is auth-checked during power phase
/// - The auth checker queries `("m.room.member", "@mallory:x")` → the ban is
///   returned via the `is_ban_or_kick` branch → auth rejects the PL event
///
/// The PL from `@admin:x` must win because `@mallory:x` is banned.
#[test]
fn test_v2_1_1_ban_supplementation_return_path() {
    // Unconflicted auth context: room setup + mallory join + mallory ban
    let auth_evs = utils::parse_jsonl_events(
        r#"
        {"event_id": "$create",     "type": "m.room.create",       "state_key": "", "sender": "@admin:x", "origin_server_ts": 100, "content": {"room_version": "10"}}
        {"event_id": "$admin_join", "type": "m.room.member",       "state_key": "@admin:x", "sender": "@admin:x", "origin_server_ts": 200, "content": {"membership": "join"}, "auth_events": ["$create"]}
        {"event_id": "$pl",         "type": "m.room.power_levels", "state_key": "", "sender": "@admin:x", "origin_server_ts": 300, "content": {"users": {"@admin:x": 100, "@mallory:x": 50}, "state_default": 50}, "auth_events": ["$create", "$admin_join"]}
        {"event_id": "$jr",         "type": "m.room.join_rules",   "state_key": "", "sender": "@admin:x", "origin_server_ts": 350, "content": {"join_rule": "public"}, "auth_events": ["$create", "$pl", "$admin_join"]}
        {"event_id": "$mal_join",   "type": "m.room.member",       "state_key": "@mallory:x", "sender": "@mallory:x", "origin_server_ts": 400, "content": {"membership": "join"}, "auth_events": ["$create", "$pl", "$jr"]}
        {"event_id": "$mal_ban",    "type": "m.room.member",       "state_key": "@mallory:x", "sender": "@admin:x",   "origin_server_ts": 500, "content": {"membership": "ban"}, "auth_events": ["$create", "$pl", "$admin_join", "$mal_join"]}
    "#,
    );

    // Two conflicted PL events: one from banned @mallory:x, one from @admin:x
    // These are both PL events → power phase. When auth-checking $mal_pl,
    // the auth checker queries ("m.room.member", "@mallory:x") which should
    // return the ban via the V2.1.1 supplementation path.
    let conflicted_evs = utils::parse_jsonl_events(
        r#"
        {"event_id": "$mal_pl",   "type": "m.room.power_levels", "state_key": "", "sender": "@mallory:x", "origin_server_ts": 600, "content": {"users": {"@mallory:x": 100}}, "auth_events": ["$create", "$mal_join", "$pl"]}
        {"event_id": "$admin_pl", "type": "m.room.power_levels", "state_key": "", "sender": "@admin:x",   "origin_server_ts": 700, "content": {"users": {"@admin:x": 100}, "state_default": 50}, "auth_events": ["$create", "$admin_join", "$pl"]}
    "#,
    );

    let auth_context = events_by_id(auth_evs);

    let conflicted = events_by_id(conflicted_evs);

    // Build unconflicted state manually — must include the ban so that
    // the power-phase auth checker finds it via OverlayState::get_event.
    // Sort by origin_server_ts so the latest event per state key wins
    // (HashMap iteration order is non-deterministic).
    let unconflicted = without_conflicted_keys(unconflicted_from_auth(&auth_context), &conflicted);

    // Verify the ban is in the unconflicted state
    let mal_key = (
        rezzy::basespec::event_types::EventType::from("m.room.member"),
        "@mallory:x".to_string(),
    );
    assert_eq!(
        unconflicted.get(&mal_key),
        Some(&"$mal_ban".to_string()),
        "Precondition: ban must be in unconflicted state"
    );

    let resolved = resolve(
        &unconflicted,
        &conflicted,
        &auth_context,
        rezzy::unstable::v2_1_1::VERSION,
    );

    // Mallory's PL must be rejected (she's banned)
    // Admin's PL must win
    let pl_key = pl_key();
    assert_eq!(
        resolved.get(&pl_key),
        Some(&"$admin_pl".to_string()),
        "V2.1.1: Admin PL must win; Mallory's PL rejected because she's banned \
         (ban supplementation at at.rs:134-135)"
    );
}

fn progressively_banned_sender_scenario(
    version: StateResVersion,
) -> rezzy::PersistentOrdMap<(EventType, String), String> {
    let auth_evs = utils::parse_jsonl_events(
        r#"
        {"event_id": "$create",     "type": "m.room.create",       "state_key": "", "sender": "@admin:x", "origin_server_ts": 100, "content": {"room_version": "12"}}
        {"event_id": "$admin_join", "type": "m.room.member",       "state_key": "@admin:x", "sender": "@admin:x", "origin_server_ts": 200, "content": {"membership": "join"}, "auth_events": ["$create"]}
        {"event_id": "$pl_init",    "type": "m.room.power_levels", "state_key": "", "sender": "@admin:x", "origin_server_ts": 300, "content": {"users": {"@admin:x": 100, "@mallory:x": 100}, "state_default": 50}, "auth_events": ["$create", "$admin_join"]}
        {"event_id": "$jr",         "type": "m.room.join_rules",   "state_key": "", "sender": "@admin:x", "origin_server_ts": 350, "content": {"join_rule": "public"}, "auth_events": ["$create", "$pl_init", "$admin_join"]}
        {"event_id": "$mal_join",   "type": "m.room.member",       "state_key": "@mallory:x", "sender": "@mallory:x", "origin_server_ts": 400, "content": {"membership": "join"}, "auth_events": ["$create", "$pl_init", "$jr"]}
    "#,
    );

    let conflicted_evs = utils::parse_jsonl_events(
        r#"
        {"event_id": "$mal_ban",    "type": "m.room.member",       "state_key": "@mallory:x", "sender": "@admin:x",   "origin_server_ts": 500, "content": {"membership": "ban"}, "auth_events": ["$create", "$pl_init", "$admin_join", "$mal_join"]}
        {"event_id": "$admin_pl",   "type": "m.room.power_levels", "state_key": "", "sender": "@admin:x",   "origin_server_ts": 600, "content": {"users": {"@admin:x": 100, "@mallory:x": 100}, "state_default": 10}, "auth_events": ["$create", "$admin_join", "$pl_init"]}
        {"event_id": "$mal_pl",     "type": "m.room.power_levels", "state_key": "", "sender": "@mallory:x", "origin_server_ts": 700, "content": {"users": {"@admin:x": 100, "@mallory:x": 100}, "state_default": 20}, "auth_events": ["$create", "$mal_join", "$pl_init"]}
    "#,
    );

    let auth_context = events_by_id(auth_evs);
    let conflicted = events_by_id(conflicted_evs);
    let unconflicted = without_conflicted_keys(unconflicted_from_auth(&auth_context), &conflicted);
    resolve(&unconflicted, &conflicted, &auth_context, version)
}

/// Verification: a banned sender's power-level event is rejected against the
/// resolved ban during power-phase authorization.
///
/// Required membership lookups consult the resolved state first, so if a user
/// is banned during Step 2, subsequent power-level events from that user are
/// rejected against the progressive consensus state (where they are banned)
/// rather than their local `auth_events` (where they are still joined).
#[test]
fn test_v2_1_1_power_phase_membership_bypass_prevention() {
    let resolved = progressively_banned_sender_scenario(rezzy::unstable::v2_1_1::VERSION);

    let pl_key = pl_key();

    // Mallory's PL event must be rejected because she is progressively banned:
    // the resolved ban is what her membership resolves to, so she fails the
    // "sender must not be banned" rule. Admin's PL event must win.
    assert_eq!(
        resolved.get(&pl_key),
        Some(&"$admin_pl".to_string()),
        "V2.1.1: Mallory's PL event must be rejected against the resolved ban (since she is banned)."
    );
}

/// Pin stock V2.1 (MSC4297) behavior: reject a power-level event when the sender
/// is progressively banned.
///
/// This is the *intentional* spec-mandated behavior. The resolved progressive ban causes
/// `$mal_pl` to fail authorization during the power phase, so it must not win its key.
#[test]
fn test_v2_1_rejects_pl_from_progressively_banned_sender() {
    let resolved = progressively_banned_sender_scenario(StateResVersion::V2_1);

    let pl_key = pl_key();

    // Under V2.1 (MSC4297), required auth keys (incl. the sender's member event)
    // come from the resolved state. $mal_ban (ts 500) sorts before $mal_pl (ts
    // 700), so by the time $mal_pl is auth-checked Mallory is resolved as banned
    // and $mal_pl is rejected. The power-level key itself is conflicted, so
    // the authorized admin candidate remains in final state.
    assert_eq!(
        resolved.get(&pl_key),
        Some(&"$admin_pl".to_string()),
        "Stock V2.1 must reject Mallory's PL since she is progressively banned."
    );
}

#[test]
fn test_process_pulled_event_with_rejected_missing_state() {
    let auth_events = utils::parse_jsonl_events(
        r#"
        {"event_id": "$create", "type": "m.room.create", "state_key": "", "sender": "@creator:example.com", "origin_server_ts": 100}
        {"event_id": "$pl", "type": "m.room.power_levels", "state_key": "", "sender": "@creator:example.com", "origin_server_ts": 200, "content": {"users": {"@bob:example.com": 100, "@charlie:example.com": 0}}, "auth_events": ["$create"]}
        {"event_id": "$jr", "type": "m.room.join_rules", "state_key": "", "sender": "@creator:example.com", "origin_server_ts": 250, "content": {"join_rule": "public"}, "auth_events": ["$create", "$pl"]}
        {"event_id": "$join", "type": "m.room.member", "state_key": "@charlie:example.com", "sender": "@charlie:example.com", "origin_server_ts": 300, "content": {"membership": "join"}, "auth_events": ["$create", "$pl", "$jr"]}
        {"event_id": "$kick", "type": "m.room.member", "state_key": "@charlie:example.com", "sender": "@bob:example.com", "origin_server_ts": 400, "content": {"membership": "leave"}, "auth_events": ["$create", "$pl", "$join"], "__rejected": true}
        "#,
    );

    let auth_context = events_by_id(auth_events);

    let state_maps = vec![
        state_map_with_member("$join"),
        state_map_with_member("$kick"),
    ];

    let result = rezzy::with_rules!(rezzy::unstable::v2_1_1::VERSION, r => rezzy::resolve_state_maps_with(r,&state_maps, &auth_context, rezzy::unstable::v2_1_1::VERSION));

    let member_key = (
        rezzy::basespec::event_types::EventType::from("m.room.member"),
        "@charlie:example.com".to_string(),
    );
    assert_eq!(
        result.get(&member_key),
        Some(&"$join".to_string()),
        "Rejected event must not be admitted to state!"
    );
}

/// Regression test for the auth-diff clobbering bug: an auth-diff-supplied
/// power event (pulled into `conflicted_events` purely to validate an
/// unrelated *genuine* conflict) must never overwrite a state key that both
/// merge parents actually agree on.
///
/// DAG shape (all V2, room v11-style):
///
/// ```text
/// $create -> $admin_join -> $pl -> $jr_old("knock") -> $jr_new("public")
///                                        \                    |
///                                         \-------(auth)-------+--> $branch1 (member join)
///                                                              +--> $branch2 (power_levels change,
///                                                                    auth_events includes $jr_old)
///                                        $branch1, $branch2 --> $merge (member join)
/// ```
///
/// `$branch2`'s `power_levels` event references the *superseded* `$jr_old` in
/// its `auth_events` (a realistic shape: an event's auth chain can freeze an
/// older ancestor snapshot even after a causally-later event supersedes it).
/// That makes `$jr_old` part of `auth(conflicted) \ auth(unconflicted)` at
/// the `$merge` fork — real conflict is only on `m.room.power_levels`
/// (`$pl` vs `$branch2`'s change); `m.room.join_rules` is agreed by both
/// parents as `$jr_new`. `$jr_old` must never win.
fn auth_diff_context_event_scenario(version: StateResVersion) -> Option<String> {
    use rezzy::StateUpdate;

    let create = LeanEvent {
        event_id: "$create".to_string(),
        event_type: "m.room.create".to_string(),
        state_key: Some(String::new()),
        sender: "@admin:example.com".to_string(),
        depth: 0,
        content: json!({"room_version": "11"}),
        ..Default::default()
    };
    let admin_join = LeanEvent {
        event_id: "$admin_join".to_string(),
        event_type: "m.room.member".to_string(),
        state_key: Some("@admin:example.com".to_string()),
        sender: "@admin:example.com".to_string(),
        depth: 1,
        content: json!({"membership": "join"}),
        prev_events: vec!["$create".to_string()],
        auth_events: vec!["$create".to_string()],
        ..Default::default()
    };
    let pl = LeanEvent {
        event_id: "$pl".to_string(),
        event_type: "m.room.power_levels".to_string(),
        state_key: Some(String::new()),
        sender: "@admin:example.com".to_string(),
        depth: 2,
        content: json!({"users": {"@admin:example.com": 100}}),
        prev_events: vec!["$admin_join".to_string()],
        auth_events: vec!["$create".to_string(), "$admin_join".to_string()],
        ..Default::default()
    };
    let jr_old = LeanEvent {
        event_id: "$jr_old".to_string(),
        event_type: "m.room.join_rules".to_string(),
        state_key: Some(String::new()),
        sender: "@admin:example.com".to_string(),
        depth: 3,
        content: json!({"join_rule": "knock"}),
        prev_events: vec!["$pl".to_string()],
        auth_events: vec![
            "$create".to_string(),
            "$pl".to_string(),
            "$admin_join".to_string(),
        ],
        ..Default::default()
    };
    let jr_new = LeanEvent {
        event_id: "$jr_new".to_string(),
        event_type: "m.room.join_rules".to_string(),
        state_key: Some(String::new()),
        sender: "@admin:example.com".to_string(),
        depth: 4,
        content: json!({"join_rule": "public"}),
        prev_events: vec!["$jr_old".to_string()],
        // Deliberately does NOT auth against $jr_old — a plain JR change
        // authed purely by create+pl+membership, same as real DAGs.
        auth_events: vec![
            "$create".to_string(),
            "$pl".to_string(),
            "$admin_join".to_string(),
        ],
        ..Default::default()
    };
    let branch1 = LeanEvent {
        event_id: "$branch1".to_string(),
        event_type: "m.room.member".to_string(),
        state_key: Some("@bob:example.com".to_string()),
        sender: "@bob:example.com".to_string(),
        depth: 5,
        content: json!({"membership": "join"}),
        prev_events: vec!["$jr_new".to_string()],
        auth_events: vec![
            "$create".to_string(),
            "$pl".to_string(),
            "$jr_new".to_string(),
        ],
        ..Default::default()
    };
    let branch2 = LeanEvent {
        event_id: "$branch2".to_string(),
        event_type: "m.room.power_levels".to_string(),
        state_key: Some(String::new()),
        sender: "@admin:example.com".to_string(),
        depth: 5,
        content: json!({"users": {"@admin:example.com": 100, "@someone:example.com": 50}}),
        prev_events: vec!["$jr_new".to_string()],
        // References the superseded $jr_old, pulling it into the auth diff
        // for this genuine power_levels conflict.
        auth_events: vec![
            "$create".to_string(),
            "$pl".to_string(),
            "$admin_join".to_string(),
            "$jr_old".to_string(),
        ],
        ..Default::default()
    };
    let merge = LeanEvent {
        event_id: "$merge".to_string(),
        event_type: "m.room.member".to_string(),
        state_key: Some("@carol:example.com".to_string()),
        sender: "@carol:example.com".to_string(),
        depth: 6,
        content: json!({"membership": "join"}),
        prev_events: vec!["$branch1".to_string(), "$branch2".to_string()],
        auth_events: vec![
            "$create".to_string(),
            "$pl".to_string(),
            "$jr_new".to_string(),
        ],
        ..Default::default()
    };

    let mut events: HashMap<String, LeanEvent> = HashMap::new();
    for ev in [
        create, admin_join, pl, jr_old, jr_new, branch1, branch2, merge,
    ] {
        events.insert(ev.event_id.clone(), ev);
    }

    let mut final_state: Option<HashMap<(String, String), String>> = None;
    let completed = rezzy::with_rules!(version, r => rezzy::StreamingInputs::with_rules(
        r,
        &["$merge"],
        &events,
        version,
        &String::new(),
    )
    .try_compute_optimized(|id, update| -> Result<(), std::convert::Infallible> {
        if id != "$merge" {
            return Ok(());
        }
        if let StateUpdate::New { state, .. } = update {
            final_state = Some(
                state
                    .iter()
                    .map(|(k, v)| ((k.0.as_str().to_string(), k.1.clone()), v.clone()))
                    .collect(),
            );
        }
        Ok(())
    })
    .is_ok());
    assert!(completed, "StreamingInputs traversal detected a cycle");

    let final_state = final_state.expect("$merge must resolve to a New state update");
    let jr_key = ("m.room.join_rules".to_string(), String::new());
    final_state.get(&jr_key).cloned()
}

/// Runs the auth-diff clobbering scenario across every resolution version.
/// All five must resolve `m.room.join_rules` to `$jr_new` (agreed by both
/// merge parents) rather than the auth-diff-context-only `$jr_old`:
///
/// - V1/V2: fixed by making the power/non-power phases only allowed to
///   write `resolved` for keys in the genuinely-conflicted-key set (computed
///   from the real per-key state-map diff, *before* the `auth(C) \ auth(U)`
///   supplement pulls in extra auth-chain-context events).
/// - V2.1+: same fix. These versions start `resolved` empty and deliberately
///   let the conflicted-phase win over unconflicted state for *genuinely*
///   conflicted keys (that's what makes MSC4297 ban/kick supplementation
///   work — see the `test_v2_1_1_*_supplementation` tests and
///   `test_v2_1_rejects_pl_from_progressively_banned_sender` above), but the new
///   genuinely-conflicted-key gate means an auth-diff-context event's own
///   key is never inserted into `resolved` at all when nothing actually
///   conflicts on it — so it's left for `merge_unconflicted_power_events`/
///   the final merge to supply from `unconflicted_state` instead.
#[test]
fn test_auth_diff_context_event_does_not_clobber_agreed_key() {
    for version in [
        StateResVersion::V1,
        StateResVersion::V2,
        StateResVersion::V2_1,
        rezzy::unstable::v2_1_1::VERSION,
        rezzy::unstable::msc4242::VERSION,
    ] {
        assert_eq!(
            auth_diff_context_event_scenario(version),
            Some("$jr_new".to_string()),
            "{version:?}: m.room.join_rules must stay '$jr_new' (agreed by both \
             merge parents); it must not be clobbered by '$jr_old', which only \
             appears in conflicted_events as auth context for the genuine \
             power_levels conflict."
        );
    }
}
