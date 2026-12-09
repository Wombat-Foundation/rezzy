use crate::utils;
use rezzy::unstable::v2_1_1::cdo::filter::apply_cdo_filter;
use rezzy::*;
use std::collections::HashMap;

/// Shared first two JSONL events of the CDO apply-filter fixtures.
const CDO_CREATE_ALICE_JOIN_JSONL: &str = r#"
{"event_id":"$create","type":"m.room.create","state_key":"","sender":"@alice:a","depth":0,"origin_server_ts":1000,"content":{"creator":"@alice:a","room_version":"12"},"prev_events":[],"auth_events":[]}
{"event_id":"$alice_join","type":"m.room.member","state_key":"@alice:a","sender":"@alice:a","depth":1,"origin_server_ts":1001,"content":{"membership":"join"},"prev_events":["$create"],"auth_events":["$create"]}
"#;

/// Shared `$pl_init` + `$bob_join` JSONL lines of the demotion fixtures.
const CDO_PL_INIT_BOB_JOIN_JSONL: &str = r#"
{"event_id":"$pl_init","type":"m.room.power_levels","state_key":"","sender":"@alice:a","depth":2,"origin_server_ts":1002,"content":{"users":{"@alice:a":100},"ban":50,"kick":50},"prev_events":["$alice_join"],"auth_events":["$create","$alice_join"]}
{"event_id":"$bob_join","type":"m.room.member","state_key":"@bob:b","sender":"@bob:b","depth":3,"origin_server_ts":1003,"content":{"membership":"join"},"prev_events":["$pl_init"],"auth_events":["$create","$alice_join","$pl_init"]}
"#;

fn clone_events_map(events: &[LeanEvent]) -> HashMap<String, LeanEvent> {
    events
        .iter()
        .map(|e| (e.event_id.clone(), e.clone()))
        .collect()
}

fn alice_ban_bob() -> LeanEvent {
    LeanEvent {
        event_id: "$alice_ban_bob".into(),
        event_type: "m.room.member".into(),
        state_key: Some("@bob:example.com".into()),
        sender: "@alice:example.com".into(),
        power_level: 100,
        origin_server_ts: 1000,
        content: rezzy::json!({ "membership": "ban" }),
        ..Default::default()
    }
}

#[test]
fn test_cdo_causal_domination_filter() {
    use rezzy::json;

    let (mut conflicted, mut auth, _root) = cdo_maps_with_root(1000);

    let alice_join: LeanEvent = LeanEvent {
        event_id: "$alice_join".into(),
        event_type: "m.room.member".into(),
        state_key: Some("@alice:example.com".into()),
        sender: "@alice:example.com".into(),
        origin_server_ts: 1100,
        prev_events: vec!["$root".into()],
        auth_events: vec!["$root".into()],
        ..Default::default()
    };
    auth.insert(alice_join.event_id.clone(), alice_join.clone());

    let bob_join: LeanEvent = LeanEvent {
        event_id: "$bob_join".into(),
        event_type: "m.room.member".into(),
        state_key: Some("@bob:example.com".into()),
        sender: "@bob:example.com".into(),
        origin_server_ts: 1200,
        prev_events: vec!["$alice_join".into()],
        auth_events: vec!["$root".into(), "$alice_join".into()],
        ..Default::default()
    };
    auth.insert(bob_join.event_id.clone(), bob_join.clone());

    // Concurrent events (conflicted)
    let alice_bans_bob: LeanEvent = LeanEvent {
        event_id: "$alice_bans_bob".into(),
        event_type: "m.room.member".into(),
        state_key: Some("@bob:example.com".into()),
        sender: "@alice:example.com".into(),
        origin_server_ts: 1300,
        prev_events: vec!["$bob_join".into()],
        auth_events: vec!["$root".into(), "$alice_join".into(), "$bob_join".into()],
        content: json!({ "membership": "ban" }),
        ..Default::default()
    };
    conflicted.insert(alice_bans_bob.event_id.clone(), alice_bans_bob.clone());

    let bob_name_change: LeanEvent = LeanEvent {
        event_id: "$bob_name_change".into(),
        event_type: "m.room.name".into(),
        state_key: Some(String::new()),
        sender: "@bob:example.com".into(),
        origin_server_ts: 1350,
        prev_events: vec!["$bob_join".into()],
        auth_events: vec!["$root".into(), "$alice_join".into(), "$bob_join".into()],
        content: json!({ "name": "Bob's Malicious Name" }),
        ..Default::default()
    };
    conflicted.insert(bob_name_change.event_id.clone(), bob_name_change.clone());

    // In rezzy::unstable::msc4242::VERSION, Bob's name change is causally dominated by Alice's ban and filtered out.
    let filtered = apply_cdo_filter(&conflicted, &auth);

    assert!(filtered.contains_key("$alice_bans_bob"));
    assert!(!filtered.contains_key("$bob_name_change"));
}

// Coverage: build_adjacency_structures multi-hop transitive closure
// (unstable/cdo/filter.rs:212, 215). A conflicted event whose auth chain extends >=2 hops
// into auth_context forces the `while let Some(aid) = queue.pop_front()`
// loop to iterate and push grandparents. The chain also gives $P3 in-degree
// 0, exercising the Kahn source promotion (unstable/cdo/filter.rs:244, 268).
#[test]
fn test_cdo_multihop_auth_chain_closure() {
    use rezzy::json;

    let mut conflicted: HashMap<String, LeanEvent> = HashMap::new();
    let mut auth: HashMap<String, LeanEvent> = HashMap::new();

    let make_pl = |id: &str, parents: Vec<String>| LeanEvent {
        event_id: id.into(),
        event_type: "m.room.power_levels".into(),
        state_key: Some(String::new()),
        sender: "@alice:example.com".into(),
        prev_events: parents.clone(),
        auth_events: parents,
        content: json!({ "users": { "@alice:example.com": 100 } }),
        ..Default::default()
    };

    let p3 = make_pl("$P3", vec![]);
    let p2 = make_pl("$P2", vec!["$P3".into()]);
    let p1 = make_pl("$P1", vec!["$P2".into()]);
    auth.insert(p3.event_id.clone(), p3);
    auth.insert(p2.event_id.clone(), p2);
    auth.insert(p1.event_id.clone(), p1);

    let join: LeanEvent = LeanEvent {
        event_id: "$join".into(),
        event_type: "m.room.member".into(),
        state_key: Some("@bob:example.com".into()),
        sender: "@bob:example.com".into(),
        prev_events: vec!["$P1".into()],
        auth_events: vec!["$P1".into()],
        content: json!({ "membership": "join" }),
        ..Default::default()
    };
    conflicted.insert(join.event_id.clone(), join);

    // No admin action among the conflicted set, so nothing is dropped; the
    // deep chain is still pulled in via the multi-hop closure and the
    // topological sort completes without a leftover cycle fallback.
    let safe = apply_cdo_filter(&conflicted, &auth);
    assert_eq!(safe.len(), 1, "only the join survives: {:?}", safe.keys());
    assert!(safe.contains_key("$join"));
}

// Coverage: sort_cdo_events / build_adjacency_structures defensive cycle
// fallback (unstable/cdo/filter.rs:277-285). A genuine prev/auth cycle leaves some ids never
// reaching in-degree 0; the leftover branch must append them in sorted
// order rather than dropping them from the sweep.
#[test]
fn test_cdo_cycle_leftover_fallback() {
    use rezzy::json;

    let mut conflicted: HashMap<String, LeanEvent> = HashMap::new();
    let auth: HashMap<String, LeanEvent> = HashMap::new();

    let a: LeanEvent = LeanEvent {
        event_id: "$A".into(),
        event_type: "m.room.member".into(),
        state_key: Some("@bob:example.com".into()),
        sender: "@bob:example.com".into(),
        prev_events: vec!["$B".into()],
        auth_events: vec!["$B".into()],
        content: json!({ "membership": "join" }),
        ..Default::default()
    };
    let b: LeanEvent = LeanEvent {
        event_id: "$B".into(),
        event_type: "m.room.member".into(),
        state_key: Some("@carol:example.com".into()),
        sender: "@carol:example.com".into(),
        prev_events: vec!["$A".into()],
        auth_events: vec!["$A".into()],
        content: json!({ "membership": "join" }),
        ..Default::default()
    };
    conflicted.insert(a.event_id.clone(), a);
    conflicted.insert(b.event_id.clone(), b);

    // Mutual cycle: neither $A nor $B ever reaches in-degree 0, so the
    // topological sort falls through to the deterministic leftover append.
    // No admin action, so both events survive the filter without a panic.
    let safe = apply_cdo_filter(&conflicted, &auth);
    assert_eq!(safe.len(), 2, "both events must survive: {:?}", safe.keys());
    assert!(safe.contains_key("$A"));
    assert!(safe.contains_key("$B"));
}

// Regression for the cycle-leftover domination fix: an event that only
// exists because Kahn's algorithm hit a cycle (an `unordered_id`) must
// not be dropped as a domination target, because its array position is
// not a real topological order. Here an admin ban dominates a cyclic
// event by structural match; without the `unordered_ids` guard the sweep
// would drop the cyclic event based on an unreliable ordering.
#[test]
fn test_cdo_cycle_leftover_not_dominated() {
    use rezzy::json;

    let (mut conflicted, auth, alice_ban_bob) = cdo_maps_with_alice_ban();
    // $A and $B form a mutual prev/auth cycle; $B is a ban of Dave by
    // Bob (structurally matched by alice_ban_bob). Both are unordered.
    let a: LeanEvent = LeanEvent {
        event_id: "$A".into(),
        event_type: "m.room.member".into(),
        state_key: Some("@bob:example.com".into()),
        sender: "@alice:example.com".into(),
        prev_events: vec!["$B".into()],
        auth_events: vec!["$B".into()],
        content: json!({ "membership": "ban" }),
        ..Default::default()
    };
    let b: LeanEvent = LeanEvent {
        event_id: "$B".into(),
        event_type: "m.room.member".into(),
        state_key: Some("@dave:example.com".into()),
        sender: "@bob:example.com".into(),
        prev_events: vec!["$A".into()],
        auth_events: vec!["$A".into()],
        power_level: 50,
        content: json!({ "membership": "ban" }),
        ..Default::default()
    };
    conflicted.insert(a.event_id.clone(), a);
    conflicted.insert(b.event_id.clone(), b);
    conflicted.insert(alice_ban_bob.event_id.clone(), alice_ban_bob);

    let safe = apply_cdo_filter(&conflicted, &auth);

    // The cyclic events are unordered: their array position carries no
    // causal meaning, so they must neither dominate nor be dominated.
    // They survive the filter (only the genuinely-ordered admin ban
    // could ever be used for domination, and even it is not trusted to
    // drop an unordered event).
    assert!(safe.contains_key("$A"), "unordered $A must not be dropped");
    assert!(safe.contains_key("$B"), "unordered $B must not be dropped");
}

// Coverage: process_direct_domination_chunks "already-dropped event" skip
// (unstable/cdo/filter.rs:401). Requires a second chunk, which needs more admin actions than
// `chunk_size = WORDS_PER_CHUNK * 64 = 512`. Alice's high-priority ban drops
// every one of Bob's 513 bans during chunk 1; chunk 2 then re-visits those
// already-dropped events and must skip them via `continue`.
#[test]
fn test_cdo_multichunk_revisits_dropped_event() {
    use rezzy::json;

    let (mut conflicted, auth, alice_ban_bob) = cdo_maps_with_alice_ban();
    conflicted.insert(alice_ban_bob.event_id.clone(), alice_ban_bob);

    for i in 0..513u64 {
        let ban: LeanEvent = LeanEvent {
            event_id: format!("$bob_ban_{i}"),
            event_type: "m.room.member".into(),
            state_key: Some(format!("@target_{i}:example.com")),
            sender: "@bob:example.com".into(),
            power_level: 0,
            origin_server_ts: 2000 + i,
            content: json!({ "membership": "ban" }),
            ..Default::default()
        };
        conflicted.insert(ban.event_id.clone(), ban);
    }

    let safe = apply_cdo_filter(&conflicted, &auth);
    assert_eq!(
        safe.len(),
        1,
        "only Alice's surviving ban remains: {:?}",
        safe.keys()
    );
    assert!(safe.contains_key("$alice_ban_bob"));
}

#[test]
fn test_anomaly_06b_mod_membership_evaporation() {
    let auth_evs = utils::parse_jsonl_events(
        r#"
        {"event_id": "$root",            "type": "m.room.create",       "state_key": "", "sender": "@alice:example.com", "origin_server_ts": 1000}
        {"event_id": "$alice_join",      "type": "m.room.member",       "state_key": "@alice:example.com", "sender": "@alice:example.com", "origin_server_ts": 1100, "prev_events": ["$root"], "auth_events": ["$root"], "content": {}}
        {"event_id": "$jr_pub",          "type": "m.room.join_rules",   "state_key": "", "sender": "@alice:example.com", "origin_server_ts": 1150, "prev_events": ["$alice_join"], "auth_events": ["$root", "$alice_join"], "content": {"join_rule": "public"}}
        {"event_id": "$pl_init",         "type": "m.room.power_levels", "state_key": "", "sender": "@alice:example.com", "origin_server_ts": 1200, "prev_events": ["$jr_pub"], "auth_events": ["$root", "$alice_join", "$jr_pub"], "content": {"users": {"@alice:example.com": 100}}}
        "#,
    );
    let conflicted_evs = utils::parse_jsonl_events(
        r#"
        {"event_id": "$rules_invite",     "type": "m.room.join_rules",   "state_key": "", "sender": "@alice:example.com", "origin_server_ts": 1300, "prev_events": ["$pl_init"], "auth_events": ["$root", "$alice_join", "$pl_init"], "content": {"join_rule": "invite"}}
        {"event_id": "$nexy_join",        "type": "m.room.member",       "state_key": "@nexy:example.com", "sender": "@nexy:example.com", "origin_server_ts": 1310, "prev_events": ["$pl_init"], "auth_events": ["$root", "$alice_join", "$jr_pub", "$pl_init"], "content": {"membership": "join"}}
        {"event_id": "$nexy_promo",       "type": "m.room.power_levels", "state_key": "", "sender": "@alice:example.com", "origin_server_ts": 1320, "prev_events": ["$nexy_join"], "auth_events": ["$root", "$alice_join", "$nexy_join", "$pl_init"], "content": {"users": {"@alice:example.com": 100, "@nexy:example.com": 50}}}
        {"event_id": "$nexy_bans_spammer", "type": "m.room.member",      "state_key": "@spammer:example.com", "sender": "@nexy:example.com", "origin_server_ts": 1330, "prev_events": ["$nexy_promo"], "auth_events": ["$root", "$alice_join", "$nexy_join", "$nexy_promo"], "content": {"membership": "ban"}}
        "#,
    );

    let mut conflicted: HashMap<String, LeanEvent> = HashMap::new();
    let mut auth: HashMap<String, LeanEvent> = HashMap::new();
    for ev in auth_evs {
        auth.insert(ev.event_id.clone(), ev);
    }
    for ev in conflicted_evs {
        conflicted.insert(ev.event_id.clone(), ev);
    }

    // Under v2.1.1, apply_cdo_filter is executed. $rules_invite (invite
    // lockdown) is concurrent with $nexy_join, but must NOT dominate it:
    // $nexy_join's own auth_events cite $jr_pub, a non-lockdown
    // (public) join_rules event, which is the state it was actually
    // authorized against. A lockdown on an unrelated causal branch does
    // not retroactively invalidate that authorization -- dropping
    // $nexy_join here (and cascading through $nexy_promo and
    // $nexy_bans_spammer) was the exact unsoundness
    // test_anomaly_17_sliced_dag_membership_desync and
    // test_anomaly_06b_mod_membership_evaporation caught at the
    // integration level; this is its unit-level counterpart.
    let filtered = apply_cdo_filter(&conflicted, &auth);

    assert!(filtered.contains_key("$rules_invite"));
    assert!(
        filtered.contains_key("$nexy_join"),
        "Nexy's join cites a non-lockdown join_rules event in its own auth_events, \
         so an unrelated-branch lockdown must not dominate it"
    );
    assert!(
        filtered.contains_key("$nexy_promo"),
        "Nexy's promotion must survive since $nexy_join was not dropped"
    );
    assert!(
        filtered.contains_key("$nexy_bans_spammer"),
        "Nexy's ban on spammer must survive since $nexy_promo was not dropped"
    );
}

#[test]
fn test_cdo_unbounded_stride_overflow() {
    use rezzy::json;

    let (mut conflicted, auth, _root) = cdo_maps_with_root(0);

    // We create 65 admin actions (e.g. bans/demotions/lockdowns)
    for i in 0..65 {
        let admin_id = format!("$admin_{i}");
        let admin_ev: LeanEvent = LeanEvent {
            event_id: admin_id.clone(),
            event_type: "m.room.member".into(),
            state_key: Some(format!("@spammer_{i}:example.com")),
            sender: "@alice:example.com".into(),
            content: json!({ "membership": "ban" }),
            ..Default::default()
        };
        conflicted.insert(admin_id, admin_ev);
    }

    // Apply the filter. Since we have 65 admin actions, it will allocate 2 u64 words
    // per event, fully verifying the 1D stride matrix bounds and multi-word bitwise operations!
    let filtered = apply_cdo_filter(&conflicted, &auth);
    assert_eq!(filtered.len(), 65);
}

/// Empty conflicted map + auth map already seeded with a root create event.
fn cdo_maps_with_root(
    origin_server_ts: u64,
) -> (
    HashMap<String, LeanEvent>,
    HashMap<String, LeanEvent>,
    LeanEvent,
) {
    let conflicted = HashMap::new();
    let mut auth: HashMap<String, LeanEvent> = HashMap::new();
    let root = cdo_root(origin_server_ts);
    auth.insert(root.event_id.clone(), root.clone());
    (conflicted, auth, root)
}

/// Empty conflicted/auth maps plus the shared `alice_ban_bob` fixture.
fn cdo_maps_with_alice_ban() -> (
    HashMap<String, LeanEvent>,
    HashMap<String, LeanEvent>,
    LeanEvent,
) {
    (HashMap::new(), HashMap::new(), alice_ban_bob())
}

#[test]
fn test_cdo_disconnected_child_missing_from_conflicted() {
    // apply_cdo_filter must not panic when a conflicted event cites an event
    // ("B") that exists only in the auth context, not in the conflicted set.
    // Such an event is never a direct-domination drop candidate and is kept.
    use rezzy::unstable::v2_1_1::cdo::filter as cdo;

    let mut events_map: HashMap<String, LeanEvent> = HashMap::new();
    events_map.insert(
        "A".into(),
        LeanEvent {
            event_id: "A".into(),
            event_type: "m.room.message".into(),
            ..Default::default()
        },
    );

    let mut auth_context: HashMap<String, LeanEvent> = HashMap::new();
    // B is not in conflicted events, but it's an ancestor of A through auth context
    auth_context.insert(
        "B".into(),
        LeanEvent {
            event_id: "B".into(),
            event_type: "m.room.power_levels".into(),
            state_key: Some(String::new()),
            ..Default::default()
        },
    );

    // Set A to depend on B
    events_map.get_mut("A").unwrap().auth_events = vec!["B".into()];

    let filtered = cdo::apply_cdo_filter(&events_map, &auth_context);
    assert!(filtered.contains_key("A"));
}

#[test]
fn test_cdo_coverage_branches() {
    let mut events_map: HashMap<String, LeanEvent> = HashMap::new();
    let auth_context: HashMap<String, LeanEvent> = HashMap::new();

    let admin_id = "admin1".to_string();
    let admin_ev: LeanEvent = LeanEvent {
        event_id: admin_id.clone(),
        event_type: "m.room.power_levels".into(),
        state_key: Some(String::new()),
        sender: "alice".into(),
        depth: 10,
        ..Default::default()
    };
    events_map.insert(admin_id.clone(), admin_ev.clone());

    let event_id = "event1".to_string();
    let ev1: LeanEvent = LeanEvent {
        event_id: event_id.clone(),
        event_type: "m.room.member".into(),
        state_key: Some("bob".into()),
        sender: "bob".into(),
        auth_events: vec![admin_id.clone()],
        depth: 5,
        ..Default::default()
    };
    events_map.insert(event_id.clone(), ev1);

    let _filtered =
        rezzy::unstable::v2_1_1::cdo::filter::apply_cdo_filter(&events_map, &auth_context);
}

#[test]
fn test_cdo_is_ancestor() {
    let mut ctx: HashMap<String, LeanEvent> = HashMap::new();

    // Equal IDs -> true
    assert!(rezzy::unstable::v2_1_1::cdo::filter::is_ancestor(
        "A", "A", &ctx
    ));

    // Missing child -> false
    ctx.insert(
        "B".into(),
        LeanEvent {
            depth: 10,
            ..Default::default()
        },
    );
    assert!(!rezzy::unstable::v2_1_1::cdo::filter::is_ancestor(
        "missing", "B", &ctx
    ));

    // Missing ancestor -> false
    ctx.insert(
        "C".into(),
        LeanEvent {
            depth: 5,
            ..Default::default()
        },
    );
    assert!(!rezzy::unstable::v2_1_1::cdo::filter::is_ancestor(
        "C", "missing", &ctx
    ));

    // Depth pruning - child depth > ancestor depth -> false
    let mut ev_child = LeanEvent {
        depth: 10,
        ..Default::default()
    };
    ev_child.auth_events.push("and".into());
    ctx.insert("child_pruned".into(), ev_child);

    ctx.insert(
        "and_shallow".into(),
        LeanEvent {
            depth: 5,
            ..Default::default()
        },
    );
    assert!(!rezzy::unstable::v2_1_1::cdo::filter::is_ancestor(
        "child_pruned",
        "and_shallow",
        &ctx
    ));

    // Valid path found
    let mut ev_valid_child = LeanEvent {
        depth: 5,
        ..Default::default()
    };
    ev_valid_child.prev_events.push("mid".into());
    ctx.insert("valid_child".into(), ev_valid_child);

    let mut ev_mid = LeanEvent {
        depth: 3,
        ..Default::default()
    };
    ev_mid.auth_events.push("valid_and".into());
    ctx.insert("mid".into(), ev_mid);

    ctx.insert(
        "valid_and".into(),
        LeanEvent {
            depth: 1,
            ..Default::default()
        },
    );

    assert!(rezzy::unstable::v2_1_1::cdo::filter::is_ancestor(
        "valid_child",
        "valid_and",
        &ctx
    ));
}

/// Regression coverage for the removed depth-based pruning in
/// `is_ancestor`: `$and` is a literal `auth_events` parent of `$child` (a
/// real graph edge), but `$and.depth` (5) is numerically >= `$child.depth`
/// (3) — an author-forgeable relationship that has nothing to do with the
/// actual graph. `is_ancestor` must resolve this from `prev_events`/
/// `auth_events` alone and correctly report `$and` as an ancestor; the old
/// depth-comparison short-circuit made this come back `false` regardless of
/// the real edge, which is the exact soundness gap this test now guards
/// against reintroducing.
#[test]
fn test_cdo_is_ancestor_ignores_forged_depth_relationship() {
    let events = utils::parse_jsonl_events(
        r#"
{"event_id":"$child","type":"m.room.member","state_key":"@a:x","sender":"@a:x","depth":3,"origin_server_ts":100,"content":{"membership":"join"},"prev_events":["$and"],"auth_events":["$and"]}
{"event_id":"$and","type":"m.room.member","state_key":"@b:x","sender":"@b:x","depth":5,"origin_server_ts":50,"content":{"membership":"join"},"prev_events":[],"auth_events":[]}
"#,
    );
    let ctx = clone_events_map(&events);

    // $and is a genuine auth_events parent of $child, so it IS an ancestor
    // regardless of the (forged-looking) depth relationship.
    assert!(
        rezzy::unstable::v2_1_1::cdo::filter::is_ancestor("$child", "$and", &ctx),
        "a real auth_events edge must be honored even when the depth field disagrees with it"
    );
}

/// Coverage: `is_ancestor` correctly reports `false` for two events on
/// genuinely disconnected branches, with no real path between them via
/// `prev_events`/`auth_events` — regardless of their `depth` values.
#[test]
fn test_cdo_is_ancestor_disconnected_branch() {
    let events = utils::parse_jsonl_events(
        r#"
{"event_id":"$child","type":"m.room.member","state_key":"@a:x","sender":"@a:x","depth":10,"origin_server_ts":100,"content":{"membership":"join"},"prev_events":["$mid"],"auth_events":[]}
{"event_id":"$mid","type":"m.room.member","state_key":"@b:x","sender":"@b:x","depth":3,"origin_server_ts":50,"content":{"membership":"join"},"prev_events":["$deep"],"auth_events":[]}
{"event_id":"$deep","type":"m.room.member","state_key":"@c:x","sender":"@c:x","depth":1,"origin_server_ts":10,"content":{"membership":"join"},"prev_events":[],"auth_events":[]}
{"event_id":"$and","type":"m.room.member","state_key":"@d:x","sender":"@d:x","depth":5,"origin_server_ts":80,"content":{"membership":"join"},"prev_events":[],"auth_events":[]}
"#,
    );
    let ctx = clone_events_map(&events);

    // Full traversal from $child reaches $mid then $deep via prev_events;
    // $and has no edge into that chain from either direction, so it's
    // correctly reported unreachable.
    assert!(
        !rezzy::unstable::v2_1_1::cdo::filter::is_ancestor("$child", "$and", &ctx),
        "$and is on a genuinely disconnected branch"
    );
}

fn cdo_root(origin_server_ts: u64) -> LeanEvent {
    LeanEvent {
        event_id: "$root".into(),
        event_type: "m.room.create".into(),
        state_key: Some(String::new()),
        sender: "@alice:example.com".into(),
        origin_server_ts,
        ..Default::default()
    }
}

/// Splits parsed events into a conflicted set (by id) and the auth context,
/// then runs `apply_cdo_filter`.
fn apply_cdo_split(events: &[LeanEvent], conflicted_ids: &[&str]) -> HashMap<String, LeanEvent> {
    let mut conflicted: HashMap<String, LeanEvent> = HashMap::new();
    let mut auth_context: HashMap<String, LeanEvent> = HashMap::new();
    for ev in events {
        if conflicted_ids.contains(&ev.event_id.as_str()) {
            conflicted.insert(ev.event_id.clone(), ev.clone());
        } else {
            auth_context.insert(ev.event_id.clone(), ev.clone());
        }
    }
    rezzy::unstable::v2_1_1::cdo::filter::apply_cdo_filter(&conflicted, &auth_context)
}

/// Coverage: CDO `dropped_ids.contains(*event_id)` skip (unstable/cdo/filter.rs:349-351).
/// Tests a genuine cascading-drop scenario:
///   - Alice (PL 100) bans Bob → admin action, should survive.
///   - Bob (PL 0) attempts a self-leave → restricted by Alice's ban
///     (ban `state_key` matches leave sender), gets dropped.
///   - Bob sets a topic → non-admin event that is also dropped by Alice's ban.
///
/// The `dropped_ids.contains(*event_id)` skip path fires in the priority
/// iteration: once `$bob_leave` is dropped by Alice's ban, subsequent iterations
/// encounter it in `dropped_ids` and skip it immediately.
#[test]
fn test_cdo_apply_filter_cascading_drops() {
    let events = utils::parse_jsonl_events(&format!(
        "{CDO_CREATE_ALICE_JOIN_JSONL}{}",
        r#"{"event_id":"$pl","type":"m.room.power_levels","state_key":"","sender":"@alice:a","depth":2,"origin_server_ts":1002,"content":{"users":{"@alice:a":100},"ban":50,"kick":50},"prev_events":["$alice_join"],"auth_events":["$create","$alice_join"]}
{"event_id":"$bob_join","type":"m.room.member","state_key":"@bob:b","sender":"@bob:b","depth":3,"origin_server_ts":1003,"content":{"membership":"join"},"prev_events":["$pl"],"auth_events":["$create","$pl"]}
{"event_id":"$ban_bob","type":"m.room.member","state_key":"@bob:b","sender":"@alice:a","depth":4,"origin_server_ts":2000,"content":{"membership":"ban"},"prev_events":["$bob_join"],"auth_events":["$create","$alice_join","$pl"],"power_level":100}
{"event_id":"$bob_leave","type":"m.room.member","state_key":"@bob:b","sender":"@bob:b","depth":4,"origin_server_ts":2001,"content":{"membership":"leave"},"prev_events":["$bob_join"],"auth_events":["$create","$bob_join","$pl"],"power_level":0}
{"event_id":"$bob_topic","type":"m.room.topic","state_key":"","sender":"@bob:b","depth":4,"origin_server_ts":2002,"content":{"topic":"bad topic"},"prev_events":["$bob_join"],"auth_events":["$create","$bob_join","$pl"],"power_level":0}
"#
    ));
    let safe = apply_cdo_split(&events, &["$ban_bob", "$bob_leave", "$bob_topic"]);

    // Alice's ban (PL 100) must survive — it's the highest-priority admin action.
    assert!(safe.contains_key("$ban_bob"), "admin ban must survive CDO");

    // Bob's leave (sender=@bob:b) is restricted by Alice's ban (state_key=@bob:b).
    assert!(
        !safe.contains_key("$bob_leave"),
        "bob_leave should be dropped by the ban"
    );

    // Bob's topic (sender=@bob:b) is also restricted by Alice's ban.
    assert!(
        !safe.contains_key("$bob_topic"),
        "bob_topic should be dropped by the ban"
    );

    // Exact survivor count: only $ban_bob should remain.
    assert_eq!(
        safe.len(),
        1,
        "only the ban should survive, got: {:?}",
        safe.keys().collect::<Vec<_>>()
    );
}

/// Mirrors `test_cdo_apply_filter_cascading_drops`' ban scenario, but for
/// `is_demotion()`'s domination path instead of `is_ban_or_kick()`'s: an
/// independent-branch `power_levels` event that demotes Bob to 0 must not
/// dominate a ban Bob issued on a *different* branch while still validly
/// PL-50, citing that PL grant in its own `auth_events`.
///
/// This is the same unsoundness `join_has_prior_authorization()` fixes for
/// join-rules lockdowns (see `unstable/cdo/filter.rs`), applied to the
/// `is_demotion()` domination path via `sender_has_pre_demotion_pl()`.
#[test]
fn test_cdo_demotion_does_not_dominate_pre_demotion_authorized_action() {
    let events = utils::parse_jsonl_events(&format!(
        "{CDO_CREATE_ALICE_JOIN_JSONL}{CDO_PL_INIT_BOB_JOIN_JSONL}{}",
        r#"{"event_id":"$pl_demote_bob","type":"m.room.power_levels","state_key":"","sender":"@alice:a","depth":4,"origin_server_ts":2000,"content":{"users":{"@alice:a":100,"@bob:b":0},"ban":50,"kick":50},"prev_events":["$bob_join"],"auth_events":["$create","$alice_join","$pl_init"]}
{"event_id":"$pl_grant_bob","type":"m.room.power_levels","state_key":"","sender":"@alice:a","depth":4,"origin_server_ts":2000,"content":{"users":{"@alice:a":100,"@bob:b":50},"ban":50,"kick":50},"prev_events":["$bob_join"],"auth_events":["$create","$alice_join","$bob_join","$pl_init"]}
{"event_id":"$bob_bans_charlie","type":"m.room.member","state_key":"@charlie:c","sender":"@bob:b","depth":5,"origin_server_ts":2001,"content":{"membership":"ban"},"prev_events":["$pl_grant_bob"],"auth_events":["$create","$alice_join","$bob_join","$pl_grant_bob"]}
"#
    ));
    let safe = apply_cdo_split(
        &events,
        &["$pl_demote_bob", "$pl_grant_bob", "$bob_bans_charlie"],
    );

    assert!(
        safe.contains_key("$pl_demote_bob"),
        "the demotion itself is an admin action and must survive"
    );

    // $bob_bans_charlie's own auth_events cite $pl_grant_bob (Bob at PL
    // 50), the state it was actually authorized against -- $pl_demote_bob
    // exists only on an independent branch and does not invalidate that
    // authorization, the same way join_has_prior_authorization() protects
    // an analogous join.
    assert!(
        safe.contains_key("$bob_bans_charlie"),
        "Bob's ban cites its own pre-demotion PL grant, so an independent-branch \
         demotion must not dominate it"
    );
}

/// Regression for the `sender_has_pre_demotion_pl()` soundness fix: a sender
/// **absent** from the cited PL event's `users` map must NOT be treated as
/// empowered. Per the spec, an absent user's power falls back to
/// `users_default` (and to 0 when that is also absent), so an independent-branch
/// demotion still dominates an action taken by such a sender.
///
/// Mirrors `test_cdo_demotion_does_not_dominate_pre_demotion_authorized_action`
/// but with Bob omitted from `$pl_grant_bob.users` (and no `users_default`),
/// so Bob's effective pre-demotion PL is 0 rather than 50.
#[test]
fn test_cdo_demotion_dominates_absent_sender() {
    let events = utils::parse_jsonl_events(&format!(
        "{CDO_CREATE_ALICE_JOIN_JSONL}{CDO_PL_INIT_BOB_JOIN_JSONL}{}",
        r#"{"event_id":"$pl_demote_bob","type":"m.room.power_levels","state_key":"","sender":"@alice:a","depth":4,"origin_server_ts":2000,"content":{"users":{"@alice:a":100,"@bob:b":0},"ban":50,"kick":50},"prev_events":["$bob_join"],"auth_events":["$create","$alice_join","$pl_init"]}
{"event_id":"$pl_grant_bob","type":"m.room.power_levels","state_key":"","sender":"@alice:a","depth":4,"origin_server_ts":2000,"content":{"users":{"@alice:a":100},"ban":50,"kick":50},"prev_events":["$bob_join"],"auth_events":["$create","$alice_join","$bob_join","$pl_init"]}
{"event_id":"$bob_bans_charlie","type":"m.room.member","state_key":"@charlie:c","sender":"@bob:b","depth":5,"origin_server_ts":2001,"content":{"membership":"ban"},"prev_events":["$pl_grant_bob"],"auth_events":["$create","$bob_join","$pl_grant_bob"]}
"#
    ));
    let safe = apply_cdo_split(
        &events,
        &["$pl_demote_bob", "$pl_grant_bob", "$bob_bans_charlie"],
    );

    // Bob is absent from $pl_grant_bob.users (no users_default), so his
    // effective pre-demotion PL is 0 -- the demotion legitimately dominates
    // his ban of Charlie.
    assert!(
        !safe.contains_key("$bob_bans_charlie"),
        "Bob has no pre-demotion PL grant (absent from users, no users_default), \
         so an independent-branch demotion must dominate his ban"
    );
}

#[test]
#[should_panic(expected = "dedicated resolver")]
fn iterative_resolver_refuses_v3() {
    let events = utils::parse_jsonl_events(
        r#"
        {"event_id": "$create", "type": "m.room.create", "state_key": "", "sender": "@a:x", "origin_server_ts": 1}
        {"event_id": "$j1", "type": "m.room.member", "state_key": "@a:x", "sender": "@a:x", "origin_server_ts": 2, "content": {"membership": "join"}, "auth_events": ["$create"]}
        {"event_id": "$j2", "type": "m.room.member", "state_key": "@a:x", "sender": "@a:x", "origin_server_ts": 3, "content": {"membership": "leave"}, "auth_events": ["$create"]}
        "#,
    );
    let ctx = utils::to_event_map(&events);
    let map = |member: &str| -> rezzy::PersistentOrdMap<(rezzy::EventType, String), String> {
        [
            (
                ("m.room.create".into(), String::new()),
                "$create".to_string(),
            ),
            (
                ("m.room.member".into(), "@a:x".to_string()),
                member.to_string(),
            ),
        ]
        .into_iter()
        .collect()
    };
    let version = rezzy::unstable::v2_1_1::cdo::VERSION;
    let _ = rezzy::resolve_state_maps_with(
        rezzy::unstable::v2_1_1::cdo::V3,
        &[map("$j1"), map("$j2")],
        &ctx,
        version,
    );
}
