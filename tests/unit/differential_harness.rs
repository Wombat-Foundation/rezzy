//! Differential + determinism harness for state resolution.
//!
//! - **Determinism:** resolve the same DAG twice (fresh caches, reversed map
//!   insertion order, same thread) and assert identical output. Resolution must
//!   be a pure function of its input, so this guards against non-idempotent or
//!   interior-mutable state — not cross-platform ordering divergence, which two
//!   runs of the *same* input cannot distinguish.
//!
//! The random DAG generator below is shared by future version-matrix tests.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::too_many_arguments
)]

use rezzy::{LeanEvent, StateResVersion};
use std::collections::HashMap;

#[path = "../support/deterministic_rng.rs"]
mod deterministic_rng;
use deterministic_rng::Rng;

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        let bound = u64::try_from(n).expect("usize fits in u64 on supported targets");
        let value = self
            .next()
            .checked_rem(bound)
            .expect("no call site passes a zero bound");
        usize::try_from(value).expect("value is below a usize bound")
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// A per-iteration PRNG, seeded deterministically from `base_seed` and the
/// iteration index. This decouples iterations from the shared sequential
/// Rng state, so the loop can be split across threads without changing any
/// single iteration's output (the problem for iteration `i` is fully
/// determined by `i` alone).
fn iteration_rng(base_seed: u64, iter: u64) -> Rng {
    Rng::new(base_seed.wrapping_add(iter.wrapping_mul(0x9E37_79B9_7F4A_7C15)))
}

type SKey = (rezzy::basespec::event_types::EventType, String);
type SharedState = rezzy::PersistentOrdMap<SKey, String>;

/// A generated resolution problem: base unconflicted state + conflicted
/// candidates + the full auth context (all events).
struct Problem {
    unconflicted: SharedState,
    conflicted: HashMap<String, LeanEvent>,
    auth_context: HashMap<String, LeanEvent>,
}

fn base_create(ts: u64) -> LeanEvent {
    crate::test_lib::admin_create_12_1(ts)
}

fn pl_event(ts: u64, event_id: &str, content: rezzy::JsonValue) -> LeanEvent {
    LeanEvent {
        event_id: event_id.to_string(),
        event_type: "m.room.power_levels".into(),
        state_key: Some(String::new()),
        sender: "@admin:x".into(),
        origin_server_ts: ts,
        content,
        auth_events: vec!["$create".into(), "$admin_join".into()],
        prev_events: vec!["$admin_join".into()],
        depth: 3,
        ..Default::default()
    }
}

fn jr_event(ts: u64, event_id: &str, join_rule: &str, pl_id: &str) -> LeanEvent {
    LeanEvent {
        event_id: event_id.to_string(),
        event_type: "m.room.join_rules".into(),
        state_key: Some(String::new()),
        sender: "@admin:x".into(),
        origin_server_ts: ts,
        content: rezzy::json!({ "join_rule": join_rule }),
        auth_events: vec!["$create".into(), "$admin_join".into(), pl_id.into()],
        prev_events: vec![pl_id.into()],
        depth: 4,
        ..Default::default()
    }
}

fn auth_context_of(events: &[&LeanEvent]) -> HashMap<String, LeanEvent> {
    let mut auth_context = HashMap::new();
    for ev in events {
        auth_context.insert(ev.event_id.clone(), (*ev).clone());
    }
    auth_context
}

fn unconflicted_of(events: &[&LeanEvent]) -> SharedState {
    let mut unconflicted = SharedState::new();
    for ev in events {
        let sk = ev.state_key.clone().unwrap_or_default();
        unconflicted.insert(
            (
                rezzy::basespec::event_types::EventType::from(ev.event_type.as_str()),
                sk,
            ),
            ev.event_id.clone(),
        );
    }
    unconflicted
}

/// Runs `body` for `iter` in `0..iter_count`, striped across all available
/// threads. Each iteration is independent (seeded by `iteration_rng`).
fn run_parallel(iter_count: u64, body: impl Fn(u64) + Sync) {
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let body = &body;
    std::thread::scope(|s| {
        for t in 0..threads {
            s.spawn(move || {
                let mut iter = u64::try_from(t).unwrap_or(0);
                let stride = u64::try_from(threads).unwrap_or(1);
                while iter < iter_count {
                    body(iter);
                    iter += stride;
                }
            });
        }
    });
}

fn mem_event(
    rng: &mut Rng,
    id: &str,
    sender: &str,
    target: &str,
    membership: &str,
    ts: u64,
    depth: u64,
    pool: &[String],
) -> LeanEvent {
    let mut prev_events = Vec::new();
    let mut auth_events = Vec::new();
    let n = 1 + rng.below(2);
    for _ in 0..n {
        prev_events.push(pool[rng.below(pool.len())].clone());
    }
    // auth: always create and power_levels (real auth selection always cites
    // the room's PL; omitting it makes the mainline position `len()`); plus a
    // subset of the pool (which includes earlier candidates, so a candidate
    // can transitively cite a prior candidate).
    auth_events.push("$create".to_string());
    // The bootstrap creator join predates `$pl` (which cites it), so it is
    // the one legitimate exception: key off whether `$pl` is in the pool.
    let has_pl = pool.iter().any(|b| b == "$pl");
    if has_pl {
        auth_events.push("$pl".to_string());
    }
    for b in pool {
        if rng.below(3) == 0 && b != "$pl" && b != "$create" {
            auth_events.push(b.clone());
        }
    }
    LeanEvent {
        event_id: id.to_string(),
        event_type: "m.room.member".to_string(),
        state_key: Some(target.to_string()),
        sender: sender.to_string(),
        origin_server_ts: ts,
        content: rezzy::json!({ "membership": membership }),
        prev_events,
        auth_events,
        depth,
        ..Default::default()
    }
}

/// Builds a random resolution problem.
///
/// Unconflicted base: `m.room.create`, creator join, `m.room.power_levels`
/// (admin=100, plus some users at random power level), `m.room.join_rules` =
/// public. Conflicted: for a few users, two candidate membership events
/// (join/invite/leave/ban) on different forks, plus occasionally a conflicting
/// `m.room.join_rules` or `m.room.power_levels` candidate.
#[allow(clippy::too_many_lines)]
fn gen_problem(rng: &mut Rng, seed_base_ts: u64) -> Problem {
    let users = ["@u0:x", "@u1:x", "@u2:x", "@u3:x", "@u4:x", "@u5:x"];
    let mut ts = seed_base_ts;

    let create = base_create(ts);
    ts += 1;
    let admin_join = mem_event(
        rng,
        "$admin_join",
        "@admin:x",
        "@admin:x",
        "join",
        ts,
        2,
        &["$create".into()],
    );
    ts += 1;

    let mut pl_users = rezzy::JsonObject::new();
    pl_users.insert("@admin:x".to_string(), rezzy::json!(100));
    for u in users {
        if rng.below(3) == 0 {
            pl_users.insert(u.to_string(), rezzy::json!(50));
        }
    }
    let pl = pl_event(
        ts,
        "$pl",
        rezzy::json!({ "users": pl_users, "state_default": 50, "ban": 50 }),
    );
    ts += 1;
    let jr = jr_event(ts, "$jr", "public", "$pl");
    ts += 1;

    let base: Vec<String> = vec![
        "$admin_join".to_string(),
        "$pl".to_string(),
        "$jr".to_string(),
    ];

    let mut auth_context = auth_context_of(&[&create, &admin_join, &pl, &jr]);
    let unconflicted = unconflicted_of(&[&create, &admin_join, &pl, &jr]);

    let mut conflicted = HashMap::new();

    // Growing pool of all event IDs (base + earlier candidates). Later
    // candidates draw parents from this, so a candidate can cite an earlier
    // candidate -> multi-level causal structure / transitive reachability.
    let mut pool = base.clone();

    // Conflicted membership candidates for a subset of users (random values).
    let membership_vals = ["join", "invite", "leave", "ban"];
    for (i, u) in users.iter().enumerate() {
        let conflict = rng.below(3) == 0;
        if !conflict {
            // single unconflicted-ish join (still passed as conflicted set; fine)
            let id = format!("${}_join_{i}_{seed_base_ts}", u.split(':').next().unwrap());
            // Vary depth independently of ancestry: sometimes forge a depth
            // that contradicts the parents' actual order, to exercise
            // depth-independent edge handling.
            let depth = if rng.below(4) == 0 { ts / 100 } else { 5 };
            let ev = mem_event(rng, &id, u, u, "join", ts, depth, &pool);
            ts += 1;
            pool.push(id.clone());
            conflicted.insert(id.clone(), ev);
            continue;
        }
        // two candidates for the same user -> genuine conflict
        let m1 = rng.pick(&membership_vals);
        let id1 = format!(
            "${}_cand_a_{i}_{seed_base_ts}",
            u.split(':').next().unwrap()
        );
        let depth1 = if rng.below(4) == 0 { ts / 100 } else { 5 };
        let ev1 = mem_event(rng, &id1, u, u, m1, ts, depth1, &pool);
        ts += 1;
        pool.push(id1.clone());
        let m2 = rng.pick(&membership_vals);
        let id2 = format!(
            "${}_cand_b_{i}_{seed_base_ts}",
            u.split(':').next().unwrap()
        );
        let depth2 = if rng.below(4) == 0 { ts / 100 } else { 5 };
        let ev2 = mem_event(rng, &id2, u, u, m2, ts, depth2, &pool);
        ts += 1;
        pool.push(id2.clone());
        conflicted.insert(id1.clone(), ev1);
        conflicted.insert(id2.clone(), ev2);
    }

    // Occasionally a conflicted join_rules or power_levels candidate.
    match rng.below(3) {
        0 => {
            let jr2 = jr_event(ts, &format!("$jr_conf_{seed_base_ts}"), "invite", "$pl");
            conflicted.insert(format!("$jr_conf_{seed_base_ts}"), jr2);
        }
        1 => {
            let pl2 = pl_event(
                ts,
                &format!("$pl_conf_{seed_base_ts}"),
                rezzy::json!({ "users": { "@admin:x": 100 }, "state_default": 0 }),
            );
            conflicted.insert(format!("$pl_conf_{seed_base_ts}"), pl2);
        }
        _ => {}
    }

    // Everything is in the auth context too (so auth lookups resolve).
    for (id, ev) in &conflicted {
        auth_context.insert(id.clone(), ev.clone());
    }

    Problem {
        unconflicted,
        conflicted,
        auth_context,
    }
}

fn resolve(p: &Problem, version: StateResVersion) -> SharedState {
    rezzy::with_rules!(version, r => rezzy::resolve_iterative_sort_rules(r,rezzy::IterativeInputs::new(
        &p.unconflicted,
        &p.conflicted,
        &p.auth_context,
        version,
        &mut HashMap::new(),
        &String::new(),
    )))
}

#[test]
fn determinism_same_input_same_output() {
    const ITER_COUNT: u64 = 1000;
    const BASE_SEED: u64 = 0x243F_6A88_85A3_08D3;

    run_parallel(ITER_COUNT, |iter| {
        let mut rng = iteration_rng(BASE_SEED, iter);
        let problem = gen_problem(&mut rng, 7000 + iter * 17);
        // Build an equivalent problem with reversed map insertion orders
        let mut rev_conflicted = HashMap::default();
        let mut conflicted_vec: Vec<_> = problem
            .conflicted
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        conflicted_vec.reverse();
        for (k, v) in conflicted_vec {
            rev_conflicted.insert(k, v);
        }
        let mut rev_auth = HashMap::default();
        let mut auth_vec: Vec<_> = problem
            .auth_context
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        auth_vec.reverse();
        for (k, v) in auth_vec {
            rev_auth.insert(k, v);
        }
        let problem_b = Problem {
            unconflicted: problem.unconflicted.clone(),
            conflicted: rev_conflicted,
            auth_context: rev_auth,
        };
        let a = resolve(&problem, StateResVersion::V2_1);
        let b = resolve(&problem_b, StateResVersion::V2_1);
        assert_eq!(
            a, b,
            "resolution not deterministic under different map insertion orders on iteration {iter}"
        );
    });
}
