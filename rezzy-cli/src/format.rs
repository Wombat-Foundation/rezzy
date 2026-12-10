// Copyright 2026 Shane Jaroch
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::error::AppError;
use crate::provenance::{self, StreamOrderIndex};
use crate::timeline_order::{
    build_key, kahn_order_by, KeyValue, OrderKey, TimelineOrder, DEFAULT_TIE_BREAK,
    MISSING_STREAM_ORDER, SYNAPSE_TIE_BREAK,
};
use crate::utils::{
    epoch_days_to_ymd, resolve_parent_states_with_rules, ResolvedState, SharedStateMap,
};
use crate::{Args, OutputFormat};
use rezzy::auth::{RedactionReport, RoomState};
use rezzy::basespec::event_types::EventType;
use rezzy::{resolved_state_entries, LeanEvent, StateResVersion};
use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

/// Everything an output formatter needs from one state-resolution run.
pub struct FormattingContext<'a> {
    /// Parsed command-line arguments.
    pub args: &'a Args,
    /// Every loaded event, by event ID.
    pub events_map: &'a HashMap<String, LeanEvent>,
    /// The original JSON of each event, by event ID.
    pub raw_map: &'a HashMap<String, rezzy::JsonValue>,
    /// Forward extremities of the event DAG.
    pub heads: &'a [String],
    /// Resolved state: `(type, state_key)` to event ID.
    pub final_state_map: &'a ResolvedState,
    /// Event IDs of the resolved state.
    pub resolved_state_list: &'a [String],
    /// Event IDs in the auth chain of the resolved state.
    pub auth_chain_ids: &'a [String],
    /// Auth-event graph over the loaded events.
    pub auth_graph: &'a rezzy::auth::roaring::AuthGraph,
    /// State resolution algorithm used.
    pub version: StateResVersion,
    /// Rules selected from the declared room version.
    pub rules: crate::utils::RulesSelection,
    /// Room version inferred from the input, if any.
    pub room_version: Option<&'a str>,
    /// Wall-clock time spent resolving.
    pub duration: std::time::Duration,
    /// Number of events loaded.
    pub event_count: usize,
    /// Stream ordering recovered from a provenance sidecar, if one was usable.
    pub stream_order: Option<&'a StreamOrderIndex>,
}

use rezzy::hamt::{
    build_hamt, diff_hamt_nodes, persist_mutation, persist_mutations, HamtNode,
    PersistedInternalNode, StructuralHash,
};

fn format_structural_hash(hash: &StructuralHash) -> String {
    let mut s = String::with_capacity(64);
    for b in hash {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Output of a live event walk over the DAG.
pub struct HamtLiveWalkOutput {
    /// Root handles produced by the walk.
    pub roots: Vec<rezzy::JsonValue>,
    /// HAMT nodes produced by the walk.
    pub nodes: Vec<rezzy::JsonValue>,
    /// Checkpoints recorded during the walk.
    pub checkpoints: Vec<rezzy::JsonValue>,
}

type StateLeaf = ((EventType, String), String);
type StateHamt = std::sync::Arc<HamtNode<(EventType, String), String>>;
type HamtResolver = fn(&StructuralHash) -> Result<StateHamt, std::convert::Infallible>;

fn leaves_json(leaves: &[StateLeaf]) -> Vec<rezzy::JsonValue> {
    leaves
        .iter()
        .map(|((etype, skey), eid)| {
            rezzy::json!({
                "type": etype.as_str(),
                "state_key": skey,
                "event_id": eid,
            })
        })
        .collect()
}

fn decoded_node_json(node_hash: &StructuralHash, encoded: &[u8]) -> Option<rezzy::JsonValue> {
    let decoded =
        PersistedInternalNode::<(EventType, String), String>::decode_v1_unverified(encoded).ok()?;
    let children = decoded
        .child_hashes
        .iter()
        .map(format_structural_hash)
        .collect::<Vec<_>>();
    Some(rezzy::json!({
        "hash": format_structural_hash(node_hash),
        "datamap": decoded.datamap,
        "nodemap": decoded.nodemap,
        "leaves": leaves_json(&decoded.leaves),
        "children": children,
    }))
}

fn hamt_to_state_map(root: &StateHamt) -> SharedStateMap {
    let mut map = ResolvedState::new();
    let mut no_resolver: HamtResolver = |_h| unreachable!();
    root.visit_entries(&mut no_resolver, &mut |key, event_id| {
        map.insert(key.clone(), event_id.clone());
        Ok::<(), std::convert::Infallible>(())
    })
    .expect("materialized state HAMT must traverse successfully");
    std::sync::Arc::new(map)
}

/// Run an incremental HAMT-backed live walk over DAG events.
///
/// # Panics
///
/// Panics if an in-memory HAMT cannot be fully traversed (for example, it
/// contains an unresolved lazy child or malformed node), or if persisting a
/// mutation generated by this walk fails.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn run_hamt_live_walk(ctx: &FormattingContext<'_>) -> HamtLiveWalkOutput {
    let debug = ctx.args.debug;
    let total = ctx.event_count;
    let progress_interval = if debug { 10_000 } else { 50_000 };
    if debug {
        eprintln!("[DEBUG] hamt walk: walking {total} events...");
    }
    let overall_start = std::time::Instant::now();

    let tie_break = if ctx.args.tie_break.is_empty() {
        DEFAULT_TIE_BREAK.as_slice()
    } else {
        ctx.args.tie_break.as_slice()
    };
    // Borrow the loaded events rather than cloning every LeanEvent (including
    // its content JSON) just to index them by emission order.
    let raw_events: Vec<&LeanEvent> = ctx.events_map.values().collect();
    let order = reorder_by_kahn(&raw_events, tie_break, ctx.stream_order);
    // Built once over the whole room and reused for every fork: the per-fork
    // context is transitively auth-closed, so restricting this index's forward
    // reachability to it is exact (see `resolve_state_maps_with_reachability`).
    let reachability =
        rezzy::resolve::reachability::RangePrefilterReachability::<String>::build(ctx.events_map);
    let mut resolve_caches = rezzy::ForkResolveCaches::<String, rezzy::JsonValue>::new(ctx.version);

    let structural_key: &[u8] = ctx
        .args
        .room
        .as_deref()
        .map(str::as_bytes)
        .or_else(|| {
            ctx.events_map
                .values()
                .find_map(|e| e.room_id.as_deref())
                .map(str::as_bytes)
        })
        .unwrap_or(b"");

    let empty_root = build_hamt::<(EventType, String), String, _>(structural_key, []);

    let mut child_citations: HashMap<&str, usize> = HashMap::new();
    for &i in &order {
        let ev = raw_events[i];
        let mut seen_prevs = std::collections::HashSet::new();
        for prev in &ev.prev_events {
            if seen_prevs.insert(prev.as_str()) {
                let citations = child_citations.entry(prev.as_str()).or_default();
                *citations = citations.saturating_add(1);
            }
        }
    }

    let need_nodes = matches!(ctx.args.format, OutputFormat::Hamt);
    let mut roots_map: HashMap<String, StateHamt> = HashMap::new();
    let mut root_hashes_map: HashMap<String, String> = HashMap::new();
    // Resolved-state view kept alongside each live frontier root, so a root
    // that participates in several merges is extracted from its HAMT once.
    // Evicted together with `roots_map` when its citation count hits zero.
    let mut state_map_cache: HashMap<String, SharedStateMap> = HashMap::new();
    let empty_state: SharedStateMap = std::sync::Arc::new(ResolvedState::new());

    let mut seen_node_hashes: std::collections::HashSet<StructuralHash> =
        std::collections::HashSet::new();
    let mut unique_nodes = Vec::new();
    let mut roots_json = Vec::new();
    let mut checkpoints = Vec::new();

    let mut fork_count: usize = 0;
    let mut fork_time = std::time::Duration::ZERO;
    let mut processed: usize = 0;

    let mut no_resolver: HamtResolver =
        |_h| unreachable!("in-memory HAMT nodes do not have unresolvable lazy references");

    let mut fork_cache: HashMap<Vec<StructuralHash>, (StateHamt, SharedStateMap)> = HashMap::new();

    for &i in &order {
        let ev = raw_events[i];
        processed = processed.saturating_add(1);
        if debug && processed.checked_rem(progress_interval) == Some(0) {
            eprintln!(
                "[DEBUG] hamt walk: {processed}/{total} events walked ({fork_count} forks resolved, {:.2?} spent in state-res) elapsed {:.2?}",
                fork_time,
                overall_start.elapsed()
            );
        }

        let base_root: std::sync::Arc<HamtNode<(EventType, String), String>>;
        let base_state: SharedStateMap;
        let mut parent_root_hashes: Vec<String> = Vec::with_capacity(ev.prev_events.len());

        for prev_id in &ev.prev_events {
            if let Some(hash) = root_hashes_map.get(prev_id) {
                parent_root_hashes.push(hash.clone());
            }
        }

        if ev.prev_events.is_empty() {
            base_root = empty_root.clone();
            base_state = empty_state.clone();
        } else if ev.prev_events.len() == 1 {
            let prev_id = &ev.prev_events[0];
            base_root = roots_map
                .get(prev_id)
                .cloned()
                .unwrap_or_else(|| empty_root.clone());
            base_state = state_map_cache
                .get(prev_id)
                .cloned()
                .unwrap_or_else(|| hamt_to_state_map(&base_root));
        } else {
            let mut parent_roots = Vec::new();
            let mut parent_states = Vec::new();
            for prev_id in &ev.prev_events {
                if let Some(prev_root) = roots_map.get(prev_id) {
                    let state = state_map_cache
                        .get(prev_id)
                        .cloned()
                        .unwrap_or_else(|| hamt_to_state_map(prev_root));
                    parent_roots.push(prev_root.clone());
                    parent_states.push(state);
                }
            }

            if parent_roots.is_empty() {
                base_root = empty_root.clone();
                base_state = empty_state.clone();
            } else if parent_roots.len() == 1 {
                base_root = parent_roots[0].clone();
                base_state = parent_states[0].clone();
            } else {
                let mut unique_parent_hashes: Vec<StructuralHash> =
                    parent_roots.iter().map(|r| r.structural_hash).collect();
                unique_parent_hashes.sort_unstable();
                unique_parent_hashes.dedup();

                if unique_parent_hashes.len() == 1 {
                    base_root = parent_roots[0].clone();
                    base_state = parent_states[0].clone();
                } else if let Some((cached_root, cached_state)) =
                    fork_cache.get(&unique_parent_hashes)
                {
                    base_root = cached_root.clone();
                    base_state = cached_state.clone();
                } else {
                    let t = std::time::Instant::now();
                    let resolved_state = crate::utils::with_selected_rules!(ctx.rules, rules =>
                        resolve_parent_states_with_rules(
                            rules,
                            &parent_states,
                            ctx.events_map,
                            ctx.version,
                            &reachability,
                            &mut resolve_caches,
                        )
                    );
                    let elapsed = t.elapsed();
                    fork_count = fork_count.saturating_add(1);
                    fork_time = fork_time.saturating_add(elapsed);
                    if debug && elapsed.as_millis() > 50 {
                        eprintln!(
                            "[DEBUG] hamt walk: slow fork resolve at {} ({} parents) took {elapsed:.2?}",
                            ev.event_id,
                            parent_states.len()
                        );
                    }

                    // State resolution considers all parents, but for the incremental
                    // HAMT mutation we pick parent_roots[0] as our structural base.
                    // To guarantee correctness regardless of which parent contributed
                    // winning keys or deletions, we compute the full delta between the
                    // resolved state map and parent_states[0] (insertions, updates,
                    // and deletions) and apply those mutations to parent_roots[0].
                    let parent_0_state = &parent_states[0];
                    let mut diff_mutations = Vec::new();
                    for (k, v) in resolved_state.iter() {
                        if parent_0_state.get(k) != Some(v) {
                            diff_mutations.push((k.clone(), Some(v.clone())));
                        }
                    }
                    for (k, _) in parent_0_state.iter() {
                        if !resolved_state.contains_key(k) {
                            diff_mutations.push((k.clone(), None));
                        }
                    }

                    if diff_mutations.is_empty() {
                        base_root = parent_roots[0].clone();
                    } else {
                        let (mutated_root, _displaced, created) = persist_mutations(
                            &parent_roots[0],
                            structural_key,
                            diff_mutations,
                            &mut no_resolver,
                        )
                        .expect("persist diff mutations");

                        base_root = mutated_root;

                        if need_nodes {
                            for (node_hash, encoded_bytes) in created {
                                if seen_node_hashes.insert(node_hash) {
                                    if let Some(node) =
                                        decoded_node_json(&node_hash, &encoded_bytes)
                                    {
                                        unique_nodes.push(node);
                                    }
                                }
                            }
                        }
                    }
                    base_state = resolved_state.clone();
                    fork_cache.insert(
                        unique_parent_hashes,
                        (base_root.clone(), base_state.clone()),
                    );
                }
            }
        }

        let new_root;
        let new_state: SharedStateMap;

        if let Some(state_key) = &ev.state_key {
            let key = (EventType::from(ev.event_type.clone()), state_key.clone());
            let (mutated_root, _displaced, created) = persist_mutation(
                &base_root,
                structural_key,
                key.clone(),
                Some(ev.event_id.clone()),
                &mut no_resolver,
            )
            .expect("persist mutation");

            new_root = mutated_root;

            let mut updated = (*base_state).clone();
            updated.insert(key, ev.event_id.clone());
            new_state = std::sync::Arc::new(updated);

            if need_nodes {
                for (node_hash, encoded_bytes) in created {
                    if seen_node_hashes.insert(node_hash) {
                        if let Some(node) = decoded_node_json(&node_hash, &encoded_bytes) {
                            unique_nodes.push(node);
                        }
                    }
                }
            }
        } else {
            new_root = base_root.clone();
            new_state = base_state.clone();
        }

        let new_root_hash_str = format_structural_hash(&new_root.structural_hash);
        root_hashes_map.insert(ev.event_id.clone(), new_root_hash_str.clone());
        let delta_base = ev
            .prev_events
            .first()
            .and_then(|id| roots_map.get(id))
            .cloned()
            .unwrap_or_else(|| base_root.clone());

        // Live-frontier GC: only retain active Arc<HamtNode> in roots_map while
        // unvisited child events in the DAG cite this event.
        let remaining_citations = child_citations
            .get(ev.event_id.as_str())
            .copied()
            .unwrap_or(0);
        if remaining_citations > 0 {
            roots_map.insert(ev.event_id.clone(), new_root.clone());
            state_map_cache.insert(ev.event_id.clone(), new_state);
        }

        // Decrement citation counts for parents and evict retired roots.
        let mut seen_prevs = std::collections::HashSet::new();
        for prev in &ev.prev_events {
            if seen_prevs.insert(prev.as_str()) {
                if let Some(count) = child_citations.get_mut(prev.as_str()) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        roots_map.remove(prev.as_str());
                        state_map_cache.remove(prev.as_str());
                    }
                }
            }
        }

        roots_json.push(rezzy::json!({
            "event_id": &ev.event_id,
            "root_hash": &new_root_hash_str,
            "parent_root": parent_root_hashes.first().cloned(),
            "parent_roots": &parent_root_hashes,
        }));

        let mut deltas = Vec::new();
        if ev.prev_events.is_empty() {
            new_root
                .visit_entries(&mut no_resolver, &mut |key, event_id| {
                    deltas.push(rezzy::json!({
                        "type": &key.0,
                        "state_key": &key.1,
                        "event_id": event_id,
                    }));
                    Ok::<(), std::convert::Infallible>(())
                })
                .expect("materialized state HAMT must traverse successfully");
        } else if let Ok((added, removed)) =
            diff_hamt_nodes(&delta_base, &new_root, &mut no_resolver)
        {
            let added_keys: std::collections::HashSet<&(EventType, String)> =
                added.iter().map(|(k, _)| k).collect();
            for (key, event_id) in &added {
                deltas.push(rezzy::json!({
                    "type": key.0.as_str(),
                    "state_key": &key.1,
                    "event_id": event_id,
                }));
            }
            for (key, _) in &removed {
                if !added_keys.contains(key) {
                    deltas.push(rezzy::json!({
                        "type": key.0.as_str(),
                        "state_key": &key.1,
                        "event_id": rezzy::JsonValue::Null,
                    }));
                }
            }
        }

        checkpoints.push(rezzy::json!({
            "hash": &new_root_hash_str,
            "parent": parent_root_hashes.first().cloned(),
            "event_id": &ev.event_id,
            "deltas": deltas,
        }));
    }

    if debug {
        eprintln!(
            "[DEBUG] hamt walk: done. {processed} events walked, {fork_count} forks resolved via state-res ({:.2?} total), overall {:.2?}",
            fork_time,
            overall_start.elapsed()
        );
    }

    HamtLiveWalkOutput {
        roots: roots_json,
        nodes: unique_nodes,
        checkpoints,
    }
}

/// Format the output for HAMT roots and unique nodes.
#[must_use]
pub fn format_hamt_output(ctx: &FormattingContext<'_>) -> rezzy::JsonValue {
    if ctx.event_count == 0 || ctx.events_map.is_empty() {
        return rezzy::json!({
            "roots": [],
            "nodes": []
        });
    }
    let walk = run_hamt_live_walk(ctx);
    rezzy::json!({
        "roots": walk.roots,
        "nodes": walk.nodes,
    })
}

/// Format the output for deltas.
#[must_use]
pub fn format_deltas_output(ctx: &FormattingContext<'_>) -> rezzy::JsonValue {
    if ctx.event_count == 0 || ctx.events_map.is_empty() {
        return rezzy::json!([]);
    }
    let walk = run_hamt_live_walk(ctx);
    rezzy::json!(walk.checkpoints)
}

/// Compute the roots of the components.
#[must_use]
pub fn compute_component_roots(
    events_map: &HashMap<String, LeanEvent, impl std::hash::BuildHasher>,
    include_prev: bool,
    include_auth: bool,
) -> Vec<String> {
    let mut component_roots = Vec::new();
    if !events_map.is_empty() {
        let mut parent: Vec<usize> = (0..events_map.len()).collect();
        let index_to_ev: Vec<&LeanEvent> = events_map.values().collect();
        let id_to_index = rezzy::index_by_event_id(index_to_ev.iter().copied());
        let find_root = |mut node: usize, parent: &mut Vec<usize>| -> usize {
            while parent[node] != node {
                parent[node] = parent[parent[node]];
                node = parent[node];
            }
            node
        };
        let union_nodes = |u: usize, v: usize, parent: &mut Vec<usize>| {
            let root_u = find_root(u, parent);
            let root_v = find_root(v, parent);
            if root_u != root_v {
                parent[root_u] = root_v;
            }
        };

        for ev in events_map.values() {
            if let Some(&u) = id_to_index.get(ev.event_id.as_str()) {
                if include_prev {
                    for prev in &ev.prev_events {
                        if let Some(&v) = id_to_index.get(prev.as_str()) {
                            union_nodes(u, v, &mut parent);
                        }
                    }
                }
                if include_auth {
                    for auth in &ev.auth_events {
                        if let Some(&v) = id_to_index.get(auth.as_str()) {
                            union_nodes(u, v, &mut parent);
                        }
                    }
                }
            }
        }
        let mut comp_roots_map: HashMap<usize, &LeanEvent> = HashMap::new();
        for (i, &ev) in index_to_ev.iter().enumerate() {
            let u = find_root(i, &mut parent);
            comp_roots_map
                .entry(u)
                .and_modify(|e| {
                    if ev.depth < e.depth || (ev.depth == e.depth && ev.event_id < e.event_id) {
                        *e = ev;
                    }
                })
                .or_insert(ev);
        }
        component_roots = comp_roots_map
            .values()
            .map(|e| e.event_id.clone())
            .collect();
        component_roots.sort();
    }
    component_roots
}

/// Format the summary output.
pub fn format_summary_output(ctx: &FormattingContext<'_>) -> rezzy::JsonValue {
    let mut state_entries: Vec<rezzy::JsonValue> = Vec::new();
    let mut members: HashMap<String, Vec<rezzy::JsonValue>> = HashMap::new();

    for ((typ, sk), eid) in ctx.final_state_map {
        let ev = ctx.events_map.get(eid);
        if typ.as_str() == "m.room.member" {
            let membership = ev
                .and_then(|e| e.content.get("membership"))
                .and_then(|m| m.as_str())
                .unwrap_or("unknown");
            let displayname = ev
                .and_then(|e| e.content.get("displayname"))
                .and_then(|d| d.as_str())
                .unwrap_or("");
            members
                .entry(membership.to_string())
                .or_default()
                .push(rezzy::json!({
                    "user_id": sk,
                    "displayname": displayname,
                    "event_id": eid,
                    "depth": ev.map_or(0, |e| e.depth),
                }));
        } else {
            state_entries.push(rezzy::json!({
                "type": typ,
                "state_key": sk,
                "event_id": eid,
                "sender": ev.map_or("?", |e| e.sender.as_str()),
                "depth": ev.map_or(0, |e| e.depth),
            }));
        }
    }

    state_entries.sort_by(|a, b| {
        let ta = a["type"].as_str().unwrap_or("");
        let tb = b["type"].as_str().unwrap_or("");
        ta.cmp(tb).then_with(|| {
            let sa = a["state_key"].as_str().unwrap_or("");
            let sb = b["state_key"].as_str().unwrap_or("");
            sa.cmp(sb)
        })
    });

    for list in members.values_mut() {
        list.sort_by(|a, b| {
            let ua = a["user_id"].as_str().unwrap_or("");
            let ub = b["user_id"].as_str().unwrap_or("");
            ua.cmp(ub)
        });
    }

    let membership_order = ["join", "invite", "knock", "leave", "ban"];
    let mut membership_obj = rezzy::JsonObject::new();
    for status in &membership_order {
        if let Some(list) = members.get(*status) {
            membership_obj.insert(
                (*status).to_string(),
                rezzy::json!({
                    "count": list.len(),
                    "users": list
                }),
            );
        }
    }
    for (status, list) in &members {
        if !membership_order.contains(&status.as_str()) {
            membership_obj.insert(
                status.clone(),
                rezzy::json!({
                    "count": list.len(),
                    "users": list
                }),
            );
        }
    }

    let min_depth = ctx.events_map.values().map(|e| e.depth).min().unwrap_or(0);
    let max_depth = ctx.events_map.values().map(|e| e.depth).max().unwrap_or(0);
    let root_event_id = root_event_id_of(ctx.events_map.values());

    let component_roots_prev = compute_component_roots(ctx.events_map, true, false);
    let component_roots_auth = compute_component_roots(ctx.events_map, false, true);
    let component_roots_union = compute_component_roots(ctx.events_map, true, true);

    rezzy::json!({
        "status": "success",
        "version": ctx.version,
        "duration_ms": ctx.duration.as_millis(),
        "total_events": ctx.event_count,
        "resolved_state_size": state_entries.len().saturating_add(members.values().map(std::vec::Vec::len).sum::<usize>()),
        "auth_chain_size": ctx.auth_chain_ids.len(),
        "min_depth": min_depth,
        "max_depth": max_depth,
        "root_event_id": root_event_id,
        "n_components": component_roots_union.len(),
        "n_components_prev": component_roots_prev.len(),
        "n_components_auth": component_roots_auth.len(),
        "component_roots_prev": component_roots_prev,
        "heads": ctx.heads,
        "membership": membership_obj,
        "state": state_entries
    })
}

fn format_resolve_state_output(ctx: &FormattingContext<'_>) -> rezzy::JsonValue {
    let resolved_state: Vec<rezzy::JsonValue> = resolved_state_entries(ctx.final_state_map)
        .into_iter()
        .map(|entry| {
            rezzy::json!({
                "type": entry.event_type,
                "state_key": entry.state_key,
                "event_id": entry.event_id,
            })
        })
        .collect();

    rezzy::json!({
        "status": "success",
        "format": "resolve_state",
        "resolved_state": resolved_state,
    })
}

/// Get a user's display name.
#[must_use]
pub fn get_user_displayname(
    user_id: &str,
    displaynames: &HashMap<String, String, impl std::hash::BuildHasher>,
) -> String {
    displaynames.get(user_id).cloned().unwrap_or_else(|| {
        user_id
            .split(':')
            .next()
            .unwrap_or(user_id)
            .trim_start_matches('@')
            .to_string()
    })
}

/// Format an event description.
#[must_use]
pub fn format_event_description(
    ev: &LeanEvent,
    sender: &str,
    displaynames: &HashMap<String, String, impl std::hash::BuildHasher>,
) -> Option<String> {
    match ev.event_type.as_str() {
        "m.room.create" => Some(format!("{sender} sent m.room.create state event")),
        "m.room.member" => {
            let membership = ev
                .content
                .get("membership")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            let target =
                get_user_displayname(ev.state_key.as_deref().unwrap_or_default(), displaynames);
            let reason = ev
                .content
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            match membership {
                "join" => Some(format!("joined the room — {target}")),
                "leave" if ev.state_key.as_ref() == Some(&ev.sender) => {
                    Some(format!("left the room — {target}"))
                }
                "leave" => Some(format!(
                    "{} kicked {}{}",
                    sender,
                    target,
                    if reason.is_empty() {
                        String::new()
                    } else {
                        format!(" {reason}")
                    }
                )),
                "ban" => Some(format!(
                    "{} banned {}{}",
                    sender,
                    target,
                    if reason.is_empty() {
                        String::new()
                    } else {
                        format!(" {reason}")
                    }
                )),
                "invite" => Some(format!("{sender} invited {target}")),
                "knock" => Some(format!("knocked — {target}")),
                _ => Some(format!(
                    "{sender} set {target}'s membership to {membership}"
                )),
            }
        }
        "m.room.message" => {
            let body = ev
                .content
                .get("body")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let msgtype = ev
                .content
                .get("msgtype")
                .and_then(|v| v.as_str())
                .unwrap_or("m.text");
            match msgtype {
                "m.text" | "m.notice" => Some(format!("{sender}: {body}")),
                "m.image" => Some(format!("{sender} sent an image")),
                "m.video" => Some(format!("{sender} sent a video")),
                "m.audio" => Some(format!("{sender} sent an audio file")),
                "m.file" => Some(format!("{sender} sent a file")),
                "m.emote" => Some(format!("* {sender} {body}")),
                _ => Some(format!("{sender} sent {msgtype}")),
            }
        }
        "m.room.name" => {
            let name = ev
                .content
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            Some(format!("{sender} changed room name to \"{name}\""))
        }
        "m.room.topic" => {
            let topic = ev
                .content
                .get("topic")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            Some(format!("{sender} changed room topic to \"{topic}\""))
        }
        "m.room.avatar" => Some(format!("{sender} changed room avatar")),
        "m.room.redaction" => Some(format!("{sender} redacted an event")),
        "m.reaction" => None,
        "m.sticker" => Some(format!("{sender} sent a sticker")),
        typ => Some(format!("{sender} sent {typ} state event")),
    }
}

/// Logs a redaction application report's outcomes to stderr under `--debug`.
fn log_redaction_report<Id: std::fmt::Display>(redaction_report: &RedactionReport<Id>) {
    for (rid, tid) in &redaction_report.applied {
        eprintln!("[INFO] redaction {rid} stripped {tid}");
    }
    for (rid, tid) in &redaction_report.skipped_unauthorized {
        eprintln!("[WARN] redaction {rid} rejected for {tid}: sender lacks authorization");
    }
    for (rid, tid) in &redaction_report.target_not_in_batch {
        eprintln!(
            "[WARN] redaction {rid} targets {tid}, absent from the input set; redaction deferred"
        );
    }
    for (rid, tid) in &redaction_report.failed_to_apply {
        eprintln!(
            "[WARN] redaction {rid} targets {tid}, present but failed to apply (e.g. already redacted by a cycle)"
        );
    }
}

/// Whether `args` selects an ordering that needs sidecar stream order.
#[must_use]
pub fn needs_stream_order(args: &Args) -> bool {
    matches!(args.format, OutputFormat::Timeline)
        && (args.timeline_order == TimelineOrder::Synapse
            || args
                .tie_break
                .iter()
                .copied()
                .any(OrderKey::needs_stream_order))
}

/// Whether the selected output format reads the original JSON events.
///
/// Summary, default, resolve-state and delta output are all derived from the
/// parsed [`LeanEvent`](rezzy::LeanEvent) map, so building a second map of every
/// raw event only costs memory and time.
#[must_use]
pub fn needs_raw_events(args: &Args) -> bool {
    matches!(args.format, OutputFormat::Events | OutputFormat::Federation)
        || needs_stream_order(args)
}

/// Load and validate the stream-order index for `--timeline-order synapse`.
///
/// An explicit `--metadata` path is fatal on error. Auto-discovered sibling
/// sidecars are best-effort: missing, mismatched, or conflicting entries are
/// counted and reported in one summary warning, and the caller falls back.
///
/// # Errors
/// Returns an error only when an explicit `--metadata` sidecar cannot be read.
pub fn load_stream_order<S1: std::hash::BuildHasher, S2: std::hash::BuildHasher>(
    args: &Args,
    events_map: &HashMap<String, LeanEvent, S1>,
    raw_map: &HashMap<String, rezzy::JsonValue, S2>,
    room_version: Option<&str>,
) -> Result<Option<StreamOrderIndex>, AppError> {
    let paths = sidecar_candidates(args);
    if paths.is_empty() {
        warn_once(
            args.quiet,
            "no provenance sidecar found; stream ordering unavailable",
        );
        return Ok(None);
    }

    let expected_room_id = raw_map
        .values()
        .find_map(|value| value.get("room_id").and_then(rezzy::JsonValue::as_str));
    let mut index = StreamOrderIndex::default();
    let mut tally = StreamOrderTally::default();
    for (path, aggregate_path) in &paths {
        let validated = validated_sidecar(
            args,
            path,
            aggregate_path.as_deref(),
            room_version,
            expected_room_id,
            &mut tally,
        )?;
        if let Some(sidecar) = validated {
            merge_stream_records(&sidecar, events_map, raw_map, &mut index, &mut tally);
        }
    }
    if index.is_empty() {
        warn_once(
            args.quiet,
            "provenance sidecar had no usable stream_ordering",
        );
        return Ok(None);
    }
    let StreamOrderTally {
        missing,
        mismatched,
        unbound,
        room_mismatch,
        ..
    } = tally;
    if missing > 0 || mismatched > 0 || room_mismatch > 0 || unbound > 0 {
        warn_once(
            args.quiet,
            &format!(
                "stream_ordering incomplete ({missing} missing/conflicting, {mismatched} payload/generation mismatch, {unbound} legacy unbound, {room_mismatch} room/version mismatch); those events sort after events with a known stream order"
            ),
        );
    }
    Ok(Some(index))
}

fn sidecar_candidates(args: &Args) -> Vec<(PathBuf, Option<PathBuf>)> {
    args.metadata.as_ref().map_or_else(
        || {
            args.input
                .iter()
                .filter(|path| {
                    path.extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"))
                })
                .map(|path| (provenance::sidecar_path(path), Some(path.clone())))
                .filter(|(path, _)| path.is_file())
                .collect()
        },
        |path| {
            let aggregate = (args.input.len() == 1).then(|| args.input[0].clone());
            vec![(path.clone(), aggregate)]
        },
    )
}

/// Issue counts accumulated while folding sidecar records into the index.
#[derive(Default)]
struct StreamOrderTally {
    missing: usize,
    mismatched: usize,
    unbound: usize,
    room_mismatch: usize,
    conflicting_stream_events: BTreeSet<String>,
}

fn validated_sidecar(
    args: &Args,
    path: &Path,
    aggregate_path: Option<&Path>,
    room_version: Option<&str>,
    expected_room_id: Option<&str>,
    tally: &mut StreamOrderTally,
) -> Result<Option<provenance::LoadedSidecar>, AppError> {
    let sidecar = if args.metadata.is_some() {
        provenance::load_sidecar(path)?
    } else {
        match provenance::load_sidecar(path) {
            Ok(sidecar) => sidecar,
            Err(error) => {
                warn_once(
                    args.quiet,
                    &format!("ignoring provenance sidecar {}: {error}", path.display()),
                );
                return Ok(None);
            }
        }
    };
    if room_version.is_some()
        && sidecar.room_version.is_some()
        && room_version != sidecar.room_version.as_deref()
    {
        tally.room_mismatch = tally.room_mismatch.saturating_add(1);
        return Ok(None);
    }
    if let Some(aggregate_path) = aggregate_path {
        match sidecar.aggregate_sha256.as_deref() {
            Some(expected) => match fs::read(aggregate_path) {
                Ok(bytes) if provenance::sha256_hex(&bytes) == expected => {}
                Ok(_) => {
                    tally.mismatched = tally.mismatched.saturating_add(1);
                    return Ok(None);
                }
                Err(error) => {
                    warn_once(
                        args.quiet,
                        &format!(
                            "cannot validate aggregate binding for {}: {error}",
                            aggregate_path.display()
                        ),
                    );
                    tally.mismatched = tally.mismatched.saturating_add(1);
                    return Ok(None);
                }
            },
            None => tally.unbound = tally.unbound.saturating_add(1),
        }
    }
    if expected_room_id.is_some()
        && sidecar
            .room_id
            .as_deref()
            .is_some_and(|id| Some(id) != expected_room_id)
    {
        tally.room_mismatch = tally.room_mismatch.saturating_add(1);
        return Ok(None);
    }
    Ok(Some(sidecar))
}

fn merge_stream_records<S1: std::hash::BuildHasher, S2: std::hash::BuildHasher>(
    sidecar: &provenance::LoadedSidecar,
    events_map: &HashMap<String, LeanEvent, S1>,
    raw_map: &HashMap<String, rezzy::JsonValue, S2>,
    index: &mut StreamOrderIndex,
    tally: &mut StreamOrderTally,
) {
    for event_id in events_map.keys() {
        let Some(record) = sidecar.events.get(event_id) else {
            tally.missing = tally.missing.saturating_add(1);
            continue;
        };
        if let Some(raw) = raw_map.get(event_id) {
            if let Ok(serialized) = rezzy::json::write_string_value(raw) {
                if provenance::sha256_id(serialized.as_bytes()) != record.payload_sha256 {
                    tally.mismatched = tally.mismatched.saturating_add(1);
                    continue;
                }
            }
        }
        match record.stream_ordering {
            Some(value) => {
                if tally.conflicting_stream_events.contains(event_id) {
                    continue;
                }
                if let Some(previous) = index.by_event.insert(event_id.clone(), value) {
                    if previous != value {
                        index.by_event.remove(event_id);
                        tally.conflicting_stream_events.insert(event_id.clone());
                    }
                }
            }
            None => tally.missing = tally.missing.saturating_add(1),
        }
    }
}

/// The shallowest event, with ties broken by event ID so the result does not
/// depend on map iteration order.
fn root_event_id_of<'a>(events: impl Iterator<Item = &'a LeanEvent>) -> &'a str {
    events
        .min_by(|a, b| {
            a.depth
                .cmp(&b.depth)
                .then_with(|| a.event_id.cmp(&b.event_id))
        })
        .map_or("", |e| e.event_id.as_str())
}

fn warn_once(quiet: bool, message: &str) {
    if !quiet {
        eprintln!("[WARN] {message}");
    }
}

/// Format the timeline output.
/// Render the timeline to a string, applying only authorized redactions.
fn render_timeline(ctx: &FormattingContext<'_>) -> String {
    let events = prepare_timeline_events(ctx);
    let order = match ctx.args.timeline_order {
        TimelineOrder::Causal => sort_timeline_causal(ctx.args, ctx.stream_order, &events),
        TimelineOrder::Synapse => sort_timeline_synapse(ctx.args, ctx.stream_order, &events),
    };
    render_timeline_events(ctx, &events, &order)
}

/// Render the timestamp-primary human view (`-f timeline-chronological`).
fn render_timeline_chronological(ctx: &FormattingContext<'_>) -> String {
    let mut events = prepare_timeline_events(ctx);
    sort_timeline_chronological(&mut events);
    let order: Vec<usize> = (0..events.len()).collect();
    render_timeline_events(ctx, &events, &order)
}

/// Room state keyed by `(type, state_key)`.
type State = RoomState<String, rezzy::JsonValue, String>;

fn apply_timeline_redactions_with_rules<'s, R: rezzy::basespec::rules::Rules>(
    _rules: R,
    events: &mut [LeanEvent],
    state_at: impl Fn(&String) -> Option<&'s State>,
    version: StateResVersion,
    room_version: &str,
) -> RedactionReport<String> {
    rezzy::auth::apply_authorized_redactions_with_state_at_with_rules::<
        R,
        String,
        LeanEvent,
        String,
        State,
    >(events, state_at, version, room_version)
}

/// Collect events and apply only authorized redactions.
fn prepare_timeline_events(ctx: &FormattingContext<'_>) -> Vec<LeanEvent> {
    // Owned copy of the events so the authorized redaction pass can mutate the
    // in-set targets in place.
    let mut sorted_events: Vec<LeanEvent> = ctx.events_map.values().cloned().collect();

    // Prefer the resolved `m.room.create` event's own `room_version` field
    // over `ctx.room_version` (a pre-resolution guess derived from the raw
    // input, before conflicts were settled). Fall back to `ctx.room_version`,
    // then "1", only when no create event made it into the resolved state.
    let create_room_version = ctx
        .final_state_map
        .get(&(EventType::from("m.room.create"), String::new()))
        .and_then(|eid| ctx.events_map.get(eid))
        .and_then(|ev| ev.content.get("room_version"))
        .and_then(|v| v.as_str());
    let room_version = create_room_version.or(ctx.room_version).unwrap_or("1");

    // Sort events by depth to ensure parent-before-child ordering for
    // incremental state building.
    sorted_events.sort_by(rezzy::LeanEvent::cmp_by_depth);

    // Build per-event room state along the DAG: an event's state is the merge of
    // its `prev_events`' post-states, so sibling branches never leak into each
    // other. Events are visited in depth order, which puts parents first for any
    // honest `depth`; a parent not yet visited is ignored.
    let mut state_at_event: HashMap<String, State> = HashMap::new();
    let mut state_after_event: HashMap<String, State> = HashMap::new();

    // Starting state for events with no known parent: the resolved create event.
    let mut base_state: State = RoomState::new();
    if let Some(create_ev) = ctx
        .final_state_map
        .get(&(EventType::from("m.room.create"), String::new()))
        .and_then(|create_eid| ctx.events_map.get(create_eid))
    {
        base_state.insert(
            (
                create_ev.event_type.clone(),
                create_ev.state_key.clone().unwrap_or_default(),
            ),
            create_ev.clone(),
        );
    }

    // One reachability index and one cache set serve every merge, instead of
    // rebuilding a subgraph over the whole event map per multi-parent event.
    let reachability =
        rezzy::resolve::reachability::RangePrefilterReachability::<String>::build(ctx.events_map);
    let mut resolve_caches = rezzy::ForkResolveCaches::<String, rezzy::JsonValue>::new(ctx.version);

    let rank = |ev: &LeanEvent| (ev.depth, ev.origin_server_ts, ev.event_id.clone());
    for ev in &sorted_events {
        let mut parents: Vec<&LeanEvent> = ev
            .prev_events
            .iter()
            .filter(|id| state_after_event.contains_key(*id))
            .filter_map(|id| ctx.events_map.get(id))
            .collect();
        parents.sort_by_key(|parent| rank(parent));
        let mut before: State = match parents.as_slice() {
            [] => base_state.clone(),
            [only] => state_after_event[&only.event_id].clone(),
            many => {
                // Several parents: run real state resolution over their
                // post-states, so conflicting power events are decided by the
                // room's algorithm rather than by depth or timestamp.
                let parent_maps: Vec<ResolvedState> = many
                    .iter()
                    .map(|parent| {
                        state_after_event[&parent.event_id]
                            .iter()
                            .map(|((event_type, state_key), event)| {
                                (
                                    (EventType::from(event_type.as_str()), state_key.clone()),
                                    event.event_id.clone(),
                                )
                            })
                            .collect()
                    })
                    .collect();
                crate::utils::with_selected_rules!(ctx.rules, r =>
                    rezzy::resolve_state_maps_cached_with(
                        r,
                        &parent_maps,
                        ctx.events_map,
                        ctx.version,
                        &reachability,
                        &mut resolve_caches,
                    )
                )
                .iter()
                .filter_map(|((event_type, state_key), event_id)| {
                    ctx.events_map.get(event_id).map(|event| {
                        (
                            (event_type.as_str().to_owned(), state_key.clone()),
                            event.clone(),
                        )
                    })
                })
                .collect()
            }
        };
        // Record state at this event's prev_events (before applying this event).
        state_at_event.insert(ev.event_id.clone(), before.clone());

        // Rejected events never enter state; soft-failed ones still do, as in
        // state resolution.
        if let (Some(state_key), false) = (&ev.state_key, ev.rejected) {
            before.insert((ev.event_type.clone(), state_key.clone()), ev.clone());
        }
        state_after_event.insert(ev.event_id.clone(), before);
    }

    // Apply redactions using per-redaction state at each redaction's prev_events.
    let redaction_report = if sorted_events.iter().any(LeanEvent::is_redaction) {
        crate::utils::with_selected_rules!(ctx.rules, rules =>
            apply_timeline_redactions_with_rules(
                rules,
                &mut sorted_events,
                |redaction_id| state_at_event.get(redaction_id),
                ctx.version,
                room_version,
            )
        )
    } else {
        RedactionReport::default()
    };

    if ctx.args.debug {
        log_redaction_report(&redaction_report);
    }

    sorted_events
}

/// Kahn causal order; the ready queue uses `--tie-break` (default
/// `origin_server_ts,matrix_depth,event_id`). Stream-order key components are
/// dropped with a warning when no sidecar supplied them.
#[must_use]
fn sort_timeline_causal(
    args: &Args,
    stream: Option<&StreamOrderIndex>,
    events: &[LeanEvent],
) -> Vec<usize> {
    let requested: Vec<OrderKey> = if args.tie_break.is_empty() {
        DEFAULT_TIE_BREAK.to_vec()
    } else {
        args.tie_break.clone()
    };
    let mut ready_keys: Vec<OrderKey> = Vec::with_capacity(requested.len());
    let mut dropped_stream = false;
    for key in requested {
        if key.needs_stream_order() && stream.is_none() {
            dropped_stream = true;
            continue;
        }
        ready_keys.push(key);
    }
    if ready_keys.is_empty() {
        ready_keys.push(OrderKey::EventId);
    }
    if dropped_stream {
        warn_once(
            args.quiet,
            "stream_ordering unavailable; dropping it from --tie-break",
        );
    }
    reorder_by_kahn(events, &ready_keys, stream)
}

/// Synapse-like causal order: `matrix_depth, stream_ordering, event_id`
/// (`SYNAPSE_TIE_BREAK`), still routed through Kahn so parents always precede
/// children even when the supplied `depth` is untrusted or inconsistent.
///
/// Events without a known stream order sort after those with one at the same
/// depth; the missing component is a sentinel, never a substituted timestamp.
#[must_use]
fn sort_timeline_synapse(
    args: &Args,
    stream: Option<&StreamOrderIndex>,
    events: &[LeanEvent],
) -> Vec<usize> {
    let fallbacks = events
        .iter()
        .filter(|event| {
            stream
                .and_then(|index| index.get(&event.event_id))
                .is_none()
        })
        .count();
    if fallbacks > 0 {
        warn_once(
            args.quiet,
            &format!(
                "{fallbacks} event(s) had no stream_ordering; sorted after those with one (matrix_depth, event_id)"
            ),
        );
    }
    reorder_by_kahn(events, &SYNAPSE_TIE_BREAK, stream)
}

/// Timestamp-primary human view: `origin_server_ts, matrix_depth, event_id`.
///
/// Deliberately *not* causal: use `-f timeline` for parent-before-child order.
fn sort_timeline_chronological(events: &mut [LeanEvent]) {
    events.sort_by(|a, b| {
        a.origin_server_ts
            .cmp(&b.origin_server_ts)
            .then(a.depth.cmp(&b.depth))
            .then(a.event_id.cmp(&b.event_id))
    });
}

/// Compute the parent-before-child (Kahn) order of `events`, returning indices
/// into `events` in emission order. `keys` orders only the currently-ready
/// frontier; a requested stream component that is unknown for an event becomes
/// [`MISSING_STREAM_ORDER`] rather than a timestamp.
#[must_use]
fn reorder_by_kahn<E>(
    events: &[E],
    keys: &[OrderKey],
    stream: Option<&StreamOrderIndex>,
) -> Vec<usize>
where
    E: Borrow<LeanEvent>,
{
    let mut augmented_keys = keys.to_vec();
    if !augmented_keys.contains(&OrderKey::EventId) {
        augmented_keys.push(OrderKey::EventId);
    }
    let ids: Vec<String> = events
        .iter()
        .map(|event| event.borrow().event_id.clone())
        .collect();
    let parents: Vec<Vec<String>> = events
        .iter()
        .map(|event| event.borrow().prev_events.clone())
        .collect();
    let order_keys: Vec<Vec<KeyValue>> = events
        .iter()
        .map(|event| {
            let event = event.borrow();
            let stream_value = stream
                .and_then(|index| index.get(&event.event_id))
                .unwrap_or(MISSING_STREAM_ORDER);
            build_key(
                &augmented_keys,
                &event.event_id,
                event.depth,
                event.origin_server_ts,
                stream_value,
            )
        })
        .collect();
    kahn_order_by(&ids, &parents, &order_keys)
}

fn render_timeline_events(
    ctx: &FormattingContext<'_>,
    events: &[LeanEvent],
    order: &[usize],
) -> String {
    let mut displaynames: HashMap<String, String> = HashMap::new();
    for &i in order {
        let ev = &events[i];
        if ev.event_type == "m.room.member" {
            if let Some(dn) = ev.content.get("displayname").and_then(|v| v.as_str()) {
                if !dn.is_empty() {
                    displaynames.insert(ev.state_key.clone().unwrap_or_default(), dn.to_string());
                }
            }
        }
    }

    let mut output = String::new();
    let mut last_date = String::new();

    for &i in order {
        let ev = &events[i];
        let sender = get_user_displayname(&ev.sender, &displaynames);
        let Some(desc) = format_event_description(ev, &sender, &displaynames) else {
            continue;
        };
        let desc = if ev.soft_fail {
            // Hide soft-failed and rejected events from the default timeline;
            // only surface them under --debug, flagged, as they're diagnostic.
            if !ctx.args.debug {
                continue;
            }
            format!("[SOFT-FAIL] {desc}")
        } else if ev.rejected {
            if !ctx.args.debug {
                continue;
            }
            format!("[REJECTED] {desc}")
        } else {
            desc
        };

        let ts_ms = ev.origin_server_ts;
        let Ok(ts_secs) = i64::try_from(ts_ms / 1000) else {
            // Keep malformed/unrepresentable timestamps from crashing output.
            continue;
        };
        let time_of_day =
            u64::try_from((ts_secs.wrapping_rem(86_400).wrapping_add(86_400)).wrapping_rem(86_400))
                .unwrap();
        let hours = time_of_day / 3_600;
        let minutes = (time_of_day % 3_600) / 60;
        let days = ts_secs.div_euclid(86_400);

        let (y, m, d) = epoch_days_to_ymd(days);
        let month_names = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let month_str = month_names
            .get(m.saturating_sub(1) as usize)
            .unwrap_or(&"???");
        let ampm = if hours < 12 { "AM" } else { "PM" };
        let h12 = if hours == 0 {
            12
        } else if hours > 12 {
            hours.wrapping_sub(12)
        } else {
            hours
        };
        let date = format!("{d} {month_str} {y} {h12:02}:{minutes:02} {ampm}");

        if date != last_date {
            if !last_date.is_empty() {
                output.push('\n');
            }
            last_date.clone_from(&date);
        }

        output.push_str(&desc);
        output.push('\n');
        output.push_str(&date);
        output.push('\n');
    }

    output
}

/// Format the timeline output, printing the rendered timeline to stderr.
#[must_use]
pub fn format_timeline_output(ctx: &FormattingContext<'_>) -> rezzy::JsonValue {
    eprint!("{}", render_timeline(ctx));
    rezzy::json!({
        "status": "success",
        "format": "timeline",
        "order": format_name(ctx.args.timeline_order),
        "events": ctx.event_count
    })
}

#[must_use]
/// Prints the timestamp-ordered timeline to stderr and returns its summary as JSON.
pub fn format_timeline_chronological_output(ctx: &FormattingContext<'_>) -> rezzy::JsonValue {
    eprint!("{}", render_timeline_chronological(ctx));
    rezzy::json!({
        "status": "success",
        "format": "timeline-chronological",
        "events": ctx.event_count
    })
}

const fn format_name(order: TimelineOrder) -> &'static str {
    match order {
        TimelineOrder::Causal => "causal",
        TimelineOrder::Synapse => "synapse",
    }
}

/// Format the main CLI output.
#[must_use]
pub fn format_cli_output(ctx: &FormattingContext<'_>) -> rezzy::JsonValue {
    match ctx.args.format {
        OutputFormat::Deltas => format_deltas_output(ctx),
        OutputFormat::Summary => format_summary_output(ctx),
        OutputFormat::ResolveState => format_resolve_state_output(ctx),
        OutputFormat::Timeline => format_timeline_output(ctx),
        OutputFormat::TimelineChronological => format_timeline_chronological_output(ctx),
        OutputFormat::Events => {
            let mut state_events: Vec<&rezzy::JsonValue> = ctx
                .resolved_state_list
                .iter()
                .filter_map(|id| ctx.raw_map.get(id))
                .collect();
            state_events.sort_by(|a, b| {
                let a_ev = a
                    .get("event_id")
                    .and_then(|id| id.as_str())
                    .and_then(|id| ctx.events_map.get(id));
                let b_ev = b
                    .get("event_id")
                    .and_then(|id| id.as_str())
                    .and_then(|id| ctx.events_map.get(id));

                let a_depth = a_ev.map_or(0, |e| e.depth);
                let b_depth = b_ev.map_or(0, |e| e.depth);

                a_depth.cmp(&b_depth).then_with(|| {
                    let a_id = a_ev.map_or("", |e| e.event_id.as_str());
                    let b_id = b_ev.map_or("", |e| e.event_id.as_str());
                    a_id.cmp(b_id)
                })
            });
            rezzy::json!(state_events)
        }
        OutputFormat::Federation => {
            let state_events: Vec<&rezzy::JsonValue> = ctx
                .resolved_state_list
                .iter()
                .filter_map(|id| ctx.raw_map.get(id))
                .collect();
            let auth_chain_events: Vec<&rezzy::JsonValue> = ctx
                .auth_chain_ids
                .iter()
                .filter_map(|id| ctx.raw_map.get(id))
                .collect();

            rezzy::json!({
                "origin": &ctx.args.origin,
                "state": state_events,
                "auth_chain": auth_chain_events
            })
        }
        OutputFormat::Hamt => format_hamt_output(ctx),
        OutputFormat::Default => {
            let (membership, other_state_keys) = membership_counts(ctx);
            rezzy::json!({
                "status": "success",
                "version": ctx.version,
                "duration_ms": ctx.duration.as_millis(),
                "resolved_state_size": ctx.resolved_state_list.len(),
                "joined_members": membership.get("join").copied().unwrap_or(0),
                "membership": membership
                    .iter()
                    .map(|(k, v)| (k.clone(), rezzy::json!(*v)))
                    .collect::<BTreeMap<String, rezzy::JsonValue>>(),
                "other_state_keys": other_state_keys,
                "auth_chain_size": ctx.auth_chain_ids.len(),
                "state_event_ids": ctx.resolved_state_list
            })
        }
    }
}

/// Count resolved `m.room.member` keys by membership, plus the non-member keys.
fn membership_counts(ctx: &FormattingContext<'_>) -> (BTreeMap<String, usize>, usize) {
    let mut membership: BTreeMap<String, usize> = BTreeMap::new();
    let mut other = 0usize;
    for ((typ, _), eid) in ctx.final_state_map {
        if typ.as_str() == "m.room.member" {
            let m = ctx
                .events_map
                .get(eid)
                .and_then(|e| e.content.get("membership"))
                .and_then(|m| m.as_str())
                .unwrap_or("unknown");
            let n = membership.entry(m.to_string()).or_default();
            *n = n.saturating_add(1);
        } else {
            other = other.saturating_add(1);
        }
    }
    (membership, other)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    fn build_auth_graph(
        events_map: &HashMap<String, LeanEvent>,
    ) -> rezzy::auth::roaring::AuthGraph {
        rezzy::auth::roaring::AuthGraph::build(events_map)
    }

    fn test_args(format: OutputFormat) -> Args {
        Args {
            input: Vec::new(),
            room: None,
            homeserver: None,
            token: None,
            output: None,
            state_res: None,
            format,
            debug: false,
            quiet: false,
            exact: false,
            at: None,
            check: false,
            origin: String::from("matrix.org"),
            timeline_order: TimelineOrder::default(),
            tie_break: Vec::new(),
            timeline_order_explicit: false,
            metadata: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    const fn formatting_context<'a>(
        room_version: Option<&'a str>,
        duration: std::time::Duration,
        event_count: usize,
        args: &'a Args,
        events_map: &'a HashMap<String, LeanEvent>,
        raw_map: &'a HashMap<String, rezzy::JsonValue>,
        heads: &'a [String],
        final_state_map: &'a ResolvedState,
        resolved_state_list: &'a [String],
        auth_chain_ids: &'a [String],
        auth_graph: &'a rezzy::auth::roaring::AuthGraph,
    ) -> FormattingContext<'a> {
        FormattingContext {
            args,
            events_map,
            raw_map,
            heads,
            final_state_map,
            resolved_state_list,
            auth_chain_ids,
            auth_graph,
            version: StateResVersion::V2,
            rules: crate::utils::RulesSelection::Stable,
            room_version,
            duration,
            event_count,
            stream_order: None,
        }
    }

    #[test]
    fn empty_context_supports_all_non_timeline_output_formats() {
        let events_map = HashMap::new();
        let raw_map = HashMap::new();
        let heads = Vec::new();
        let final_state_map = ResolvedState::new();
        let resolved_state_list = Vec::new();
        let auth_chain_ids = Vec::new();
        let auth_graph = build_auth_graph(&events_map);

        let render = |format| {
            let args = test_args(format);
            let ctx = formatting_context(
                None,
                std::time::Duration::ZERO,
                0,
                &args,
                &events_map,
                &raw_map,
                &heads,
                &final_state_map,
                &resolved_state_list,
                &auth_chain_ids,
                &auth_graph,
            );
            format_cli_output(&ctx)
        };

        assert_eq!(render(OutputFormat::Events), rezzy::json!([]));
        assert_eq!(
            render(OutputFormat::Federation),
            rezzy::json!({"origin": "matrix.org", "state": [], "auth_chain": []})
        );
        assert_eq!(
            render(OutputFormat::Default)["status"].as_str(),
            Some("success")
        );
        assert_eq!(
            render(OutputFormat::Summary)["status"].as_str(),
            Some("success")
        );
        assert_eq!(render(OutputFormat::Deltas), rezzy::json!([]));
        assert_eq!(
            render(OutputFormat::Hamt),
            rezzy::json!({"roots": [], "nodes": []})
        );
        assert_eq!(
            render(OutputFormat::ResolveState)["resolved_state"],
            rezzy::json!([])
        );
    }

    #[test]
    fn resolve_state_output_exposes_the_resolved_state_entries() {
        let args = test_args(OutputFormat::ResolveState);

        let events_map = HashMap::new();
        let raw_map = HashMap::new();
        let heads = Vec::new();
        let mut final_state_map = ResolvedState::new();
        final_state_map.insert(("m.room.create".into(), String::new()), "$create".into());
        final_state_map.insert(("m.room.member".into(), "@alice:x".into()), "$join".into());
        let resolved_state_list = vec!["$create".to_string(), "$join".to_string()];
        let auth_chain_ids = Vec::new();
        let auth_graph = build_auth_graph(&events_map);

        let ctx = formatting_context(
            Some("11"),
            std::time::Duration::from_millis(0),
            2,
            &args,
            &events_map,
            &raw_map,
            &heads,
            &final_state_map,
            &resolved_state_list,
            &auth_chain_ids,
            &auth_graph,
        );

        let output = format_cli_output(&ctx);
        assert_eq!(output["status"].as_str(), Some("success"));
        assert_eq!(output["format"].as_str(), Some("resolve_state"));
        assert_eq!(
            output["resolved_state"],
            rezzy::json!([
                {
                    "type": "m.room.create",
                    "state_key": "",
                    "event_id": "$create",
                },
                {
                    "type": "m.room.member",
                    "state_key": "@alice:x",
                    "event_id": "$join",
                }
            ])
        );
    }

    /// Renders `events` as a timeline against `final_state_map`.
    fn render_timeline_of(events: &[LeanEvent], final_state_map: &ResolvedState) -> String {
        let mut events_map = HashMap::new();
        for ev in events {
            events_map.insert(ev.event_id.clone(), ev.clone());
        }
        let args = test_args(OutputFormat::Timeline);
        let raw_map = HashMap::new();
        let heads = Vec::new();
        let resolved_state_list: Vec<String> = Vec::new();
        let auth_chain_ids: Vec<String> = Vec::new();
        let auth_graph = build_auth_graph(&events_map);
        let ctx = formatting_context(
            Some("11"),
            std::time::Duration::from_millis(0),
            events.len(),
            &args,
            &events_map,
            &raw_map,
            &heads,
            final_state_map,
            &resolved_state_list,
            &auth_chain_ids,
            &auth_graph,
        );
        render_timeline(&ctx)
    }

    /// The CLI timeline applies a redaction only when it is authorized against
    /// the resolved room state: an unrelated sender with no `redact` power must
    /// not strip the target, while the target's own sender may.
    #[test]
    fn timeline_redaction_requires_authorization() {
        let render = |events: Vec<LeanEvent>| -> String {
            let mut final_state_map = ResolvedState::new();
            final_state_map.insert(("m.room.power_levels".into(), String::new()), "$pl".into());
            render_timeline_of(&events, &final_state_map)
        };

        let pl: LeanEvent = LeanEvent {
            event_id: "$pl".into(),
            event_type: "m.room.power_levels".into(),
            state_key: Some(String::new()),
            sender: "@admin:x".into(),
            content: rezzy::json!({
                "users": { "@admin:x": 100, "@bob:x": 0, "@mallory:x": 0 },
                "redact": 50
            }),
            ..Default::default()
        };
        let msg: LeanEvent = LeanEvent {
            event_id: "$msg".into(),
            event_type: "m.room.message".into(),
            sender: "@bob:x".into(),
            origin_server_ts: 10,
            content: rezzy::json!({ "body": "secret" }),
            ..Default::default()
        };
        let mallory_redact: LeanEvent = LeanEvent {
            event_id: "$r_mal".into(),
            event_type: "m.room.redaction".into(),
            sender: "@mallory:x".into(),
            origin_server_ts: 11,
            content: rezzy::json!({ "redacts": "$msg" }),
            ..Default::default()
        };
        let self_redact: LeanEvent = LeanEvent {
            event_id: "$r_self".into(),
            event_type: "m.room.redaction".into(),
            sender: "@bob:x".into(),
            origin_server_ts: 12,
            content: rezzy::json!({ "redacts": "$msg" }),
            ..Default::default()
        };

        // Unauthorized: mallory (PL 0 < redact 50, not the target's sender)
        // must NOT strip Bob's message.
        let out = render(vec![pl.clone(), msg.clone(), mallory_redact]);
        assert!(
            out.contains("secret"),
            "unauthorized redaction must not strip the target; got: {out:?}"
        );

        // Authorized: Bob redacts his own message -> content is stripped.
        let out = render(vec![pl, msg, self_redact]);
        assert!(
            !out.contains("secret"),
            "authorized self-redaction must strip the target content; got: {out:?}"
        );
    }

    /// At a multi-parent merge the timeline must use real state resolution, not
    /// a depth/timestamp stand-in, when it authorizes redactions. Two sibling
    /// power-level events conflict: the one with the greater depth (`$pl_low`,
    /// Mallory = 0) would win a depth heuristic, but resolution orders power
    /// events by timestamp and lets `$pl_high` (Mallory = 100) win, so
    /// Mallory's later redaction is authorized.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn timeline_redaction_uses_resolved_state_at_merge() {
        let member = |id: &str, user: &str, prev: &str, auth: &[&str], depth: u64| LeanEvent {
            event_id: id.into(),
            event_type: "m.room.member".into(),
            state_key: Some(user.into()),
            sender: user.into(),
            prev_events: vec![prev.into()],
            auth_events: auth.iter().map(|a| (*a).to_string()).collect(),
            depth,
            origin_server_ts: depth * 10,
            content: rezzy::json!({ "membership": "join" }),
            ..Default::default()
        };
        let power = |id: &str, mallory: i64, depth: u64, ts: u64| LeanEvent {
            event_id: id.into(),
            event_type: "m.room.power_levels".into(),
            state_key: Some(String::new()),
            sender: "@admin:x".into(),
            prev_events: vec!["$join_mallory".into()],
            auth_events: vec!["$create".into(), "$join_admin".into(), "$pl0".into()],
            depth,
            origin_server_ts: ts,
            content: rezzy::json!({
                "users": { "@admin:x": 100, "@bob:x": 0, "@mallory:x": mallory },
                "redact": 50
            }),
            ..Default::default()
        };
        let create: LeanEvent = LeanEvent {
            event_id: "$create".into(),
            event_type: "m.room.create".into(),
            state_key: Some(String::new()),
            sender: "@admin:x".into(),
            depth: 1,
            origin_server_ts: 10,
            content: rezzy::json!({ "room_version": "11", "creator": "@admin:x" }),
            ..Default::default()
        };
        let mut pl0 = power("$pl0", 0, 3, 30);
        pl0.prev_events = vec!["$join_admin".into()];
        pl0.auth_events = vec!["$create".into(), "$join_admin".into()];
        let msg: LeanEvent = LeanEvent {
            event_id: "$msg".into(),
            event_type: "m.room.message".into(),
            sender: "@bob:x".into(),
            prev_events: vec!["$pl_high".into(), "$pl_low".into()],
            auth_events: vec!["$create".into(), "$join_bob".into(), "$pl0".into()],
            depth: 8,
            origin_server_ts: 80,
            content: rezzy::json!({ "body": "secret" }),
            ..Default::default()
        };
        let redact: LeanEvent = LeanEvent {
            event_id: "$redact".into(),
            event_type: "m.room.redaction".into(),
            sender: "@mallory:x".into(),
            prev_events: vec!["$msg".into()],
            auth_events: vec!["$create".into(), "$join_mallory".into(), "$pl0".into()],
            depth: 9,
            origin_server_ts: 90,
            content: rezzy::json!({ "redacts": "$msg" }),
            ..Default::default()
        };
        let events = vec![
            create,
            member("$join_admin", "@admin:x", "$create", &["$create"], 2),
            pl0,
            member("$join_bob", "@bob:x", "$pl0", &["$create", "$pl0"], 4),
            member(
                "$join_mallory",
                "@mallory:x",
                "$join_bob",
                &["$create", "$pl0"],
                5,
            ),
            power("$pl_high", 100, 6, 300),
            power("$pl_low", 0, 7, 100),
            msg,
            redact,
        ];
        let out = render_timeline_of(&events, &ResolvedState::new());
        assert!(
            !out.contains("secret"),
            "redaction authorized by the resolved power levels must apply; got: {out:?}"
        );
    }

    fn timeline_event(id: &str, prev: &[&str], depth: u64, ts: u64) -> LeanEvent {
        LeanEvent {
            event_id: id.into(),
            prev_events: prev.iter().map(|parent| (*parent).to_string()).collect(),
            depth,
            origin_server_ts: ts,
            ..Default::default()
        }
    }

    fn order_of(events: &[LeanEvent]) -> Vec<&str> {
        events.iter().map(|event| event.event_id.as_str()).collect()
    }

    fn ordered_ids<'a>(events: &'a [LeanEvent], order: &[usize]) -> Vec<&'a str> {
        order
            .iter()
            .map(|&index| events[index].event_id.as_str())
            .collect()
    }

    fn stream_index(entries: &[(&str, u64)]) -> StreamOrderIndex {
        let mut index = StreamOrderIndex::default();
        for (event_id, stream) in entries {
            index.by_event.insert((*event_id).to_string(), *stream);
        }
        index
    }

    #[test]
    fn root_event_id_is_independent_of_iteration_order() {
        let a = timeline_event("$a", &[], 1, 0);
        let b = timeline_event("$b", &[], 1, 0);
        assert_eq!(root_event_id_of([&a, &b].into_iter()), "$a");
        assert_eq!(root_event_id_of([&b, &a].into_iter()), "$a");
        assert_eq!(root_event_id_of(std::iter::empty()), "");
    }

    #[test]
    fn conflicting_stream_order_across_sidecars_is_dropped() {
        let dir = std::env::temp_dir().join(format!("rezzy-xsidecar-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut args = test_args(OutputFormat::Timeline);
        args.quiet = true;
        for (name, stream) in [("a", 1), ("b", 2)] {
            let input = dir.join(format!("{name}.jsonl"));
            std::fs::write(&input, "").unwrap();
            let line = format!(
                "{{\"record_type\":\"event\",\"event_id\":\"$e\",\"payload_sha256\":\"sha256:x\",\"observations\":[{{\"stream_ordering\":{stream}}}]}}\n"
            );
            std::fs::write(provenance::sidecar_path(&input), line).unwrap();
            args.input.push(input);
        }
        let e = timeline_event("$e", &[], 1, 0);
        let events: HashMap<String, LeanEvent> = [(e.event_id.clone(), e)].into();
        let raw = HashMap::new();
        let index = load_stream_order(&args, &events, &raw, None).unwrap();
        assert!(index.is_none_or(|i| i.get("$e").is_none()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn causal_keeps_parent_before_child_despite_earlier_child_timestamp() {
        let parent = timeline_event("$parent", &[], 1, 200);
        let child = timeline_event("$child", &["$parent"], 2, 100);
        let args = test_args(OutputFormat::Timeline);
        let events = vec![child, parent];
        let order = sort_timeline_causal(&args, None, &events);
        assert_eq!(ordered_ids(&events, &order), vec!["$parent", "$child"]);
    }

    #[test]
    fn causal_orders_concurrent_frontier_by_timestamp() {
        let root = timeline_event("$root", &[], 0, 0);
        let x = timeline_event("$x", &["$root"], 1, 500);
        let y = timeline_event("$y", &["$root"], 1, 100);
        let args = test_args(OutputFormat::Timeline);
        let events = vec![x, y, root];
        let order = sort_timeline_causal(&args, None, &events);
        assert_eq!(ordered_ids(&events, &order), vec!["$root", "$y", "$x"]);
    }

    #[test]
    fn chronological_sorts_by_timestamp_not_by_dag() {
        let parent = timeline_event("$parent", &[], 1, 200);
        let child = timeline_event("$child", &["$parent"], 2, 100);
        let mut events = vec![parent, child];
        sort_timeline_chronological(&mut events);
        assert_eq!(order_of(&events), vec!["$child", "$parent"]);
    }

    #[test]
    fn synapse_orders_by_stream_within_depth() {
        let root = timeline_event("$root", &[], 0, 0);
        // y has the earlier timestamp but the later stream order: stream wins.
        let x = timeline_event("$x", &["$root"], 1, 500);
        let y = timeline_event("$y", &["$root"], 1, 100);
        let stream = stream_index(&[("$x", 1), ("$y", 2)]);
        let args = test_args(OutputFormat::Timeline);
        let events = vec![x, y, root];
        let order = sort_timeline_synapse(&args, Some(&stream), &events);
        assert_eq!(ordered_ids(&events, &order), vec!["$root", "$x", "$y"]);
    }

    #[test]
    fn synapse_stays_causal_even_with_inconsistent_depth() {
        // The child claims a lower depth than its parent; a global depth sort
        // would emit it first. Kahn must keep the parent first.
        let parent = timeline_event("$parent", &[], 5, 100);
        let child = timeline_event("$child", &["$parent"], 1, 200);
        let args = test_args(OutputFormat::Timeline);
        let events = vec![child, parent];
        let order = sort_timeline_synapse(&args, None, &events);
        assert_eq!(ordered_ids(&events, &order), vec!["$parent", "$child"]);
    }

    #[test]
    fn partial_stream_order_never_substitutes_timestamp() {
        let root = timeline_event("$root", &[], 0, 0);
        // x has a large timestamp but a known stream order; y has a tiny
        // timestamp and no stream order. A timestamp fallback would wrongly
        // sort y first; the missing-stream sentinel sorts it last.
        let x = timeline_event("$x", &["$root"], 1, 1_700_000_000_000);
        let y = timeline_event("$y", &["$root"], 1, 1);
        let stream = stream_index(&[("$x", 100)]);
        let args = Args {
            tie_break: vec![OrderKey::StreamOrdering],
            ..test_args(OutputFormat::Timeline)
        };
        let events = vec![root, x, y];
        let order = sort_timeline_causal(&args, Some(&stream), &events);
        assert_eq!(ordered_ids(&events, &order), vec!["$root", "$x", "$y"]);
    }

    #[test]
    fn test_hamt_live_walk_roots_and_nodes_output() {
        let ev1: LeanEvent = LeanEvent {
            event_id: "$create".into(),
            event_type: "m.room.create".into(),
            state_key: Some(String::new()),
            depth: 1,
            ..Default::default()
        };
        let ev2: LeanEvent = LeanEvent {
            event_id: "$join".into(),
            event_type: "m.room.member".into(),
            state_key: Some("@alice:x".into()),
            prev_events: vec!["$create".into()],
            depth: 2,
            ..Default::default()
        };
        let ev3: LeanEvent = LeanEvent {
            event_id: "$msg".into(),
            event_type: "m.room.message".into(),
            state_key: None,
            prev_events: vec!["$join".into()],
            depth: 3,
            ..Default::default()
        };

        let mut events_map: HashMap<String, LeanEvent> = HashMap::new();
        events_map.insert(ev1.event_id.clone(), ev1);
        events_map.insert(ev2.event_id.clone(), ev2);
        events_map.insert(ev3.event_id.clone(), ev3);

        let raw_map = HashMap::new();
        let heads = vec!["$msg".into()];
        let final_state_map = ResolvedState::new();
        let resolved_state_list = Vec::new();
        let auth_chain_ids = Vec::new();
        let auth_graph = build_auth_graph(&events_map);

        let args = test_args(OutputFormat::Hamt);
        let ctx = formatting_context(
            None,
            std::time::Duration::ZERO,
            3,
            &args,
            &events_map,
            &raw_map,
            &heads,
            &final_state_map,
            &resolved_state_list,
            &auth_chain_ids,
            &auth_graph,
        );

        let hamt_output = format_cli_output(&ctx);
        let roots = hamt_output["roots"].as_array().expect("roots array");
        assert_eq!(roots.len(), 3);
        assert_eq!(roots[0]["event_id"], "$create");
        assert_eq!(roots[0]["parent_root"], rezzy::JsonValue::Null);
        assert_eq!(roots[1]["event_id"], "$join");
        assert_eq!(roots[1]["parent_root"], roots[0]["root_hash"]);
        assert_eq!(roots[2]["event_id"], "$msg");
        // Timeline message does not change state -> root_hash matches parent
        assert_eq!(roots[2]["root_hash"], roots[1]["root_hash"]);

        let nodes = hamt_output["nodes"].as_array().expect("nodes array");
        assert_ne!(nodes.len(), 0);

        let deltas_args = test_args(OutputFormat::Deltas);
        let deltas_ctx = formatting_context(
            None,
            std::time::Duration::ZERO,
            3,
            &deltas_args,
            &events_map,
            &raw_map,
            &heads,
            &final_state_map,
            &resolved_state_list,
            &auth_chain_ids,
            &auth_graph,
        );
        let deltas_output = format_cli_output(&deltas_ctx);
        let checkpoints = deltas_output.as_array().expect("checkpoints array");
        assert_eq!(checkpoints.len(), 3);
        assert_eq!(checkpoints[0]["event_id"], "$create");
        assert_eq!(checkpoints[1]["event_id"], "$join");
        assert_eq!(checkpoints[2]["event_id"], "$msg");
        assert_eq!(checkpoints[2]["deltas"], rezzy::json!([]));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn test_hamt_live_walk_multi_parent_fork_non_first_parent_winner() {
        let sender = "@alice:example.com";
        let ev_create: LeanEvent = LeanEvent {
            event_id: "$create".into(),
            event_type: "m.room.create".into(),
            state_key: Some(String::new()),
            sender: sender.into(),
            content: rezzy::json!({ "creator": sender }),
            depth: 1,
            origin_server_ts: 10,
            ..Default::default()
        };
        // The creator must be joined before sending state (no implied join).
        let ev_join: LeanEvent = LeanEvent {
            event_id: "$alice_join".into(),
            event_type: "m.room.member".into(),
            state_key: Some(sender.into()),
            sender: sender.into(),
            content: rezzy::json!({ "membership": "join" }),
            prev_events: vec!["$create".into()],
            auth_events: vec!["$create".into()],
            depth: 2,
            origin_server_ts: 20,
            ..Default::default()
        };
        let branch = |id: &str, event_type: &str, ts: u64| -> LeanEvent {
            LeanEvent {
                event_id: id.into(),
                event_type: event_type.into(),
                state_key: Some(String::new()),
                sender: "@alice:example.com".into(),
                prev_events: vec!["$alice_join".into()],
                auth_events: vec!["$create".into(), "$alice_join".into()],
                depth: 3,
                origin_server_ts: ts,
                ..Default::default()
            }
        };
        // Branch A (parent 0 in merge): sets m.room.name with earlier ts=100
        let ev_branch_a = branch("$name_a", "m.room.name", 100);
        // Branch B (parent 1 in merge): sets m.room.name with later ts=200 (wins name)
        let ev_branch_b = branch("$name_b", "m.room.name", 200);
        // Branch C (parent 2 in merge): sets m.room.topic (contributes new key)
        let ev_branch_c = branch("$topic_c", "m.room.topic", 150);
        // Merge event: combines branch A, B, and C
        let ev_merge: LeanEvent = LeanEvent {
            event_id: "$merge".into(),
            event_type: "m.room.message".into(),
            state_key: None,
            sender: "@alice:example.com".into(),
            prev_events: vec!["$name_a".into(), "$name_b".into(), "$topic_c".into()],
            auth_events: vec!["$create".into(), "$alice_join".into()],
            depth: 4,
            origin_server_ts: 300,
            ..Default::default()
        };

        let mut events_map: HashMap<String, LeanEvent> = HashMap::new();
        events_map.insert(ev_create.event_id.clone(), ev_create);
        events_map.insert(ev_join.event_id.clone(), ev_join);
        events_map.insert(ev_branch_a.event_id.clone(), ev_branch_a);
        events_map.insert(ev_branch_b.event_id.clone(), ev_branch_b);
        events_map.insert(ev_branch_c.event_id.clone(), ev_branch_c);
        events_map.insert(ev_merge.event_id.clone(), ev_merge);

        let raw_map = HashMap::new();
        let heads = vec!["$merge".into()];
        let final_state_map = ResolvedState::new();
        let resolved_state_list = Vec::new();
        let auth_chain_ids = Vec::new();
        let auth_graph = build_auth_graph(&events_map);

        let hamt_args = test_args(OutputFormat::Hamt);
        let hamt_ctx = formatting_context(
            None,
            std::time::Duration::ZERO,
            6,
            &hamt_args,
            &events_map,
            &raw_map,
            &heads,
            &final_state_map,
            &resolved_state_list,
            &auth_chain_ids,
            &auth_graph,
        );

        let hamt_output = format_cli_output(&hamt_ctx);
        let roots = hamt_output["roots"].as_array().expect("roots array");
        let merge_root = roots
            .iter()
            .find(|r| r["event_id"] == "$merge")
            .expect("merge root exists");

        // The expected merged state has $create, $name_b (won over $name_a), and $topic_c (from branch C)
        let expected_hamt = build_hamt(
            b"",
            [
                (
                    (EventType::from("m.room.create"), String::new()),
                    String::from("$create"),
                ),
                (
                    (
                        EventType::from("m.room.member"),
                        "@alice:example.com".to_string(),
                    ),
                    String::from("$alice_join"),
                ),
                (
                    (EventType::from("m.room.name"), String::new()),
                    String::from("$name_b"),
                ),
                (
                    (EventType::from("m.room.topic"), String::new()),
                    String::from("$topic_c"),
                ),
            ],
        );
        let expected_hash = format_structural_hash(&expected_hamt.structural_hash);

        assert_eq!(
            merge_root["root_hash"].as_str(),
            Some(expected_hash.as_str())
        );
    }
}
