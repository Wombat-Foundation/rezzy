//! Compares state-map layouts on the workload that matters for Synapse:
//! many historical snapshots, small deltas, and disk-backed state.
//!
//! Three models are measured against the same key sets and mutation streams:
//!
//! - **HAMT/CHAMP** ([`rezzy::hamt`]): content-addressed 32-way trie with
//!   BLAKE3 routing. Writes are exact persisted spine bytes; cold reads use
//!   [`rezzy::hamt::PersistedHamtReader`] over an encoded node map.
//! - **CoW B+tree**: a 4 KB-page, copy-on-write, page-oriented tree keyed by
//!   a lexicographic order. Pages are copied on the mutation path and shared
//!   between snapshots. A transient working set coalesces repeated touches in
//!   a batch, so a batch writes each dirty page once.
//! - **B+tree + bounded delta overlay**: the same tree plus a small persistent
//!   sorted map of pending changes. Writes append one delta row per event and
//!   compact into the tree only when the overlay reaches a threshold.
//! - **CHAMP + bounded delta overlay**: the same overlay in front of the HAMT,
//!   compacting through `persist_mutations_batch`. This isolates the overlay's
//!   benefit from the underlying tree, and lets the benchmark test the
//!   "CHAMP plus a bounded delta" recommendation directly.
//!
//! The point is not to simulate a particular storage engine byte-for-byte. It
//! is to compare the structural costs that decide the design: bytes written
//! per event, dependent page fetches per cold lookup, and whether a burst of
//! related keys really shares leaves.
//!
//! Run with: `cargo bench --bench rezzy -- state_layout`
#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::doc_markdown,
    clippy::items_after_statements,
    clippy::module_name_repetitions,
    clippy::too_many_arguments,
    clippy::too_many_lines
)]

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use imbl::OrdMap;
use rezzy::hamt::{self, HamtNode, PersistedHamtReader, StructuralHash};

use crate::common::prelude::*;
use crate::common::{collect_all_nodes, to_persisted, unreachable_resolver, Xorshift128};

type Key = String;
type Value = String;

const STRUCTURAL_KEY: &[u8] = b"bench-state-layout";
const PAGE_SIZE: usize = 4096;
/// Bulk-loaded pages leave headroom so the first few inserts do not split
/// every page immediately. 75% is a common B+tree fill target.
const PAGE_FILL: usize = PAGE_SIZE * 3 / 4;
const PAGE_HEADER: usize = 8;
const OVERLAY_THRESHOLD: usize = 64;
/// One `(state_group_id, base_root_hash, overlay_seq)` row per published
/// snapshot. The plain trees also need a root handle, but leave it out here
/// so the overlay is charged the metadata the caveat is about.
const SNAPSHOT_META_BYTES: u64 = 56;
/// Worst-case per-snapshot overlay node cost if a fork forces a copy-on-write
/// overlay map instead of a shared linear chain. Reported as a bound, not as
/// the expected linear-chain cost.
const FORK_OVERLAY_BYTES: u64 = 256;
const LOOKUPS: usize = 128;

/// State keys are dominated by members; the rest are fixed per-room events.
const NON_MEMBER_TYPES: &[&str] = &[
    "m.room.create",
    "m.room.power_levels",
    "m.room.join_rules",
    "m.room.history_visibility",
    "m.room.guest_access",
    "m.room.name",
    "m.room.topic",
    "m.room.avatar",
    "m.room.canonical_alias",
    "m.room.encryption",
    "m.room.server_acl",
    "m.room.tombstone",
];

const DOMAINS: &[&str] = &[
    "matrix.org",
    "example.com",
    "corp.example",
    "bridge.example",
    "home.example",
    "test.example",
    "other.example",
    "small.example",
];

#[derive(Clone, Copy, Debug)]
enum Shape {
    /// Uniform overwrite of existing keys across types and domains.
    Random,
    /// Updates to existing members of one domain, with scattered localparts.
    /// This is the netsplit / one-homeserver burst that the ordering argument
    /// is about.
    Clustered,
    /// A contiguous run of localparts in one domain, as a bridge does when it
    /// creates or updates a batch of puppets. This is the best case for a
    /// domain-first order.
    Adjacent,
    /// Brand-new member keys, so leaves split and CHAMP's bitmap/child layout
    /// grows instead of only overwriting existing leaves.
    Join,
}

#[derive(Clone, Copy, Debug)]
enum Order {
    /// `(event_type, state_key)`, the natural Matrix key order.
    Natural,
    /// `(event_type, server_domain, localpart)` for members, as proposed for
    /// locality. Non-member keys fall back to the natural order.
    DomainFirst,
}

#[derive(Clone)]
struct Entry {
    canonical: String,
    domain_order: String,
    domain: String,
    localpart: String,
    value: String,
}

#[derive(Clone)]
struct Mutation {
    canonical: String,
    domain_order: String,
    value: String,
}

struct Fixture {
    entries: Vec<Entry>,
}

fn weighted_domain(rng: &mut Xorshift128) -> &'static str {
    let bucket = rng.next_u64() % 100;
    DOMAINS[match bucket {
        0..=39 => 0,
        40..=59 => 1,
        60..=74 => 2,
        75..=84 => 3,
        85..=91 => 4,
        92..=96 => 5,
        97..=98 => 6,
        _ => 7,
    }]
}

fn make_fixture(n: usize, seed: u64) -> Fixture {
    let mut rng = Xorshift128::new(seed);
    let mut entries = Vec::with_capacity(n);
    let non_members = n.min(NON_MEMBER_TYPES.len());

    for (i, event_type) in NON_MEMBER_TYPES.iter().take(non_members).enumerate() {
        let canonical = format!("{event_type}\0");
        entries.push(Entry {
            canonical: canonical.clone(),
            domain_order: canonical,
            domain: String::new(),
            localpart: String::new(),
            value: format!("$event{i}_{:x}:example.org", rng.next_u64()),
        });
    }

    for i in entries.len()..n {
        let domain = weighted_domain(&mut rng);
        let localpart = format!("user{i:07}");
        let state_key = format!("@{localpart}:{domain}");
        let canonical = format!("m.room.member\0{state_key}");
        let domain_order = format!("m.room.member\0{domain}\0{localpart}");
        entries.push(Entry {
            canonical,
            domain_order,
            domain: domain.to_string(),
            localpart,
            value: format!("$event{i}_{:x}:example.org", rng.next_u64()),
        });
    }

    Fixture { entries }
}

fn make_mutations(fixture: &Fixture, shape: Shape, count: usize, seed: u64) -> Vec<Mutation> {
    let mut rng = Xorshift128::new(seed);
    let mut out = Vec::with_capacity(count);

    match shape {
        Shape::Random => {
            let members = fixture.entries.len().max(1);
            for step in 0..count {
                let idx = (rng.next_u64() as usize) % members;
                let entry = &fixture.entries[idx];
                out.push(Mutation {
                    canonical: entry.canonical.clone(),
                    domain_order: entry.domain_order.clone(),
                    value: format!("$random{step}_{:x}:example.org", rng.next_u64()),
                });
            }
        }
        Shape::Clustered => {
            let domain = "matrix.org";
            let members: Vec<usize> = fixture
                .entries
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.domain == domain)
                .map(|(idx, _)| idx)
                .collect();
            assert!(!members.is_empty(), "fixture must contain {domain} members");
            for step in 0..count {
                let idx = members[(rng.next_u64() as usize) % members.len()];
                let entry = &fixture.entries[idx];
                out.push(Mutation {
                    canonical: entry.canonical.clone(),
                    domain_order: entry.domain_order.clone(),
                    value: format!("$burst{step}_{:x}:example.org", rng.next_u64()),
                });
            }
        }
        Shape::Adjacent => {
            let domain = "matrix.org";
            let mut members: Vec<usize> = fixture
                .entries
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.domain == domain)
                .map(|(idx, _)| idx)
                .collect();
            members.sort_by(|left, right| {
                fixture.entries[*left]
                    .localpart
                    .cmp(&fixture.entries[*right].localpart)
            });
            assert!(!members.is_empty(), "fixture must contain {domain} members");
            let window = count.min(members.len());
            let start = (rng.next_u64() as usize) % (members.len() - window + 1);
            for step in 0..count {
                let idx = members[start + (step % window)];
                let entry = &fixture.entries[idx];
                out.push(Mutation {
                    canonical: entry.canonical.clone(),
                    domain_order: entry.domain_order.clone(),
                    value: format!("$adjacent{step}_{:x}:example.org", rng.next_u64()),
                });
            }
        }
        Shape::Join => {
            for step in 0..count {
                let localpart = format!("join{seed:x}_{step:07}");
                out.push(Mutation {
                    canonical: format!("m.room.member\0@{localpart}:matrix.org"),
                    domain_order: format!("m.room.member\0matrix.org\0{localpart}"),
                    value: format!("$join{step}_{:x}:example.org", rng.next_u64()),
                });
            }
        }
    }

    out
}

/// Lexicographic B+tree key. `order` is what the tree is sorted by;
/// `canonical` is the Matrix key returned to callers. For natural order the
/// two are identical, so its encoded size counts the string once.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
struct BKey {
    order: String,
    /// `None` when the canonical `(event_type, state_key)` can be rebuilt from
    /// the order key. A real derived-order index need not store the original
    /// key twice for members, so this keeps the page-size comparison honest.
    canonical: Option<String>,
}

impl BKey {
    fn natural(canonical: &str) -> Self {
        Self {
            order: canonical.to_string(),
            canonical: Some(canonical.to_string()),
        }
    }

    fn ordered(order: &str, canonical: &str) -> Self {
        let derived = order.starts_with("m.room.member\0")
            && order
                .strip_prefix("m.room.member\0")
                .is_some_and(|rest| rest.contains('\0'));
        Self {
            order: order.to_string(),
            canonical: if derived {
                None
            } else {
                Some(canonical.to_string())
            },
        }
    }

    fn canonical(&self) -> String {
        if let Some(canonical) = &self.canonical {
            return canonical.clone();
        }
        let rest = self
            .order
            .strip_prefix("m.room.member\0")
            .expect("only member order keys omit the canonical form");
        let (domain, localpart) = rest
            .split_once('\0')
            .expect("member order key is type\\0domain\\0localpart");
        format!("m.room.member\0@{localpart}:{domain}")
    }

    fn encoded_len(&self) -> usize {
        let mut len = self.order.len() + 4;
        if let Some(canonical) = &self.canonical {
            if canonical != &self.order {
                len += canonical.len() + 4;
            }
        }
        len
    }
}

type PageId = u64;

#[derive(Clone)]
enum Page {
    Leaf { entries: Vec<(BKey, Value)> },
    Internal { entries: Vec<(BKey, PageId)> },
}

impl Page {
    fn encoded_len(&self) -> usize {
        match self {
            Self::Leaf { entries } => leaf_len(entries),
            Self::Internal { entries } => internal_len(entries),
        }
    }

    fn min_key(&self) -> BKey {
        match self {
            Self::Leaf { entries } => entries[0].0.clone(),
            Self::Internal { entries } => entries[0].0.clone(),
        }
    }
}

fn leaf_len(entries: &[(BKey, Value)]) -> usize {
    PAGE_HEADER
        + entries
            .iter()
            .map(|(key, value)| key.encoded_len() + 4 + value.len())
            .sum::<usize>()
}

fn internal_len(entries: &[(BKey, PageId)]) -> usize {
    PAGE_HEADER
        + entries
            .iter()
            .map(|(key, _)| key.encoded_len() + 8)
            .sum::<usize>()
}

#[derive(Clone, Default)]
struct PageStore {
    pages: HashMap<PageId, Arc<Page>>,
    next_id: PageId,
    bytes_written: u64,
}

impl PageStore {
    fn new() -> Self {
        Self::default()
    }

    fn alloc_id(&mut self) -> PageId {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn reset_write_counter(&mut self) {
        self.bytes_written = 0;
    }
}

/// A copy-on-write B+tree with a transient working set.
///
/// Pages loaded from the store are copied to a fresh `PageId` before being
/// modified. Pages already created in the current batch are modified in
/// place, because no published root can reference them yet. `commit` writes
/// each dirty page once, so a batch pays for each touched page once instead
/// of once per mutation.
#[derive(Clone, Default)]
struct BTree {
    root: Option<PageId>,
    dirty: HashMap<PageId, Page>,
    fresh: HashSet<PageId>,
}

impl BTree {
    fn new() -> Self {
        Self::default()
    }

    fn commit(&mut self, store: &mut PageStore) {
        for (id, page) in self.dirty.drain() {
            store.bytes_written += page.encoded_len() as u64;
            store.pages.insert(id, Arc::new(page));
        }
        self.fresh.clear();
    }

    fn load(&self, store: &PageStore, id: PageId) -> Arc<Page> {
        self.dirty
            .get(&id)
            .map(|page| Arc::new(page.clone()))
            .or_else(|| store.pages.get(&id).cloned())
            .expect("page id must exist")
    }

    fn put(&mut self, store: &mut PageStore, old_id: PageId, page: Page) -> PageId {
        if self.fresh.contains(&old_id) {
            self.dirty.insert(old_id, page);
            old_id
        } else {
            let id = store.alloc_id();
            self.dirty.insert(id, page);
            self.fresh.insert(id);
            id
        }
    }

    fn alloc_page(&mut self, store: &mut PageStore, page: Page) -> PageId {
        let id = store.alloc_id();
        self.dirty.insert(id, page);
        self.fresh.insert(id);
        id
    }

    fn insert(&mut self, store: &mut PageStore, key: BKey, value: Value) {
        let Some(root) = self.root else {
            let page = Page::Leaf {
                entries: vec![(key, value)],
            };
            let id = self.alloc_page(store, page);
            self.root = Some(id);
            return;
        };

        let (new_root, split) = self.insert_rec(store, root, key, value);
        if let Some((separator, right_id)) = split {
            let left_min = self.load(store, new_root).min_key();
            let root_page = Page::Internal {
                entries: vec![(left_min, new_root), (separator, right_id)],
            };
            self.root = Some(self.alloc_page(store, root_page));
        } else {
            self.root = Some(new_root);
        }
    }

    fn insert_rec(
        &mut self,
        store: &mut PageStore,
        id: PageId,
        key: BKey,
        value: Value,
    ) -> (PageId, Option<(BKey, PageId)>) {
        let page = self.load(store, id);
        match &*page {
            Page::Leaf { entries } => {
                let mut new_entries = entries.clone();
                match new_entries.binary_search_by(|(existing, _)| existing.order.cmp(&key.order)) {
                    Ok(idx) => new_entries[idx].1 = value,
                    Err(idx) => new_entries.insert(idx, (key, value)),
                }
                let new_page = Page::Leaf {
                    entries: new_entries,
                };
                if new_page.encoded_len() > PAGE_SIZE {
                    split_leaf(self, store, id, new_page)
                } else {
                    (self.put(store, id, new_page), None)
                }
            }
            Page::Internal { entries } => {
                let idx = child_index(entries, &key);
                let child_id = entries[idx].1;
                let (new_child, split) = self.insert_rec(store, child_id, key, value);
                let mut new_entries = entries.clone();
                new_entries[idx].1 = new_child;
                new_entries[idx].0 = self.load(store, new_child).min_key();
                if let Some((separator, right_id)) = split {
                    new_entries.insert(idx + 1, (separator, right_id));
                }
                let new_page = Page::Internal {
                    entries: new_entries,
                };
                if new_page.encoded_len() > PAGE_SIZE {
                    split_internal(self, store, id, new_page)
                } else {
                    (self.put(store, id, new_page), None)
                }
            }
        }
    }

    fn lookup(&self, store: &PageStore, key: &BKey, stats: &mut ReadStats) -> Option<Value> {
        let mut id = self.root?;
        loop {
            let page = self.load(store, id);
            stats.pages += 1;
            stats.bytes += page.encoded_len() as u64;
            match &*page {
                Page::Leaf { entries } => {
                    return entries
                        .binary_search_by(|(existing, _)| existing.order.cmp(&key.order))
                        .ok()
                        .map(|idx| entries[idx].1.clone());
                }
                Page::Internal { entries } => {
                    id = entries[child_index(entries, key)].1;
                }
            }
        }
    }

    fn scan_range(
        &self,
        store: &PageStore,
        start: &str,
        end: &str,
        out: &mut Vec<(String, Value)>,
        stats: &mut ReadStats,
    ) {
        let Some(root) = self.root else {
            return;
        };
        self.scan_node(store, root, start, end, out, stats);
    }

    fn scan_node(
        &self,
        store: &PageStore,
        id: PageId,
        start: &str,
        end: &str,
        out: &mut Vec<(String, Value)>,
        stats: &mut ReadStats,
    ) {
        let page = self.load(store, id);
        stats.pages += 1;
        stats.bytes += page.encoded_len() as u64;
        match &*page {
            Page::Leaf { entries } => {
                let first = entries.partition_point(|(key, _)| key.order.as_str() < start);
                for (key, value) in &entries[first..] {
                    if key.order.as_str() >= end {
                        break;
                    }
                    out.push((key.canonical(), value.clone()));
                }
            }
            Page::Internal { entries } => {
                let probe = BKey {
                    order: start.to_string(),
                    canonical: None,
                };
                let first = child_index(entries, &probe);
                for (min_key, child) in &entries[first..] {
                    if min_key.order.as_str() >= end {
                        break;
                    }
                    self.scan_node(store, *child, start, end, out, stats);
                }
            }
        }
    }
}

fn split_leaf(
    tree: &mut BTree,
    store: &mut PageStore,
    id: PageId,
    page: Page,
) -> (PageId, Option<(BKey, PageId)>) {
    let Page::Leaf { mut entries } = page else {
        unreachable!("split_leaf called on an internal page");
    };
    let mid = entries.len() / 2;
    let right_entries = entries.split_off(mid);
    let right = Page::Leaf {
        entries: right_entries,
    };
    let separator = right.min_key();
    let left = Page::Leaf { entries };
    let left_id = tree.put(store, id, left);
    let right_id = tree.alloc_page(store, right);
    (left_id, Some((separator, right_id)))
}

fn split_internal(
    tree: &mut BTree,
    store: &mut PageStore,
    id: PageId,
    page: Page,
) -> (PageId, Option<(BKey, PageId)>) {
    let Page::Internal { mut entries } = page else {
        unreachable!("split_internal called on a leaf page");
    };
    let mid = entries.len() / 2;
    let right_entries = entries.split_off(mid);
    let right = Page::Internal {
        entries: right_entries,
    };
    let separator = right.min_key();
    let left = Page::Internal { entries };
    let left_id = tree.put(store, id, left);
    let right_id = tree.alloc_page(store, right);
    (left_id, Some((separator, right_id)))
}

fn child_index(entries: &[(BKey, PageId)], key: &BKey) -> usize {
    match entries.binary_search_by(|(existing, _)| existing.order.cmp(&key.order)) {
        Ok(idx) => idx,
        Err(0) => 0,
        Err(idx) => idx - 1,
    }
}

#[derive(Clone, Copy, Default)]
struct ReadStats {
    pages: u64,
    bytes: u64,
}

impl ReadStats {
    fn add(&mut self, other: Self) {
        self.pages += other.pages;
        self.bytes += other.bytes;
    }

    fn per(self, count: usize) -> (f64, f64) {
        let count = count.max(1) as f64;
        (self.pages as f64 / count, self.bytes as f64 / count)
    }
}

/// B+tree plus a bounded, persistent sorted overlay.
struct Overlay {
    base: BTree,
    delta: OrdMap<BKey, Value>,
    threshold: usize,
    row_bytes: u64,
    compactions: u64,
}

impl Overlay {
    fn new(base: BTree, threshold: usize) -> Self {
        Self {
            base,
            delta: OrdMap::new(),
            threshold,
            row_bytes: 0,
            compactions: 0,
        }
    }

    fn insert(&mut self, store: &mut PageStore, key: BKey, value: Value) {
        self.row_bytes += (key.encoded_len() + 4 + value.len()) as u64;
        self.delta.insert(key, value);
        if self.delta.len() >= self.threshold {
            self.compact(store);
        }
    }

    fn compact(&mut self, store: &mut PageStore) {
        let pending: Vec<(BKey, Value)> = self
            .delta
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        for (key, value) in pending {
            self.base.insert(store, key, value);
        }
        self.base.commit(store);
        self.delta = OrdMap::new();
        self.compactions += 1;
    }

    fn delta_page_bytes(&self) -> u64 {
        if self.delta.is_empty() {
            0
        } else {
            let rows: u64 = self
                .delta
                .iter()
                .map(|(key, value)| (key.encoded_len() + 4 + value.len()) as u64)
                .sum();
            (rows + PAGE_HEADER as u64).min(PAGE_SIZE as u64)
        }
    }

    fn lookup(&self, store: &PageStore, key: &BKey, stats: &mut ReadStats) -> Option<Value> {
        if self.delta.is_empty() {
            return self.base.lookup(store, key, stats);
        }
        stats.pages += 1;
        stats.bytes += self.delta_page_bytes();
        if let Some(value) = self.delta.get(key) {
            return Some(value.clone());
        }
        self.base.lookup(store, key, stats)
    }
}

fn delta_row_len(key: &str, value: &str) -> usize {
    key.len() + value.len() + 8
}

#[derive(Clone, Copy)]
enum OverlayMode {
    /// One row per event, addressed by `(base_root, seq)`.
    Linear,
    /// Every snapshot writes a self-contained blob of all pending rows, so a
    /// fork needs no shared-log handling. This is the cost the linear log
    /// avoids.
    SelfContained,
}

/// The same bounded overlay idea in front of CHAMP. This is the variant the
/// B+tree result suggests but does not measure: small deltas append a row;
/// every `threshold` unique keys are folded into a new CHAMP root with the
/// existing `persist_mutations_batch` path.
struct HamtOverlay {
    base: Arc<HamtNode<Key, Value>>,
    delta: OrdMap<Key, Value>,
    threshold: usize,
    mode: OverlayMode,
    seq: u64,
    row_bytes: u64,
    created_bytes: u64,
    compactions: u64,
}

impl HamtOverlay {
    fn new(base: Arc<HamtNode<Key, Value>>, threshold: usize) -> Self {
        Self::with_mode(base, threshold, OverlayMode::Linear)
    }

    fn with_mode(base: Arc<HamtNode<Key, Value>>, threshold: usize, mode: OverlayMode) -> Self {
        Self {
            base,
            delta: OrdMap::new(),
            threshold,
            mode,
            seq: 0,
            row_bytes: 0,
            created_bytes: 0,
            compactions: 0,
        }
    }

    fn insert(&mut self, key: Key, value: Value) {
        self.insert_at(key, value, self.seq);
    }

    /// Inserts an event whose parent snapshot is `parent_seq`. A parent older
    /// than the current tip is a branch: the shared linear log cannot be
    /// extended safely, so the pending overlay is compacted first.
    fn insert_at(&mut self, key: Key, value: Value, parent_seq: u64) {
        if parent_seq < self.seq && !self.delta.is_empty() {
            self.compact();
        }
        let row = delta_row_len(&key, &value) as u64;
        self.row_bytes += match self.mode {
            OverlayMode::Linear => row,
            // The k-th pending entry rewrites all k rows in its own blob.
            OverlayMode::SelfContained => row * (self.delta.len() as u64 + 1),
        };
        self.delta.insert(key, value);
        self.seq += 1;
        if self.delta.len() >= self.threshold {
            self.compact();
        }
    }

    fn seq(&self) -> u64 {
        self.seq
    }

    fn compact(&mut self) {
        let mut resolver = unreachable_resolver();
        // Compaction keys are unique (they come from an OrdMap), so this uses
        // the batch merge. The sequential path remains the reference in core
        // and is the fallback for distinct-key route collisions, terminal
        // collision buckets, and malformed trees.
        let (new_root, _displaced, created) = hamt::persist_mutations_batch(
            &self.base,
            STRUCTURAL_KEY,
            self.delta
                .iter()
                .map(|(key, value)| (key.clone(), Some(value.clone()))),
            &mut resolver,
        )
        .expect("HAMT overlay compaction");
        self.created_bytes += created
            .iter()
            .map(|(_, bytes)| bytes.len() as u64)
            .sum::<u64>();
        self.base = new_root;
        self.delta = OrdMap::new();
        self.compactions += 1;
    }

    fn delta_page_bytes(&self) -> u64 {
        if self.delta.is_empty() {
            return 0;
        }
        let rows: u64 = self
            .delta
            .iter()
            .map(|(key, value)| delta_row_len(key, value) as u64)
            .sum();
        (rows + PAGE_HEADER as u64).min(PAGE_SIZE as u64)
    }

    fn lookup(
        &self,
        records: &HashMap<StructuralHash, Vec<u8>>,
        key: &str,
        stats: &mut ReadStats,
    ) -> Option<Value> {
        if !self.delta.is_empty() {
            stats.pages += 1;
            stats.bytes += self.delta_page_bytes();
        }
        if let Some(value) = self.delta.get(key) {
            return Some(value.clone());
        }
        let (value, base_stats) = hamt_cold_lookup(records, &self.base.structural_hash, key);
        stats.add(base_stats);
        value
    }

    fn bytes_written(&self) -> u64 {
        self.row_bytes + self.created_bytes
    }
}

fn key_for(order: Order, entry: &Entry) -> BKey {
    match order {
        Order::Natural => BKey::natural(&entry.canonical),
        Order::DomainFirst => BKey::ordered(&entry.domain_order, &entry.canonical),
    }
}

fn mutation_key(order: Order, mutation: &Mutation) -> BKey {
    match order {
        Order::Natural => BKey::natural(&mutation.canonical),
        Order::DomainFirst => BKey::ordered(&mutation.domain_order, &mutation.canonical),
    }
}

/// Builds a packed tree bottom-up. A real snapshot load bulk-loads pages
/// instead of paying a split on every insert, so this is both faster and a
/// fairer page-occupancy baseline than the incremental path.
fn bulk_build(mut entries: Vec<(BKey, Value)>) -> (PageStore, BTree) {
    let mut store = PageStore::new();
    if entries.is_empty() {
        return (store, BTree::new());
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));

    let mut level: Vec<(BKey, PageId)> = Vec::new();
    let mut leaf_entries: Vec<(BKey, Value)> = Vec::new();
    for (key, value) in entries {
        leaf_entries.push((key, value));
        if leaf_len(&leaf_entries) > PAGE_FILL && leaf_entries.len() > 1 {
            let overflow = leaf_entries.pop().expect("just pushed");
            flush_leaf(&mut store, &mut level, core::mem::take(&mut leaf_entries));
            leaf_entries.push(overflow);
        }
    }
    if !leaf_entries.is_empty() {
        flush_leaf(&mut store, &mut level, leaf_entries);
    }

    while level.len() > 1 {
        let mut next: Vec<(BKey, PageId)> = Vec::new();
        let mut internal_entries: Vec<(BKey, PageId)> = Vec::new();
        for child in level {
            internal_entries.push(child);
            if internal_len(&internal_entries) > PAGE_FILL && internal_entries.len() > 1 {
                let overflow = internal_entries.pop().expect("just pushed");
                flush_internal(
                    &mut store,
                    &mut next,
                    core::mem::take(&mut internal_entries),
                );
                internal_entries.push(overflow);
            }
        }
        if !internal_entries.is_empty() {
            flush_internal(&mut store, &mut next, internal_entries);
        }
        level = next;
    }

    let root = level[0].1;
    store.reset_write_counter();
    (
        store,
        BTree {
            root: Some(root),
            ..BTree::default()
        },
    )
}

fn flush_leaf(store: &mut PageStore, level: &mut Vec<(BKey, PageId)>, entries: Vec<(BKey, Value)>) {
    let min = entries[0].0.clone();
    let id = store.alloc_id();
    store.pages.insert(id, Arc::new(Page::Leaf { entries }));
    level.push((min, id));
}

fn flush_internal(
    store: &mut PageStore,
    level: &mut Vec<(BKey, PageId)>,
    entries: Vec<(BKey, PageId)>,
) {
    let min = entries[0].0.clone();
    let id = store.alloc_id();
    store.pages.insert(id, Arc::new(Page::Internal { entries }));
    level.push((min, id));
}

fn build_btree(fixture: &Fixture, order: Order) -> (PageStore, BTree) {
    let entries = fixture
        .entries
        .iter()
        .map(|entry| (key_for(order, entry), entry.value.clone()))
        .collect();
    bulk_build(entries)
}

fn build_hamt(fixture: &Fixture) -> Arc<HamtNode<Key, Value>> {
    hamt::build_hamt::<Key, Value, _>(
        STRUCTURAL_KEY,
        fixture
            .entries
            .iter()
            .map(|entry| (entry.canonical.clone(), entry.value.clone())),
    )
}

fn hamt_records(root: &Arc<HamtNode<Key, Value>>) -> HashMap<StructuralHash, Vec<u8>> {
    let mut nodes = Vec::new();
    collect_all_nodes(root, &mut nodes);
    nodes
        .into_iter()
        .map(|node| (node.structural_hash, to_persisted(&node).encode_v1()))
        .collect()
}

fn hamt_cold_lookup(
    records: &HashMap<StructuralHash, Vec<u8>>,
    root: &StructuralHash,
    key: &str,
) -> (Option<Value>, ReadStats) {
    let pages = Cell::new(0u64);
    let bytes = Cell::new(0u64);
    let mut reader: PersistedHamtReader<'_, Key, Value, (), _> =
        PersistedHamtReader::new(STRUCTURAL_KEY, |hash| {
            pages.set(pages.get() + 1);
            let record = records.get(hash).cloned();
            if let Some(record) = &record {
                bytes.set(bytes.get() + record.len() as u64);
            }
            Ok::<_, ()>(record)
        });
    let value = reader.get(*root, key).expect("cold HAMT read");
    (
        value,
        ReadStats {
            pages: pages.get(),
            bytes: bytes.get(),
        },
    )
}

fn hamt_full_scan(records: &HashMap<StructuralHash, Vec<u8>>, root: &StructuralHash) -> ReadStats {
    let pages = Cell::new(0u64);
    let bytes = Cell::new(0u64);
    let mut reader: PersistedHamtReader<'_, Key, Value, (), _> =
        PersistedHamtReader::new(STRUCTURAL_KEY, |hash| {
            pages.set(pages.get() + 1);
            let record = records.get(hash).cloned();
            if let Some(record) = &record {
                bytes.set(bytes.get() + record.len() as u64);
            }
            Ok::<_, ()>(record)
        });
    reader
        .for_each_entry(*root, |_key, _value| {})
        .expect("cold HAMT scan");
    ReadStats {
        pages: pages.get(),
        bytes: bytes.get(),
    }
}

fn report_write(label: &str, bytes: u64, rows: usize, elapsed_ns: u128) {
    println!(
        "    {label:<28} {:>10.1} B/op {:>10.1} ns/op",
        bytes as f64 / rows as f64,
        elapsed_ns as f64 / rows as f64
    );
}

fn report_read(label: &str, stats: ReadStats, count: usize) {
    let (pages, bytes) = stats.per(count);
    println!("    {label:<28} {pages:>7.2} pages/op {bytes:>9.1} B/op");
}

/// Measures a stream of `steps` single-event publications plus the cold
/// lookups after the stream. This is the historical-snapshot shape.
fn bench_stream(
    fixture: &Fixture,
    shape: Shape,
    steps: usize,
    hamt_base: &Arc<HamtNode<Key, Value>>,
    store_nat_base: &PageStore,
    tree_nat_base: &BTree,
    store_dom_base: &PageStore,
    tree_dom_base: &BTree,
) {
    let mutations = make_mutations(fixture, shape, steps, 0xA11CE ^ steps as u64);

    // --- HAMT: publish a root after every event ---
    let mut hamt_root = Arc::clone(hamt_base);
    let mut hamt_bytes = 0u64;
    let hamt_start = Instant::now();
    for mutation in &mutations {
        let mut resolver = unreachable_resolver();
        let (new_root, _displaced, created) = hamt::persist_mutation(
            &hamt_root,
            STRUCTURAL_KEY,
            mutation.canonical.clone(),
            Some(mutation.value.clone()),
            &mut resolver,
        )
        .expect("HAMT mutation");
        hamt_bytes += created
            .iter()
            .map(|(_, bytes)| bytes.len() as u64)
            .sum::<u64>();
        hamt_root = new_root;
    }
    let hamt_elapsed = hamt_start.elapsed();

    // --- plain CoW B+tree: commit after every event ---
    let mut store_nat = store_nat_base.clone();
    store_nat.reset_write_counter();
    let mut tree_nat = tree_nat_base.clone();
    let nat_start = Instant::now();
    for mutation in &mutations {
        tree_nat.insert(
            &mut store_nat,
            mutation_key(Order::Natural, mutation),
            mutation.value.clone(),
        );
        tree_nat.commit(&mut store_nat);
    }
    let nat_elapsed = nat_start.elapsed();

    let mut store_dom = store_dom_base.clone();
    store_dom.reset_write_counter();
    let mut tree_dom = tree_dom_base.clone();
    let dom_start = Instant::now();
    for mutation in &mutations {
        tree_dom.insert(
            &mut store_dom,
            mutation_key(Order::DomainFirst, mutation),
            mutation.value.clone(),
        );
        tree_dom.commit(&mut store_dom);
    }
    let dom_elapsed = dom_start.elapsed();

    // --- B+tree + bounded overlay: one delta row per event ---
    let mut store_overlay = store_dom_base.clone();
    store_overlay.reset_write_counter();
    let mut overlay = Overlay::new(tree_dom_base.clone(), OVERLAY_THRESHOLD);
    let overlay_start = Instant::now();
    for mutation in &mutations {
        overlay.insert(
            &mut store_overlay,
            mutation_key(Order::DomainFirst, mutation),
            mutation.value.clone(),
        );
    }
    let overlay_elapsed = overlay_start.elapsed();
    let snapshot_meta = steps as u64 * SNAPSHOT_META_BYTES;
    let overlay_bytes = store_overlay.bytes_written + overlay.row_bytes + snapshot_meta;

    let mut hamt_overlay = HamtOverlay::new(Arc::clone(hamt_base), OVERLAY_THRESHOLD);
    let hamt_overlay_start = Instant::now();
    for mutation in &mutations {
        hamt_overlay.insert(mutation.canonical.clone(), mutation.value.clone());
    }
    let hamt_overlay_elapsed = hamt_overlay_start.elapsed();

    let mut hamt_self = HamtOverlay::with_mode(
        Arc::clone(hamt_base),
        OVERLAY_THRESHOLD,
        OverlayMode::SelfContained,
    );
    let hamt_self_start = Instant::now();
    for mutation in &mutations {
        hamt_self.insert(mutation.canonical.clone(), mutation.value.clone());
    }
    let hamt_self_elapsed = hamt_self_start.elapsed();

    let mut hamt_fork = HamtOverlay::new(Arc::clone(hamt_base), OVERLAY_THRESHOLD);
    let hamt_fork_start = Instant::now();
    for (step, mutation) in mutations.iter().enumerate() {
        // Periodic branch: the new state group descends from a snapshots-old
        // tip, which forces the linear log to compact before extending.
        let parent = if step > 0 && step.is_multiple_of(32) {
            hamt_fork.seq().saturating_sub(8)
        } else {
            hamt_fork.seq()
        };
        hamt_fork.insert_at(mutation.canonical.clone(), mutation.value.clone(), parent);
    }
    let hamt_fork_elapsed = hamt_fork_start.elapsed();

    println!("  stream of {steps} events, shape={shape:?}: write cost (publish every event):");
    report_write("hamt", hamt_bytes, steps, hamt_elapsed.as_nanos());
    report_write(
        "btree natural",
        store_nat.bytes_written,
        steps,
        nat_elapsed.as_nanos(),
    );
    report_write(
        "btree domain-first",
        store_dom.bytes_written,
        steps,
        dom_elapsed.as_nanos(),
    );
    report_write(
        &format!("btree dom + delta/{OVERLAY_THRESHOLD}"),
        overlay_bytes,
        steps,
        overlay_elapsed.as_nanos(),
    );
    report_write(
        &format!("hamt + delta/{OVERLAY_THRESHOLD}"),
        hamt_overlay.bytes_written() + snapshot_meta,
        steps,
        hamt_overlay_elapsed.as_nanos(),
    );
    report_write(
        &format!("hamt + delta/{OVERLAY_THRESHOLD} (self-contained)"),
        hamt_self.bytes_written() + snapshot_meta,
        steps,
        hamt_self_elapsed.as_nanos(),
    );
    report_write(
        &format!("hamt + delta/{OVERLAY_THRESHOLD} (branch every 32)"),
        hamt_fork.bytes_written() + snapshot_meta,
        steps,
        hamt_fork_elapsed.as_nanos(),
    );
    println!(
        "    overlay writes include {SNAPSHOT_META_BYTES} B/snapshot for (state_group_id, base_root, seq)"
    );
    println!(
        "    hamt + delta with a {FORK_OVERLAY_BYTES} B CoW overlay per snapshot: {:.1} B/op",
        (hamt_overlay.bytes_written() + steps as u64 * FORK_OVERLAY_BYTES) as f64 / steps as f64
    );
    println!(
        "    overlay compactions: btree {}, hamt {} ({} / {} rows pending at tip)",
        overlay.compactions,
        hamt_overlay.compactions,
        overlay.delta.len(),
        hamt_overlay.delta.len()
    );

    // Lookup keys: half untouched by the stream, half from the last 64
    // mutations. The untouched half is the cold historical case; the recent
    // half is where an overlay should win.
    let recent: HashSet<&str> = mutations
        .iter()
        .rev()
        .take(64)
        .map(|mutation| mutation.canonical.as_str())
        .collect();
    let mut cold_entries: Vec<&Entry> = fixture
        .entries
        .iter()
        .filter(|entry| !recent.contains(entry.canonical.as_str()))
        .take(LOOKUPS / 2)
        .collect();
    if cold_entries.is_empty() {
        cold_entries = fixture.entries.iter().take(LOOKUPS / 2).collect();
    }
    let mut hot_entries: Vec<&Entry> = fixture
        .entries
        .iter()
        .filter(|entry| recent.contains(entry.canonical.as_str()))
        .take(LOOKUPS / 2)
        .collect();
    if hot_entries.is_empty() {
        hot_entries = cold_entries.clone();
    }
    let mut queries: Vec<&Entry> = cold_entries;
    queries.extend(hot_entries);

    let hamt_node_records = hamt_records(&hamt_root);
    let mut hamt_reads = ReadStats::default();
    for entry in &queries {
        let (value, stats) = hamt_cold_lookup(
            &hamt_node_records,
            &hamt_root.structural_hash,
            &entry.canonical,
        );
        assert!(value.is_some(), "HAMT lookup must find {}", entry.canonical);
        hamt_reads.add(stats);
    }

    let mut nat_reads = ReadStats::default();
    for entry in &queries {
        let value = tree_nat.lookup(&store_nat, &key_for(Order::Natural, entry), &mut nat_reads);
        assert!(value.is_some(), "natural B+tree lookup must find key");
    }

    let mut dom_reads = ReadStats::default();
    for entry in &queries {
        let value = tree_dom.lookup(
            &store_dom,
            &key_for(Order::DomainFirst, entry),
            &mut dom_reads,
        );
        assert!(value.is_some(), "domain-first B+tree lookup must find key");
    }

    let mut overlay_hits = ReadStats::default();
    let mut overlay_hit_count = 0usize;
    let mut overlay_misses = ReadStats::default();
    let mut overlay_miss_count = 0usize;
    let overlay_read_start = Instant::now();
    for entry in &queries {
        let key = key_for(Order::DomainFirst, entry);
        let hit = overlay.delta.contains_key(&key);
        let mut stats = ReadStats::default();
        let value = overlay.lookup(&store_overlay, &key, &mut stats);
        assert!(value.is_some(), "overlay lookup must find key");
        if hit {
            overlay_hits.add(stats);
            overlay_hit_count += 1;
        } else {
            overlay_misses.add(stats);
            overlay_miss_count += 1;
        }
    }
    let overlay_read_elapsed = overlay_read_start.elapsed();

    let hamt_overlay_records = hamt_records(&hamt_overlay.base);
    let mut hamt_overlay_hits = ReadStats::default();
    let mut hamt_overlay_hit_count = 0usize;
    let mut hamt_overlay_misses = ReadStats::default();
    let mut hamt_overlay_miss_count = 0usize;
    for entry in &queries {
        let hit = hamt_overlay.delta.contains_key(&entry.canonical);
        let mut stats = ReadStats::default();
        let value = hamt_overlay.lookup(&hamt_overlay_records, &entry.canonical, &mut stats);
        assert!(value.is_some(), "HAMT overlay lookup must find key");
        if hit {
            hamt_overlay_hits.add(stats);
            hamt_overlay_hit_count += 1;
        } else {
            hamt_overlay_misses.add(stats);
            hamt_overlay_miss_count += 1;
        }
    }

    println!("  cold point lookup (half historical, half recent):");
    report_read("hamt", hamt_reads, queries.len());
    report_read("btree natural", nat_reads, queries.len());
    report_read("btree domain-first", dom_reads, queries.len());
    if overlay_hit_count > 0 {
        report_read(
            &format!("btree dom + delta (hit {overlay_hit_count})"),
            overlay_hits,
            overlay_hit_count,
        );
    }
    if overlay_miss_count > 0 {
        report_read(
            &format!("btree dom + delta (miss {overlay_miss_count})"),
            overlay_misses,
            overlay_miss_count,
        );
    }
    if hamt_overlay_hit_count > 0 {
        report_read(
            &format!("hamt + delta (hit {hamt_overlay_hit_count})"),
            hamt_overlay_hits,
            hamt_overlay_hit_count,
        );
    }
    if hamt_overlay_miss_count > 0 {
        report_read(
            &format!("hamt + delta (miss {hamt_overlay_miss_count})"),
            hamt_overlay_misses,
            hamt_overlay_miss_count,
        );
    }
    println!(
        "    overlay lookup CPU (model): {:.1} ns/op",
        overlay_read_elapsed.as_nanos() as f64 / queries.len() as f64,
    );
    println!();
}

/// Measures a single coalesced batch of `delta` mutations, which is the
/// "resolve a small delta, publish one state group" shape.
fn bench_batch(
    fixture: &Fixture,
    shape: Shape,
    delta: usize,
    hamt_base: &Arc<HamtNode<Key, Value>>,
    store_nat_base: &PageStore,
    tree_nat_base: &BTree,
    store_dom_base: &PageStore,
    tree_dom_base: &BTree,
) {
    let mutations = make_mutations(fixture, shape, delta, 0xB47C4 ^ delta as u64);

    let mut hamt_root = Arc::clone(hamt_base);
    let hamt_start = Instant::now();
    let hamt_bytes;
    {
        let mut resolver = unreachable_resolver();
        let (new_root, _displaced, created) = hamt::persist_mutations(
            &hamt_root,
            STRUCTURAL_KEY,
            mutations
                .iter()
                .map(|mutation| (mutation.canonical.clone(), Some(mutation.value.clone()))),
            &mut resolver,
        )
        .expect("HAMT batch");
        hamt_bytes = created.iter().map(|(_, bytes)| bytes.len() as u64).sum();
        hamt_root = new_root;
    }
    let hamt_elapsed = hamt_start.elapsed();

    let mut store_nat = store_nat_base.clone();
    store_nat.reset_write_counter();
    let mut tree_nat = tree_nat_base.clone();
    let nat_start = Instant::now();
    for mutation in &mutations {
        tree_nat.insert(
            &mut store_nat,
            mutation_key(Order::Natural, mutation),
            mutation.value.clone(),
        );
    }
    tree_nat.commit(&mut store_nat);
    let nat_elapsed = nat_start.elapsed();

    let mut store_dom = store_dom_base.clone();
    store_dom.reset_write_counter();
    let mut tree_dom = tree_dom_base.clone();
    let dom_start = Instant::now();
    for mutation in &mutations {
        tree_dom.insert(
            &mut store_dom,
            mutation_key(Order::DomainFirst, mutation),
            mutation.value.clone(),
        );
    }
    tree_dom.commit(&mut store_dom);
    let dom_elapsed = dom_start.elapsed();

    let mut store_overlay = store_dom_base.clone();
    store_overlay.reset_write_counter();
    let mut overlay = Overlay::new(tree_dom_base.clone(), OVERLAY_THRESHOLD);
    let overlay_start = Instant::now();
    for mutation in &mutations {
        overlay.insert(
            &mut store_overlay,
            mutation_key(Order::DomainFirst, mutation),
            mutation.value.clone(),
        );
    }
    let overlay_elapsed = overlay_start.elapsed();
    let snapshot_meta = SNAPSHOT_META_BYTES;
    let overlay_bytes = store_overlay.bytes_written + overlay.row_bytes + snapshot_meta;

    let mut hamt_overlay = HamtOverlay::new(Arc::clone(hamt_base), OVERLAY_THRESHOLD);
    let hamt_overlay_start = Instant::now();
    for mutation in &mutations {
        hamt_overlay.insert(mutation.canonical.clone(), mutation.value.clone());
    }
    let hamt_overlay_elapsed = hamt_overlay_start.elapsed();

    let mut hamt_self = HamtOverlay::with_mode(
        Arc::clone(hamt_base),
        OVERLAY_THRESHOLD,
        OverlayMode::SelfContained,
    );
    let hamt_self_start = Instant::now();
    for mutation in &mutations {
        hamt_self.insert(mutation.canonical.clone(), mutation.value.clone());
    }
    let hamt_self_elapsed = hamt_self_start.elapsed();

    println!("  batch delta={delta}, shape={shape:?}: write cost (publish once):");
    report_write("hamt", hamt_bytes, delta, hamt_elapsed.as_nanos());
    report_write(
        "btree natural",
        store_nat.bytes_written,
        delta,
        nat_elapsed.as_nanos(),
    );
    report_write(
        "btree domain-first",
        store_dom.bytes_written,
        delta,
        dom_elapsed.as_nanos(),
    );
    report_write(
        &format!("btree dom + delta/{OVERLAY_THRESHOLD}"),
        overlay_bytes,
        delta,
        overlay_elapsed.as_nanos(),
    );
    report_write(
        &format!("hamt + delta/{OVERLAY_THRESHOLD}"),
        hamt_overlay.bytes_written() + snapshot_meta,
        delta,
        hamt_overlay_elapsed.as_nanos(),
    );
    report_write(
        &format!("hamt + delta/{OVERLAY_THRESHOLD} (self-contained)"),
        hamt_self.bytes_written() + snapshot_meta,
        delta,
        hamt_self_elapsed.as_nanos(),
    );
    black_box(hamt_root);
    black_box(hamt_overlay.base);
    black_box(hamt_self.base);
    println!();
}

/// Measures a scan of one domain's members. The natural-order tree cannot
/// express that as one contiguous range, so it scans the whole member prefix
/// and filters; HAMT has no ordered index and scans all nodes.
fn bench_scan(
    hamt_root: &Arc<HamtNode<Key, Value>>,
    store_nat: &PageStore,
    tree_nat: &BTree,
    store_dom: &PageStore,
    tree_dom: &BTree,
) {
    let domain = "matrix.org";
    let domain_prefix = format!("m.room.member\0{domain}\0");
    let domain_end = format!("{domain_prefix}\u{10FFFF}");
    let member_prefix = "m.room.member\0";
    let member_end = format!("{member_prefix}\u{10FFFF}");

    let mut dom_entries = Vec::new();
    let mut dom_stats = ReadStats::default();
    let dom_start = Instant::now();
    tree_dom.scan_range(
        store_dom,
        &domain_prefix,
        &domain_end,
        &mut dom_entries,
        &mut dom_stats,
    );
    let dom_elapsed = dom_start.elapsed();

    let mut nat_entries = Vec::new();
    let mut nat_stats = ReadStats::default();
    let nat_start = Instant::now();
    tree_nat.scan_range(
        store_nat,
        member_prefix,
        &member_end,
        &mut nat_entries,
        &mut nat_stats,
    );
    let nat_elapsed = nat_start.elapsed();

    let records = hamt_records(hamt_root);
    let hamt_start = Instant::now();
    let hamt_stats = hamt_full_scan(&records, &hamt_root.structural_hash);
    let hamt_elapsed = hamt_start.elapsed();

    println!("  range scan, members of {domain}:");
    println!(
        "    btree domain-first: {} rows, {} pages, {} B, {:.1} us",
        dom_entries.len(),
        dom_stats.pages,
        dom_stats.bytes,
        dom_elapsed.as_nanos() as f64 / 1000.0
    );
    println!(
        "    btree natural (all members): {} rows, {} pages, {} B, {:.1} us",
        nat_entries.len(),
        nat_stats.pages,
        nat_stats.bytes,
        nat_elapsed.as_nanos() as f64 / 1000.0
    );
    println!(
        "    hamt full scan: {} pages, {} B, {:.1} us (no ordered range)",
        hamt_stats.pages,
        hamt_stats.bytes,
        hamt_elapsed.as_nanos() as f64 / 1000.0
    );
    println!();
}

/// Warmed CPU comparison for the single-item fast path and the existing
/// sequential batch path. This does not isolate hashing/allocation, but it
/// removes the one-shot cold-start noise and gives the batch-merge work a
/// stable baseline.
fn bench_persist_modes(fixture: &Fixture, hamt_base: &Arc<HamtNode<Key, Value>>) {
    const REPS: usize = 32;
    for (label, shape) in [("random", Shape::Random), ("join", Shape::Join)] {
        println!("  persist CPU (warmed, {label} batches; duplicates folded):");
        for delta in [1usize, 10, 50, 100] {
            let mutations = make_mutations(fixture, shape, delta, 0xFEED ^ delta as u64);
            for _ in 0..2 {
                let mut resolver = unreachable_resolver();
                let _ = hamt::persist_mutations(
                    hamt_base,
                    STRUCTURAL_KEY,
                    mutations
                        .iter()
                        .map(|mutation| (mutation.canonical.clone(), Some(mutation.value.clone()))),
                    &mut resolver,
                )
                .expect("warmup batch");
            }
            let start = Instant::now();
            let mut bytes = 0u64;
            for _ in 0..REPS {
                let mut resolver = unreachable_resolver();
                let (root, _displaced, created) = hamt::persist_mutations(
                    hamt_base,
                    STRUCTURAL_KEY,
                    mutations
                        .iter()
                        .map(|mutation| (mutation.canonical.clone(), Some(mutation.value.clone()))),
                    &mut resolver,
                )
                .expect("batch");
                bytes += created
                    .iter()
                    .map(|(_, bytes)| bytes.len() as u64)
                    .sum::<u64>();
                black_box(root);
            }
            let elapsed = start.elapsed();
            println!(
                "    sequential delta={delta:<3} {:>10.1} ns/op {:>8.1} B/op",
                elapsed.as_nanos() as f64 / (REPS * delta) as f64,
                bytes as f64 / (REPS * delta) as f64,
            );

            for _ in 0..2 {
                let mut resolver = unreachable_resolver();
                let _ = hamt::persist_mutations_batch(
                    hamt_base,
                    STRUCTURAL_KEY,
                    mutations
                        .iter()
                        .map(|mutation| (mutation.canonical.clone(), Some(mutation.value.clone()))),
                    &mut resolver,
                )
                .expect("warmup batch merge");
            }
            let start = Instant::now();
            let mut bytes = 0u64;
            for _ in 0..REPS {
                let mut resolver = unreachable_resolver();
                let (root, _displaced, created) = hamt::persist_mutations_batch(
                    hamt_base,
                    STRUCTURAL_KEY,
                    mutations
                        .iter()
                        .map(|mutation| (mutation.canonical.clone(), Some(mutation.value.clone()))),
                    &mut resolver,
                )
                .expect("batch merge");
                bytes += created
                    .iter()
                    .map(|(_, bytes)| bytes.len() as u64)
                    .sum::<u64>();
                black_box(root);
            }
            let elapsed = start.elapsed();
            println!(
                "    merge      delta={delta:<3} {:>10.1} ns/op {:>8.1} B/op",
                elapsed.as_nanos() as f64 / (REPS * delta) as f64,
                bytes as f64 / (REPS * delta) as f64,
            );
        }
    }

    let mutation = &make_mutations(fixture, Shape::Random, 1, 0xFEED)[0];
    let single_reps = REPS * 8;
    let start = Instant::now();
    let mut bytes = 0u64;
    for _ in 0..single_reps {
        let mut resolver = unreachable_resolver();
        let (root, _displaced, created) = hamt::persist_mutation(
            hamt_base,
            STRUCTURAL_KEY,
            mutation.canonical.clone(),
            Some(mutation.value.clone()),
            &mut resolver,
        )
        .expect("single mutation");
        bytes += created
            .iter()
            .map(|(_, bytes)| bytes.len() as u64)
            .sum::<u64>();
        black_box(root);
    }
    let elapsed = start.elapsed();
    println!(
        "    single persist_mutation {:>10.1} ns/op {:>8.1} B/op",
        elapsed.as_nanos() as f64 / single_reps as f64,
        bytes as f64 / single_reps as f64,
    );
    println!();
}

fn bench_layout(n: usize) {
    let fixture = make_fixture(n, 0x5EED_0000 + n as u64);

    let build_start = Instant::now();
    let hamt_base = build_hamt(&fixture);
    let hamt_build = build_start.elapsed();
    let hamt_build_bytes: u64 = hamt_records(&hamt_base)
        .values()
        .map(|bytes| bytes.len() as u64)
        .sum();

    let nat_build_start = Instant::now();
    let (store_nat, tree_nat) = build_btree(&fixture, Order::Natural);
    let nat_build = nat_build_start.elapsed();
    let nat_build_bytes: u64 = store_nat
        .pages
        .values()
        .map(|page| page.encoded_len() as u64)
        .sum();

    let dom_build_start = Instant::now();
    let (store_dom, tree_dom) = build_btree(&fixture, Order::DomainFirst);
    let dom_build = dom_build_start.elapsed();
    let dom_build_bytes: u64 = store_dom
        .pages
        .values()
        .map(|page| page.encoded_len() as u64)
        .sum();

    println!("== state layout, n={n} ==");
    println!(
        "  build: hamt {:.1} ms / {} KiB, btree-nat {:.1} ms / {} KiB, btree-dom {:.1} ms / {} KiB",
        hamt_build.as_nanos() as f64 / 1e6,
        hamt_build_bytes / 1024,
        nat_build.as_nanos() as f64 / 1e6,
        nat_build_bytes / 1024,
        dom_build.as_nanos() as f64 / 1e6,
        dom_build_bytes / 1024
    );
    println!(
        "  note: bytes/pages are the comparison; CPU is model-only (no disk I/O, and the \
         B+tree model does not decode pages)."
    );
    println!();
    bench_persist_modes(&fixture, &hamt_base);

    for shape in [
        Shape::Random,
        Shape::Clustered,
        Shape::Adjacent,
        Shape::Join,
    ] {
        bench_stream(
            &fixture, shape, 200, &hamt_base, &store_nat, &tree_nat, &store_dom, &tree_dom,
        );
        for delta in [1usize, 10, 50, 100] {
            bench_batch(
                &fixture, shape, delta, &hamt_base, &store_nat, &tree_nat, &store_dom, &tree_dom,
            );
        }
    }

    bench_scan(&hamt_base, &store_nat, &tree_nat, &store_dom, &tree_dom);
}

/// Runs the state-layout benchmark suite.
pub fn run() {
    for &n in &[1_024usize, 8_192, 32_768] {
        bench_layout(n);
    }
}
