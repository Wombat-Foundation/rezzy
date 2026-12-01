//! Cold-storage reader for persisted HAMT nodes.
//!
//! A persisted CHAMP is a content-addressed tree of `MTHN` records plus a root
//! identity (see [`crate::state::hamt_root`] for the Matrix state-HAMT root
//! record). This reader resolves only the nodes a traversal touches, verifies
//! each decoded node against the structural hash that selected it, and caches
//! resolved nodes for the duration of the read.
//!
//! It deliberately takes a byte loader instead of a storage trait: callers
//! already know how to fetch a record by structural hash, and keeping the
//! dependency out of this module lets the same reader serve the CLI, a
//! homeserver, and tests.
//!
//! See [`crate::hamt`] for the deferred lazy-resolver and typed-root notes.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::fmt;
use core::ops::Deref;

use super::codec::PersistedInternalNode;
use super::{map_index, HamtCodec, HamtNode, NodeRef, StructuralHash, HAMT_MAX_DEPTH};

/// Why a persisted HAMT could not be read.
#[derive(Debug)]
pub enum HamtReadError<E> {
    /// The caller's storage callback failed.
    Load(E),
    /// The root, or one of its children, has no record in storage.
    ///
    /// A referenced-but-absent node is corruption: a persisted root is only
    /// published after every node it names is durable.
    Missing(StructuralHash),
    /// The record was not a valid v1 node, or its bytes did not reproduce the
    /// structural hash that selected it.
    Decode(&'static str),
}

impl<E: fmt::Display> fmt::Display for HamtReadError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Load(error) => write!(f, "persisted HAMT load failed: {error}"),
            Self::Missing(hash) => {
                write!(f, "persisted HAMT node ")?;
                for byte in hash {
                    write!(f, "{byte:02x}")?;
                }
                write!(f, " is missing")
            }
            Self::Decode(message) => {
                write!(f, "persisted HAMT node is invalid: {message}")
            }
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for HamtReadError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Load(error) => Some(error),
            Self::Missing(_) | Self::Decode(_) => None,
        }
    }
}

/// A lazily resolved, verified view over one persisted HAMT.
///
/// `load` receives a structural hash and returns the encoded `MTHN` record, or
/// `None` when no such record exists. `structural_key` is the same key the
/// tree was built with: it is mixed into every structural hash, so a node
/// decoded under the wrong key fails verification instead of silently
/// producing a different tree.
///
/// Resolved nodes are cached, so repeated lookups and a full walk share one
/// decode per node. The cache lives as long as the reader.
pub struct PersistedHamtReader<'k, K, V, E, L>
where
    K: HamtCodec,
    V: HamtCodec,
    L: FnMut(&StructuralHash) -> Result<Option<Vec<u8>>, E>,
{
    structural_key: &'k [u8],
    load: L,
    route: fn(&K, &[u8]) -> StructuralHash,
    cache: BTreeMap<StructuralHash, Arc<HamtNode<K, V>>>,
}

/// Production routing: the keyed structural hash used by every public tree
/// builder.
fn default_route<K: HamtCodec>(key: &K, structural_key: &[u8]) -> StructuralHash {
    super::key_path_hash(structural_key, key)
}

struct PendingQuery<'a, K> {
    output: usize,
    key: &'a K,
    path_hash: StructuralHash,
    node_hash: StructuralHash,
}

/// An immutable HAMT node that was decoded and verified against its
/// structural hash. The private field prevents callers from wrapping an
/// arbitrary public `HamtNode` and presenting it as verified cache data.
#[derive(Clone)]
pub struct VerifiedHamtNode<K, V> {
    node: Arc<HamtNode<K, V>>,
}

impl<K, V> VerifiedHamtNode<K, V> {
    /// Decodes a persisted node and verifies its structural hash.
    ///
    /// # Errors
    /// Returns the codec or structural-hash validation error.
    pub fn decode_v1_verified(
        bytes: &[u8],
        structural_key: &[u8],
        expected_hash: StructuralHash,
    ) -> Result<Self, &'static str>
    where
        K: HamtCodec,
        V: HamtCodec,
    {
        let node = PersistedInternalNode::<K, V>::decode_v1_verified(
            bytes,
            structural_key,
            expected_hash,
        )?;
        Ok(Self {
            node: Arc::new(node),
        })
    }

    /// Returns the node's verified structural hash.
    #[must_use]
    pub fn structural_hash(&self) -> StructuralHash {
        self.node.structural_hash
    }

    /// Clones the immutable node pointer for storage in a caller-owned cache.
    #[must_use]
    pub fn arc_clone(&self) -> Arc<HamtNode<K, V>> {
        Arc::clone(&self.node)
    }
}

impl<K, V> Deref for VerifiedHamtNode<K, V> {
    type Target = HamtNode<K, V>;

    fn deref(&self) -> &Self::Target {
        &self.node
    }
}

type BatchedStep<'a, K, V> = Result<(usize, Option<V>, Option<PendingQuery<'a, K>>), &'static str>;

fn step_batched_query<'a, K, V>(
    node: &HamtNode<K, V>,
    query: &PendingQuery<'a, K>,
    depth: usize,
    structural_key: &[u8],
    route: fn(&K, &[u8]) -> StructuralHash,
) -> BatchedStep<'a, K, V>
where
    K: HamtCodec + Eq,
    V: HamtCodec + Clone,
{
    if let Some(reason) = node.shape_error() {
        return Err(reason);
    }
    if depth > HAMT_MAX_DEPTH {
        return Err("HAMT exceeds maximum depth");
    }

    if node.is_collision() {
        if depth != HAMT_MAX_DEPTH {
            return Err("misplaced collision bucket");
        }
        let actual = super::collision_route_hash(&node.leaves, |key| route(key, structural_key))?;
        if actual != query.path_hash {
            return Err("collision bucket routes to a different path hash");
        }
        let value = node
            .leaves
            .iter()
            .find(|(key, _)| key == query.key)
            .map(|(_, value)| value.clone());
        return Ok((query.output, value, None));
    }
    if depth == HAMT_MAX_DEPTH {
        return Err("terminal node is not a collision bucket");
    }

    let slot = super::bucket_index(&query.path_hash, depth);
    let bit = 1_u32 << slot;
    if node.datamap & bit != 0 {
        let index = map_index(node.datamap, slot);
        let (leaf_key, leaf_value) = &node.leaves[index];
        let leaf_hash = route(leaf_key, structural_key);
        super::validate_leaf_route_prefix(&leaf_hash, &query.path_hash, depth)?;
        let value = (leaf_key == query.key).then(|| leaf_value.clone());
        return Ok((query.output, value, None));
    }
    if node.nodemap & bit != 0 {
        let index = map_index(node.nodemap, slot);
        return Ok((
            query.output,
            None,
            Some(PendingQuery {
                output: query.output,
                key: query.key,
                path_hash: query.path_hash,
                node_hash: node.children[index].structural_hash(),
            }),
        ));
    }
    Ok((query.output, None, None))
}

impl<'k, K, V, E, L> PersistedHamtReader<'k, K, V, E, L>
where
    K: HamtCodec,
    V: HamtCodec,
    L: FnMut(&StructuralHash) -> Result<Option<Vec<u8>>, E>,
{
    /// Open a reader over a tree root baked with `structural_key`.
    #[must_use]
    pub fn new(structural_key: &'k [u8], load: L) -> Self {
        Self {
            structural_key,
            load,
            route: default_route::<K>,
            cache: BTreeMap::new(),
        }
    }

    /// Test-only constructor with an injectable routing hash, matching the
    /// `build_hamt_with_routing` fixture hook.
    #[cfg(test)]
    pub(crate) fn new_with_route(
        structural_key: &'k [u8],
        load: L,
        route: fn(&K, &[u8]) -> StructuralHash,
    ) -> Self {
        Self {
            structural_key,
            load,
            route,
            cache: BTreeMap::new(),
        }
    }

    /// Load and verify the node with `hash`, reusing a cached decode.
    fn node(&mut self, hash: &StructuralHash) -> Result<Arc<HamtNode<K, V>>, HamtReadError<E>> {
        if let Some(node) = self.cache.get(hash) {
            return Ok(Arc::clone(node));
        }
        let bytes = (self.load)(hash).map_err(HamtReadError::Load)?;
        let bytes = bytes.ok_or(HamtReadError::Missing(*hash))?;
        let node =
            PersistedInternalNode::<K, V>::decode_v1_verified(&bytes, self.structural_key, *hash)
                .map_err(HamtReadError::Decode)?;
        let node = Arc::new(node);
        self.cache.insert(*hash, Arc::clone(&node));
        Ok(node)
    }

    /// Look up one key under `root`, routing with the default key hash.
    ///
    /// `root` is the structural hash of the root node, not the state-group id
    /// from the root record. Callers that hold a root record should pass its
    /// [`StateHamtRoot::root_hash`](crate::state::hamt_root::StateHamtRoot::root_hash).
    ///
    /// # Errors
    /// Returns [`HamtReadError`] when a touched node is missing, unreadable,
    /// or fails structural-hash verification.
    pub fn get<Q>(&mut self, root: StructuralHash, key: &Q) -> Result<Option<V>, HamtReadError<E>>
    where
        K: Eq + Borrow<Q>,
        V: Clone,
        Q: super::HamtRoutingKey + Eq + ?Sized,
    {
        let path_hash = super::key_path_hash(self.structural_key, key);
        self.get_by_path_hash(root, key, &path_hash)
    }

    /// Look up one key using a previously computed routing hash.
    ///
    /// This is useful when the caller already has the same path hash used to
    /// build the tree. `get` is simpler for ordinary reads.
    ///
    /// The descent also verifies that any ordinary leaf it lands on routes
    /// through every ancestor slot and through the terminal slot selected by
    /// `path_hash`. An internal node with no leaves cannot expose ancestor
    /// misplacement from its own bytes alone, so the check applies whenever a
    /// leaf or collision bucket is reached.
    ///
    /// # Errors
    /// Returns [`HamtReadError`] when a touched node is missing, unreadable,
    /// or fails structural-hash or trie-path verification.
    pub fn get_by_path_hash<Q>(
        &mut self,
        root: StructuralHash,
        key: &Q,
        path_hash: &StructuralHash,
    ) -> Result<Option<V>, HamtReadError<E>>
    where
        K: Eq + Borrow<Q>,
        V: Clone,
        Q: Eq + ?Sized,
    {
        let route = self.route;
        let structural_key = self.structural_key;
        let root_node = self.node(&root)?;
        let mut resolver = |hash: &StructuralHash| self.node(hash);
        let mut validate_leaf = |stored_key: &K, expected: &StructuralHash, depth: usize| {
            let actual = route(stored_key, structural_key);
            super::validate_leaf_route_prefix(&actual, expected, depth)
        };
        let mut validate_collision = |leaves: &[(K, V)], expected: &StructuralHash| {
            let actual = super::collision_route_hash(leaves, |key| route(key, structural_key))?;
            if actual == *expected {
                Ok(())
            } else {
                Err("collision bucket routes to a different path hash")
            }
        };
        root_node
            .search_by_path_hash_checked(
                key,
                path_hash,
                &mut resolver,
                &mut validate_leaf,
                &mut validate_collision,
            )
            .map_err(|error| match error {
                super::HamtTraversalError::Resolve(error) => error,
                super::HamtTraversalError::CorruptNode(reason) => HamtReadError::Decode(reason),
                super::HamtTraversalError::MaxDepthExceeded { depth }
                    if depth == super::HAMT_MAX_DEPTH =>
                {
                    HamtReadError::Decode("terminal node is not a collision bucket")
                }
                super::HamtTraversalError::MaxDepthExceeded { .. } => {
                    HamtReadError::Decode("HAMT exceeds maximum depth")
                }
            })
    }

    /// Look up each key under `root`, in order.
    ///
    /// # Errors
    /// Returns [`HamtReadError`] on the first node that cannot be read.
    pub fn get_many(
        &mut self,
        root: StructuralHash,
        keys: &[K],
    ) -> Result<Vec<Option<V>>, HamtReadError<E>>
    where
        K: Eq,
        V: Clone,
    {
        let mut values = Vec::with_capacity(keys.len());
        for key in keys {
            values.push(self.get(root, key)?);
        }
        Ok(values)
    }

    /// Look up each key under `root`, fetching uncached nodes in batches by
    /// trie depth. The loader must return one result per requested hash, in
    /// the same order as `hashes`.
    ///
    /// This is useful when the backing store can coalesce sibling-node reads.
    /// The existing [`Self::get_many`] remains the simpler sequential path.
    ///
    /// # Errors
    /// Returns [`HamtReadError`] when a touched node is missing, unreadable,
    /// malformed, or fails structural-hash or trie-path verification. A batch
    /// loader that returns the wrong number of results is reported as a decode
    /// error.
    pub fn get_many_batched<B>(
        &mut self,
        root: StructuralHash,
        keys: &[K],
        load_many: B,
    ) -> Result<Vec<Option<V>>, HamtReadError<E>>
    where
        K: Eq,
        V: Clone,
        B: FnMut(&[StructuralHash]) -> Result<Vec<Option<Vec<u8>>>, E>,
    {
        self.get_many_cached(root, keys, |_| None, load_many, |_, _| {})
    }

    /// Look up keys while consulting and populating a caller-owned cache of
    /// verified immutable nodes. Cache misses are loaded in depth frontiers.
    /// A cached node is still checked against the requested hash before use,
    /// and all trie shape and route checks are identical to
    /// [`Self::get_many_batched`].
    ///
    /// `cache_get` must return only nodes created by
    /// [`VerifiedHamtNode::decode_v1_verified`] or another trusted `rezzy`
    /// verification path. `cache_put` receives nodes only after verified
    /// decoding. The wrapper's private field prevents callers from forging a
    /// verified handle from an arbitrary public `HamtNode`.
    ///
    /// # Errors
    /// Returns [`HamtReadError`] when a touched node is missing, unreadable,
    /// malformed, or fails structural-hash or trie-path verification. A batch
    /// loader that returns the wrong number of results is reported as a decode
    /// error.
    pub fn get_many_cached<G, B, P>(
        &mut self,
        root: StructuralHash,
        keys: &[K],
        mut cache_get: G,
        mut load_many: B,
        mut cache_put: P,
    ) -> Result<Vec<Option<V>>, HamtReadError<E>>
    where
        K: Eq,
        V: Clone,
        G: FnMut(&StructuralHash) -> Option<VerifiedHamtNode<K, V>>,
        B: FnMut(&[StructuralHash]) -> Result<Vec<Option<Vec<u8>>>, E>,
        P: FnMut(StructuralHash, VerifiedHamtNode<K, V>),
    {
        let mut values = core::iter::repeat_with(|| None)
            .take(keys.len())
            .collect::<Vec<Option<V>>>();
        if keys.is_empty() {
            return Ok(values);
        }

        let route = self.route;
        let structural_key = self.structural_key;
        let mut active = keys
            .iter()
            .enumerate()
            .map(|(output, key)| PendingQuery {
                output,
                key,
                path_hash: route(key, structural_key),
                node_hash: root,
            })
            .collect::<Vec<_>>();
        let mut missing = Vec::new();
        let mut missing_seen = BTreeSet::new();

        for depth in 0..=HAMT_MAX_DEPTH {
            if active.is_empty() {
                break;
            }

            missing.clear();
            missing_seen.clear();
            for query in &active {
                if self.cache.contains_key(&query.node_hash) {
                    continue;
                }
                if let Some(node) = cache_get(&query.node_hash) {
                    if node.structural_hash() != query.node_hash {
                        return Err(HamtReadError::Decode(
                            "verified node cache returned a node under the wrong hash",
                        ));
                    }
                    self.cache.insert(query.node_hash, node.arc_clone());
                } else if missing_seen.insert(query.node_hash) {
                    missing.push(query.node_hash);
                }
            }

            if !missing.is_empty() {
                let loaded = load_many(&missing).map_err(HamtReadError::Load)?;
                if loaded.len() != missing.len() {
                    return Err(HamtReadError::Decode(
                        "batch loader returned the wrong number of nodes",
                    ));
                }
                for (hash, bytes) in missing.iter().zip(loaded) {
                    let bytes = bytes.ok_or(HamtReadError::Missing(*hash))?;
                    let node =
                        VerifiedHamtNode::<K, V>::decode_v1_verified(&bytes, structural_key, *hash)
                            .map_err(HamtReadError::Decode)?;
                    self.cache.insert(*hash, node.arc_clone());
                    cache_put(*hash, node);
                }
            }

            let mut next = Vec::with_capacity(active.len());
            for query in active {
                let Some(node) = self.cache.get(&query.node_hash) else {
                    return Err(HamtReadError::Decode(
                        "batch loader omitted a requested node",
                    ));
                };
                let (output, value, child) =
                    step_batched_query(node, &query, depth, structural_key, route)
                        .map_err(HamtReadError::Decode)?;
                values[output] = value;
                if let Some(child) = child {
                    next.push(child);
                }
            }
            active = next;
        }

        Ok(values)
    }

    /// Visit every key/value pair under `root` in trie order.
    ///
    /// Every ordinary leaf is checked against the slots that led to it, so a
    /// record stored below a subtree its key never selects is reported as
    /// corruption instead of being visited. An internal node with no leaves
    /// cannot reveal ancestor misplacement from its own bytes alone.
    ///
    /// # Errors
    /// Returns [`HamtReadError`] when a touched node is missing or invalid.
    pub fn for_each_entry<F>(
        &mut self,
        root: StructuralHash,
        mut visit: F,
    ) -> Result<(), HamtReadError<E>>
    where
        F: FnMut(&K, &V),
    {
        enum Pending<K, V> {
            Node(Arc<HamtNode<K, V>>, usize),
            Entry(Arc<HamtNode<K, V>>, usize, usize),
        }

        // Iterative walk with an explicit depth bound, so a malformed chain of
        // persisted nodes errors instead of overflowing the stack. Pending
        // entries are pushed in descending slot order, so popping interleaves
        // leaves and child subtrees in the node's actual trie-slot order.
        let route = self.route;
        let structural_key = self.structural_key;
        let mut stack = vec![Pending::Node(self.node(&root)?, 0_usize)];
        // Slots leading to the current node. A child is popped as soon as it
        // is pushed, so `path[..depth]` always describes the node in hand.
        let mut path = [0_usize; HAMT_MAX_DEPTH];
        while let Some(pending) = stack.pop() {
            match pending {
                Pending::Node(node, depth) => {
                    if let Some(reason) = node.shape_error() {
                        return Err(HamtReadError::Decode(reason));
                    }
                    if node.is_collision() {
                        if depth != super::HAMT_MAX_DEPTH {
                            return Err(HamtReadError::Decode("misplaced collision bucket"));
                        }
                        let hash = super::collision_route_hash(&node.leaves, |key| {
                            route(key, structural_key)
                        })
                        .map_err(|_| {
                            HamtReadError::Decode(
                                "collision bucket leaves route to different path hashes",
                            )
                        })?;
                        // A bucket sits at the routing limit, so every slot
                        // of `path` must be the one its route selects.
                        if path
                            .iter()
                            .enumerate()
                            .any(|(level, &slot)| super::bucket_index(&hash, level) != slot)
                        {
                            return Err(HamtReadError::Decode(
                                "collision bucket does not match its trie path",
                            ));
                        }
                        for (key, value) in &node.leaves {
                            visit(key, value);
                        }
                        continue;
                    }
                    if depth >= HAMT_MAX_DEPTH {
                        return Err(HamtReadError::Decode("HAMT exceeds maximum depth"));
                    }
                    for slot in (0..super::HAMT_BRANCH_FACTOR).rev() {
                        let bit = 1_u32 << slot;
                        if (node.datamap | node.nodemap) & bit != 0 {
                            stack.push(Pending::Entry(Arc::clone(&node), depth, slot));
                        }
                    }
                }
                Pending::Entry(node, depth, slot) => {
                    let bit = 1_u32 << slot;
                    if node.datamap & bit != 0 {
                        let index = map_index(node.datamap, slot);
                        let (key, value) = &node.leaves[index];
                        let hash = route(key, structural_key);
                        super::validate_leaf_slot_path(&hash, &path[..depth], slot)
                            .map_err(HamtReadError::Decode)?;
                        visit(key, value);
                    } else {
                        let index = map_index(node.nodemap, slot);
                        let child = match &node.children[index] {
                            NodeRef::Resolved(child) => Arc::clone(child),
                            NodeRef::Lazy(hash) => self.node(hash)?,
                        };
                        path[depth] = slot;
                        stack.push(Pending::Node(child, depth.saturating_add(1)));
                    }
                }
            }
        }
        Ok(())
    }

    /// Collect every key/value pair under `root`.
    ///
    /// # Errors
    /// Returns [`HamtReadError`] when a touched node is missing or invalid.
    pub fn collect_entries(&mut self, root: StructuralHash) -> Result<Vec<(K, V)>, HamtReadError<E>>
    where
        K: Clone,
        V: Clone,
    {
        let mut entries = Vec::new();
        self.for_each_entry(root, |key, value| {
            entries.push((key.clone(), value.clone()));
        })?;
        Ok(entries)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::hamt::{build_hamt_root_handle, NodeRef};
    use crate::incremental::LtHash;
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::string::{String, ToString};
    use alloc::vec;

    const KEY: &[u8] = b"reader-test-room";

    /// Build a small tree and return `(records, root_hash)` in the shape a
    /// storage loader would see.
    fn fixture() -> (BTreeMap<StructuralHash, Vec<u8>>, StructuralHash) {
        let entries = vec![
            ("alpha".to_string(), "1".to_string()),
            ("beta".to_string(), "2".to_string()),
            ("gamma".to_string(), "3".to_string()),
        ];
        let (handle, root) = build_hamt_root_handle(KEY, &LtHash::default(), entries);
        let mut records = BTreeMap::new();
        collect(&root, &mut records);
        (records, handle.structural_hash)
    }

    type TestLoader<'a> = Box<dyn FnMut(&StructuralHash) -> Result<Option<Vec<u8>>, ()> + 'a>;
    type TestReader<'a> = PersistedHamtReader<'a, String, String, (), TestLoader<'a>>;

    /// Build a reader over `records` with the given structural key, so tests
    /// do not repeat the same loader closure.
    fn reader_for<'a>(
        records: &'a BTreeMap<StructuralHash, Vec<u8>>,
        structural_key: &'a [u8],
    ) -> TestReader<'a> {
        PersistedHamtReader::new(
            structural_key,
            Box::new(move |hash| Ok(records.get(hash).cloned())),
        )
    }

    fn collect<K: HamtCodec + Clone, V: HamtCodec + Clone>(
        node: &Arc<HamtNode<K, V>>,
        records: &mut BTreeMap<StructuralHash, Vec<u8>>,
    ) {
        if records.contains_key(&node.structural_hash) {
            return;
        }
        for child in &node.children {
            if let NodeRef::Resolved(child) = child {
                collect(child, records);
            }
        }
        let persisted: PersistedInternalNode<K, V> = node.as_ref().into();
        records.insert(node.structural_hash, persisted.encode_v1());
    }

    fn height<K: HamtCodec, V: HamtCodec>(
        hash: StructuralHash,
        records: &BTreeMap<StructuralHash, Vec<u8>>,
    ) -> usize {
        let node = PersistedInternalNode::<K, V>::decode_v1_verified(
            records.get(&hash).expect("fixture node exists"),
            KEY,
            hash,
        )
        .expect("fixture node verifies");
        if node.children.is_empty() {
            return 1;
        }
        1_usize.saturating_add(
            node.children
                .iter()
                .map(|child| height::<K, V>(child.structural_hash(), records))
                .max()
                .expect("children are non-empty"),
        )
    }

    #[test]
    fn get_many_batched_matches_sequential_and_batches_by_depth() {
        let entries = (0..128_u64)
            .map(|index| (format!("key-{index}"), format!("value-{index}")))
            .collect::<Vec<_>>();
        let (handle, root_node) = build_hamt_root_handle(KEY, &LtHash::default(), entries);
        let root = handle.structural_hash;
        let mut records = BTreeMap::new();
        collect(&root_node, &mut records);

        let keys = (0..64_u64)
            .map(|index| format!("key-{index}"))
            .chain(["absent-a".to_string(), "absent-b".to_string()])
            .collect::<Vec<_>>();
        let mut sequential = reader_for(&records, KEY);
        let expected = sequential
            .get_many(root, &keys)
            .expect("sequential lookups");

        let mut batch_calls = 0;
        let mut batched = reader_for(&records, KEY);
        let actual = batched
            .get_many_batched(root, &keys, |hashes| {
                batch_calls += 1;
                Ok(hashes
                    .iter()
                    .map(|hash| records.get(hash).cloned())
                    .collect())
            })
            .expect("batched lookups");

        assert_eq!(actual, expected);
        assert!(batch_calls <= height::<String, String>(root, &records));
        assert!(batch_calls < keys.len());
    }

    #[test]
    fn get_many_batched_reads_collision_keys() {
        let (records, root) = zero_routed_fixture(vec![(1, 10), (2, 20), (3, 30)]);
        let route = |_: &u64, _: &[u8]| [0_u8; 32];
        let keys = [1_u64, 3, 9];

        let mut sequential: PersistedHamtReader<'_, u64, u64, (), _> =
            PersistedHamtReader::new_with_route(KEY, |hash| Ok(records.get(hash).cloned()), route);
        let expected = keys
            .iter()
            .map(|key| sequential.get_by_path_hash(root, key, &[0; 32]))
            .collect::<Result<Vec<_>, _>>()
            .expect("sequential collision lookups");

        let mut batch_calls = 0;
        let mut batched: PersistedHamtReader<'_, u64, u64, (), _> =
            PersistedHamtReader::new_with_route(KEY, |hash| Ok(records.get(hash).cloned()), route);
        let actual = batched
            .get_many_batched(root, &keys, |hashes| {
                batch_calls += 1;
                Ok(hashes
                    .iter()
                    .map(|hash| records.get(hash).cloned())
                    .collect())
            })
            .expect("batched collision lookups");

        assert_eq!(actual, expected);
        assert_eq!(batch_calls, height::<u64, u64>(root, &records));
    }

    #[test]
    fn get_many_batched_rejects_misaligned_loader_results() {
        let (records, root) = fixture();
        let mut reader = reader_for(&records, KEY);
        let error = reader
            .get_many_batched(root, &["alpha".to_string()], |_| Ok(Vec::new()))
            .expect_err("loader result count must match request count");
        assert!(matches!(
            error,
            HamtReadError::Decode("batch loader returned the wrong number of nodes")
        ));
    }

    fn verified_cache(
        records: &BTreeMap<StructuralHash, Vec<u8>>,
    ) -> BTreeMap<StructuralHash, VerifiedHamtNode<String, String>> {
        records
            .iter()
            .map(|(hash, bytes)| {
                (
                    *hash,
                    VerifiedHamtNode::decode_v1_verified(bytes, KEY, *hash)
                        .expect("fixture node verifies"),
                )
            })
            .collect()
    }

    fn multi_level_fixture() -> (BTreeMap<StructuralHash, Vec<u8>>, StructuralHash) {
        let entries = (0..128_u64)
            .map(|index| (format!("key-{index}"), format!("value-{index}")))
            .collect::<Vec<_>>();
        let (handle, root_node) = build_hamt_root_handle(KEY, &LtHash::default(), entries);
        let mut records = BTreeMap::new();
        collect(&root_node, &mut records);
        (records, handle.structural_hash)
    }

    #[test]
    fn get_many_cached_skips_the_loader_on_cache_hits() {
        let (records, root) = fixture();
        let cache = verified_cache(&records);
        let keys = [
            "alpha".to_string(),
            "beta".to_string(),
            "absent".to_string(),
        ];

        let mut reader = reader_for(&records, KEY);
        let mut load_calls = 0;
        let values = reader
            .get_many_cached(
                root,
                &keys,
                |hash| cache.get(hash).cloned(),
                |_: &[StructuralHash]| -> Result<Vec<Option<Vec<u8>>>, ()> {
                    load_calls += 1;
                    Ok(Vec::new())
                },
                |_, _| {},
            )
            .expect("fully cached lookups");

        assert_eq!(
            values,
            vec![Some("1".to_string()), Some("2".to_string()), None]
        );
        assert_eq!(load_calls, 0, "a fully warm cache must not load");
    }

    #[test]
    fn get_many_cached_populates_the_caller_cache_with_verified_misses() {
        let (records, root) = multi_level_fixture();
        let keys = (0..64_u64)
            .map(|index| format!("key-{index}"))
            .collect::<Vec<_>>();

        let mut cold = reader_for(&records, KEY);
        let mut cached = BTreeMap::new();
        let expected = cold
            .get_many_cached(
                root,
                &keys,
                |_| None,
                |hashes: &[StructuralHash]| {
                    Ok::<_, ()>(
                        hashes
                            .iter()
                            .map(|hash| records.get(hash).cloned())
                            .collect(),
                    )
                },
                |hash, node| {
                    assert_eq!(node.structural_hash(), hash);
                    cached.insert(hash, node);
                },
            )
            .expect("cold lookups");
        assert!(
            !cached.is_empty(),
            "cold run must populate the caller cache"
        );

        // A second reader starts with an empty internal cache and only the
        // caller cache. Its batch loader panics, so any miss would fail.
        let mut warm = reader_for(&records, KEY);
        let warm_values = warm
            .get_many_cached(
                root,
                &keys,
                |hash| cached.get(hash).cloned(),
                |_: &[StructuralHash]| -> Result<Vec<Option<Vec<u8>>>, ()> {
                    panic!("a warm run must not call load_many")
                },
                |_, _| {},
            )
            .expect("warm lookups");

        assert_eq!(warm_values, expected);
    }

    #[test]
    fn get_many_cached_rejects_a_wrong_hash_cache_entry() {
        let (records, root) = multi_level_fixture();
        let other = *records
            .keys()
            .find(|hash| **hash != root)
            .expect("fixture must have more than one node");
        let wrong = VerifiedHamtNode::decode_v1_verified(
            records.get(&other).expect("node exists"),
            KEY,
            other,
        )
        .expect("fixture node verifies");

        let mut reader = reader_for(&records, KEY);
        let error = reader
            .get_many_cached(
                root,
                &["key-0".to_string()],
                |_| Some(wrong.clone()),
                |_: &[StructuralHash]| -> Result<Vec<Option<Vec<u8>>>, ()> { Ok(Vec::new()) },
                |_, _| {},
            )
            .expect_err("a cache entry for the wrong hash must fail closed");

        assert!(matches!(
            error,
            HamtReadError::Decode("verified node cache returned a node under the wrong hash")
        ));
    }

    #[test]
    fn get_many_batched_rejects_a_rehashed_leaf_in_the_wrong_slot() {
        let leaf_key = "misplaced-leaf".to_string();
        let leaf_hash = super::super::key_path_hash(KEY, &leaf_key);
        let leaf_slot = super::super::bucket_index(&leaf_hash, 0);
        let (query_key, query_hash) = (0..10_000)
            .map(|index| {
                let key = format!("query-{index}");
                let hash = super::super::key_path_hash(KEY, &key);
                (key, hash)
            })
            .find(|(_, hash)| super::super::bucket_index(hash, 0) != leaf_slot)
            .expect("fixture has keys in multiple root slots");
        let stored_slot = super::super::bucket_index(&query_hash, 0);
        let datamap = 1_u32 << stored_slot;
        let leaves = vec![(leaf_key, "value".to_string())];
        let root_node = Arc::new(HamtNode {
            datamap,
            nodemap: 0,
            structural_hash: HamtNode::compute_structural_hash(KEY, datamap, 0, &leaves, &[]),
            leaves,
            children: Vec::new(),
        });
        let root = root_node.structural_hash;
        let mut records = BTreeMap::new();
        collect(&root_node, &mut records);

        let mut sequential = reader_for(&records, KEY);
        assert!(matches!(
            sequential.get_many(root, core::slice::from_ref(&query_key)),
            Err(HamtReadError::Decode("leaf routed to wrong slot"))
        ));

        let mut batched = reader_for(&records, KEY);
        assert!(matches!(
            batched.get_many_batched(root, core::slice::from_ref(&query_key), |hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| records.get(hash).cloned())
                    .collect())
            }),
            Err(HamtReadError::Decode("leaf routed to wrong slot"))
        ));
    }

    #[test]
    fn gets_and_collects_from_persisted_nodes() {
        let (records, root) = fixture();
        let mut reader = reader_for(&records, KEY);

        assert_eq!(reader.get(root, "beta").unwrap().as_deref(), Some("2"));
        assert_eq!(reader.get(root, "absent").unwrap(), None);
        assert_eq!(
            reader
                .get_many(root, &["alpha".to_string(), "gamma".to_string()])
                .unwrap(),
            vec![Some("1".to_string()), Some("3".to_string())]
        );

        let mut entries = reader.collect_entries(root).unwrap();
        entries.sort_unstable();
        assert_eq!(
            entries,
            vec![
                ("alpha".to_string(), "1".to_string()),
                ("beta".to_string(), "2".to_string()),
                ("gamma".to_string(), "3".to_string()),
            ]
        );
    }

    /// Records and root hash for a tree whose keys all take the all-zero
    /// route, so they share one terminal collision bucket.
    fn zero_routed_fixture(
        entries: Vec<(u64, u64)>,
    ) -> (BTreeMap<StructuralHash, Vec<u8>>, StructuralHash) {
        let root = crate::hamt::build_hamt_with_routing(KEY, entries, |_| [0_u8; 32]);
        let mut records = BTreeMap::new();
        collect(&root, &mut records);
        (records, root.structural_hash)
    }

    #[test]
    fn full_walk_rejects_a_collision_bucket_under_the_wrong_path() {
        // Built along the all-zero route, then read with a route the bucket's
        // keys agree on but that never selects the slots leading to them.
        let (records, root) = zero_routed_fixture(vec![(1, 10), (2, 20)]);

        let mut reader: PersistedHamtReader<'_, u64, u64, (), _> =
            PersistedHamtReader::new_with_route(
                KEY,
                |hash| Ok(records.get(hash).cloned()),
                |_, _| [0xFF_u8; 32],
            );
        assert!(matches!(
            reader.for_each_entry(root, |_, _| {}),
            Err(HamtReadError::Decode(
                "collision bucket does not match its trie path"
            ))
        ));
    }

    #[test]
    fn reads_terminal_collision_buckets() {
        let (records, root) = zero_routed_fixture(vec![(1, 10), (2, 20), (3, 30)]);

        let mut reader: PersistedHamtReader<'_, u64, u64, (), _> =
            PersistedHamtReader::new_with_route(
                KEY,
                |hash| Ok(records.get(hash).cloned()),
                |_, _| [0_u8; 32],
            );
        assert_eq!(
            reader.get_by_path_hash(root, &2, &[0_u8; 32]).unwrap(),
            Some(20)
        );
        assert_eq!(
            reader.get_by_path_hash(root, &3, &[0_u8; 32]).unwrap(),
            Some(30)
        );
        assert_eq!(
            reader.get_by_path_hash(root, &9, &[0_u8; 32]).unwrap(),
            None
        );

        let mut entries = reader.collect_entries(root).unwrap();
        entries.sort_unstable();
        assert_eq!(entries, vec![(1, 10), (2, 20), (3, 30)]);
    }

    #[test]
    fn full_walk_rejects_an_ordinary_leaf_in_the_wrong_slot() {
        let leaf = (1_u64, 10_u64);
        let node = Arc::new(HamtNode {
            datamap: 1,
            nodemap: 0,
            leaves: vec![leaf],
            children: vec![],
            structural_hash: HamtNode::compute_structural_hash(KEY, 1, 0, &[leaf], &[]),
        });
        let mut records = BTreeMap::new();
        collect(&node, &mut records);
        let mut reader: PersistedHamtReader<'_, u64, u64, (), _> =
            PersistedHamtReader::new_with_route(
                KEY,
                |hash| Ok(records.get(hash).cloned()),
                |_, _| [0x08_u8; 32],
            );
        assert!(matches!(
            reader.for_each_entry(node.structural_hash, |_, _| {}),
            Err(HamtReadError::Decode("leaf routed to wrong slot"))
        ));
        assert!(matches!(
            reader.get_by_path_hash(node.structural_hash, &2, &[0_u8; 32]),
            Err(HamtReadError::Decode("leaf routed to wrong slot"))
        ));
    }

    #[test]
    fn rejects_ordinary_leaf_under_wrong_ancestor_slot() {
        // Leaf routes to root slot 5, child slot 3, but `child` is attached under root slot 0.
        let child_leaves = vec![(1_u64, 10_u64)];
        let child = crate::hamt::rebuild_node(KEY, 1 << 3, 0, child_leaves, vec![]);
        let root_node =
            crate::hamt::rebuild_node(KEY, 0, 1 << 0, vec![], vec![NodeRef::Resolved(child)]);
        let mut records = BTreeMap::new();
        collect(&root_node, &mut records);

        let leaf_route = |_: &u64, _: &[u8]| {
            let mut h = [0_u8; 32];
            h[0] = (3 << 5) | 5; // depth-0 slot 5, depth-1 slot 3
            h
        };
        let mut reader: PersistedHamtReader<'_, u64, u64, (), _> =
            PersistedHamtReader::new_with_route(KEY, |h| Ok(records.get(h).cloned()), leaf_route);
        assert!(matches!(
            reader.for_each_entry(root_node.structural_hash, |_, _| {}),
            Err(HamtReadError::Decode("leaf does not match its trie path"))
        ));

        let mut query = [0_u8; 32];
        query[0] = 3 << 5; // depth-0 slot 0, depth-1 slot 3 (reaches the misplaced leaf)
        let mut reader: PersistedHamtReader<'_, u64, u64, (), _> =
            PersistedHamtReader::new_with_route(KEY, |h| Ok(records.get(h).cloned()), leaf_route);
        assert!(matches!(
            reader.get_by_path_hash(root_node.structural_hash, &1, &query),
            Err(HamtReadError::Decode("leaf does not match its trie path"))
        ));
    }

    #[test]
    fn rejects_collision_bucket_with_inconsistent_routing() {
        let (records, root) = zero_routed_fixture(vec![(1, 10), (2, 20)]);

        // Production routing is the default keyed hash, not the synthetic
        // constant route the fixture was built with. The bucket's leaves
        // therefore disagree about their route and must be rejected.
        let mut reader: PersistedHamtReader<'_, u64, u64, (), _> =
            PersistedHamtReader::new(KEY, |hash| Ok(records.get(hash).cloned()));
        assert!(matches!(
            reader.get_by_path_hash(root, &1, &[0_u8; 32]),
            Err(HamtReadError::Decode("leaf routed to wrong slot"))
        ));

        let mut reader: PersistedHamtReader<'_, u64, u64, (), _> =
            PersistedHamtReader::new(KEY, |hash| Ok(records.get(hash).cloned()));
        assert!(matches!(
            reader.for_each_entry(root, |_, _| {}),
            Err(HamtReadError::Decode(
                "collision bucket leaves route to different path hashes"
            ))
        ));
    }

    #[test]
    fn rejects_misplaced_collision_bucket_root() {
        let bucket =
            crate::hamt::rebuild_node(KEY, 0, 0, vec![(1_u64, 10_u64), (2_u64, 20_u64)], vec![]);
        let mut records = BTreeMap::new();
        collect(&bucket, &mut records);

        let mut reader: PersistedHamtReader<'_, u64, u64, (), _> =
            PersistedHamtReader::new(KEY, |hash| Ok(records.get(hash).cloned()));
        assert!(matches!(
            reader.get_by_path_hash(bucket.structural_hash, &1, &[0_u8; 32]),
            Err(HamtReadError::Decode("misplaced collision bucket"))
        ));
    }

    #[test]
    fn get_by_path_hash_rejects_misplaced_and_nonterminal_end_nodes() {
        let misplaced_leaves = vec![(1_u64, 10_u64), (2_u64, 20_u64)];
        let misplaced_hash = HamtNode::compute_structural_hash(KEY, 0, 0, &misplaced_leaves, &[]);
        let misplaced = Arc::new(HamtNode {
            datamap: 0,
            nodemap: 0,
            leaves: misplaced_leaves,
            children: vec![],
            structural_hash: misplaced_hash,
        });
        let mut misplaced_records = BTreeMap::new();
        collect(&misplaced, &mut misplaced_records);
        let mut misplaced_reader: PersistedHamtReader<'_, u64, u64, (), _> =
            PersistedHamtReader::new_with_route(
                KEY,
                |hash| Ok(misplaced_records.get(hash).cloned()),
                |_, _| [0_u8; 32],
            );
        assert!(matches!(
            misplaced_reader.get_by_path_hash(misplaced_hash, &1, &[0_u8; 32]),
            Err(HamtReadError::Decode("misplaced collision bucket"))
        ));

        // Construct a structurally valid ordinary node at depth MAX. Its
        // bytes and hash verify, but it cannot legally terminate a routed path.
        let empty_hash = HamtNode::<u64, u64>::compute_structural_hash(KEY, 0, 0, &[], &[]);
        let mut terminal = Arc::new(HamtNode::<u64, u64> {
            datamap: 0,
            nodemap: 0,
            leaves: vec![],
            children: vec![],
            structural_hash: empty_hash,
        });
        for _ in 0..HAMT_MAX_DEPTH {
            let children = vec![NodeRef::Resolved(Arc::clone(&terminal))];
            let hash = HamtNode::compute_structural_hash(KEY, 0, 1, &[], &children);
            terminal = Arc::new(HamtNode {
                datamap: 0,
                nodemap: 1,
                leaves: vec![],
                children,
                structural_hash: hash,
            });
        }
        let mut terminal_records = BTreeMap::new();
        collect(&terminal, &mut terminal_records);
        let mut terminal_reader: PersistedHamtReader<'_, u64, u64, (), _> =
            PersistedHamtReader::new(KEY, |hash| Ok(terminal_records.get(hash).cloned()));
        assert!(matches!(
            terminal_reader.get_by_path_hash(terminal.structural_hash, &1, &[0_u8; 32]),
            Err(HamtReadError::Decode(
                "terminal node is not a collision bucket"
            ))
        ));
    }

    #[test]
    fn entries_are_visited_in_trie_slot_order() {
        // A hand-built root with leaves in slots 0 and 4 and a child subtree in
        // slot 2. A leaves-then-children walk would visit both leaves first.
        let child = Arc::new(HamtNode {
            datamap: 1,
            nodemap: 0,
            leaves: vec![("child".to_string(), "c".to_string())],
            children: Vec::new(),
            structural_hash: HamtNode::compute_structural_hash(
                KEY,
                1,
                0,
                &[("child".to_string(), "c".to_string())],
                &[],
            ),
        });
        let children = vec![NodeRef::Resolved(Arc::clone(&child))];
        let leaves = vec![
            ("first".to_string(), "1".to_string()),
            ("last".to_string(), "2".to_string()),
        ];
        let root_node = Arc::new(HamtNode {
            datamap: (1 << 0) | (1 << 4),
            nodemap: 1 << 2,
            leaves,
            children,
            structural_hash: HamtNode::compute_structural_hash(
                KEY,
                (1 << 0) | (1 << 4),
                1 << 2,
                &[
                    ("first".to_string(), "1".to_string()),
                    ("last".to_string(), "2".to_string()),
                ],
                &[NodeRef::Resolved(child)],
            ),
        });

        let mut records = BTreeMap::new();
        collect(&root_node, &mut records);
        let mut reader: PersistedHamtReader<'_, String, String, (), _> =
            PersistedHamtReader::new_with_route(
                KEY,
                |hash| Ok(records.get(hash).cloned()),
                |key, _| match key.as_str() {
                    "first" => [0_u8; 32],
                    "child" => {
                        let mut h = [0_u8; 32];
                        h[0] = 2; // depth-0 slot 2, depth-1 slot 0
                        h
                    }
                    "last" => {
                        let mut h = [0_u8; 32];
                        h[0] = 4; // depth-0 slot 4
                        h
                    }
                    _ => unreachable!("unexpected fixture key"),
                },
            );

        let mut order = Vec::new();
        reader
            .for_each_entry(root_node.structural_hash, |key, _| {
                order.push(key.clone());
            })
            .unwrap();
        assert_eq!(order, ["first", "child", "last"]);
    }

    #[test]
    fn a_missing_node_is_reported_not_skipped() {
        let (records, _root) = fixture();
        let mut reader = reader_for(&records, KEY);
        let missing = [0xAA; 32];
        match reader.get(missing, "alpha") {
            Err(HamtReadError::Missing(hash)) => assert_eq!(hash, missing),
            other => panic!("expected Missing, got {other:?}"),
        }
    }

    #[test]
    fn corrupt_or_miskeyed_nodes_fail_verification() {
        let (mut records, root) = fixture();
        records.insert(root, vec![0_u8; 12]);
        let mut reader = reader_for(&records, KEY);
        assert!(matches!(
            reader.get(root, "alpha"),
            Err(HamtReadError::Decode(_))
        ));

        // The same bytes under a different structural key do not reproduce
        // the hash that selected them.
        let (records, root) = fixture();
        let mut reader = reader_for(&records, b"wrong-room");
        assert!(matches!(
            reader.get(root, "alpha"),
            Err(HamtReadError::Decode(_))
        ));
    }

    #[test]
    fn loader_errors_are_preserved() {
        let (_, root) = fixture();
        let mut reader = PersistedHamtReader::<String, String, _, _>::new(KEY, |_| Err("disk"));
        match reader.get(root, "alpha") {
            Err(HamtReadError::Load("disk")) => {}
            other => panic!("expected Load, got {other:?}"),
        }
    }
}
