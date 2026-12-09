//! Sparse-Merkle commitments and selective proofs for resolved room state.
//!
//! This is deliberately complementary to [`crate::incremental::LtHash`]: it proves a
//! particular `(event_type, state_key) -> event_id` binding or its absence,
//! whereas `LtHash` is the efficient homomorphic accumulator for a whole map.

use alloc::{collections::BTreeMap, string::ToString, vec::Vec};

use crate::unstable::msc4511::merkle::hash_parts;
use crate::state::at::SharedState;

/// A 32-byte BLAKE3 digest used for state-map keys, leaves, and internal nodes.
pub type MerkleHash = [u8; 32];

/// The fixed bit depth of the resolved-state sparse Merkle map.
pub const STATE_DEPTH: usize = 256;

const KEY_DST: &[u8] = b"msc4511:state-key:blake3:v1";
const LEAF_DST: &[u8] = b"msc4511:state-leaf:blake3:v1";
const NODE_DST: &[u8] = b"msc4511:state-node:blake3:v1";
const EMPTY_DST: &[u8] = b"msc4511:state-empty:blake3:v1";

fn bit(key: &MerkleHash, depth: usize) -> u8 {
    (key[depth / 8] >> 7_usize.saturating_sub(depth % 8)) & 1
}

fn encode_pair(event_type: &str, state_key: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(
        &u64::try_from(event_type.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    bytes.extend_from_slice(event_type.as_bytes());
    bytes.extend_from_slice(
        &u64::try_from(state_key.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    bytes.extend_from_slice(state_key.as_bytes());
    bytes
}

/// Derives the sparse-tree position for a resolved-state key.
#[must_use]
pub fn state_key_hash(event_type: &str, state_key: &str) -> MerkleHash {
    let encoded = encode_pair(event_type, state_key);
    hash_parts(&[KEY_DST, &encoded])
}

/// Derives the committed leaf for a resolved-state key and its winning event.
#[must_use]
pub fn state_leaf_hash(event_type: &str, state_key: &str, event_id: &str) -> MerkleHash {
    let encoded = encode_pair(event_type, state_key);
    hash_parts(&[
        LEAF_DST,
        &encoded,
        &u64::try_from(event_id.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
        event_id.as_bytes(),
    ])
}

fn node(depth: usize, left: MerkleHash, right: MerkleHash) -> MerkleHash {
    hash_parts(&[
        NODE_DST,
        &u16::try_from(depth).unwrap_or(u16::MAX).to_be_bytes(),
        &left,
        &right,
    ])
}

fn empty_table() -> [MerkleHash; STATE_DEPTH + 1] {
    let mut empty = [[0; 32]; STATE_DEPTH + 1];
    empty[STATE_DEPTH] = hash_parts(&[EMPTY_DST]);
    for depth in (0..STATE_DEPTH).rev() {
        let child_depth = depth.saturating_add(1);
        empty[depth] = node(depth, empty[child_depth], empty[child_depth]);
    }
    empty
}

/// One sibling in a state-map proof, ordered leaf-to-root.
#[derive(Clone, Copy)]
pub struct StateProofStep {
    pub hash: MerkleHash,
}

/// A sparse-Merkle commitment to a resolved state map.
pub struct StateMap {
    leaves: BTreeMap<MerkleHash, MerkleHash>,
}

impl StateMap {
    /// Builds a state-map commitment from an already-resolved state map.
    #[must_use]
    pub fn from_state<Id, K>(state: &SharedState<Id, K>) -> Self
    where
        Id: core::fmt::Display,
        K: Ord + AsRef<str>,
    {
        let mut leaves = BTreeMap::new();
        for ((event_type, state_key), event_id) in state {
            let event_id = event_id.to_string();
            leaves.insert(
                state_key_hash(event_type.as_str(), state_key.as_ref()),
                state_leaf_hash(event_type.as_str(), state_key.as_ref(), &event_id),
            );
        }
        Self { leaves }
    }

    /// Returns the canonical root, including the canonical empty root.
    #[must_use]
    pub fn root(&self) -> MerkleHash {
        let (empty, entries) = self.proof_inputs();
        subtree(&entries, 0, &empty)
    }

    /// Snapshots the leaf list and canonical empty table shared by every
    /// root and proof computation.
    fn proof_inputs(&self) -> ([MerkleHash; STATE_DEPTH + 1], Vec<(MerkleHash, MerkleHash)>) {
        let empty = empty_table();
        let entries: Vec<(MerkleHash, MerkleHash)> =
            self.leaves.iter().map(|(k, v)| (*k, *v)).collect();
        (empty, entries)
    }

    /// Like [`Self::root`], wrapped as an [`crate::unstable::msc4511::merkle::UnsignedRoot`] --
    /// see that type's docs for what a caller needs to do before presenting
    /// this value as a proof of anything to someone else (this crate's own
    /// "State DAG interaction" text already treats a resolved-state root as
    /// local/unauthoritative for the identical reason: nothing signs
    /// `state_root` on any event today). Prefer this over `root()` at any
    /// call site that hands the root outside the local process.
    #[must_use]
    pub fn unsigned_root(&self) -> crate::unstable::msc4511::merkle::UnsignedRoot {
        crate::unstable::msc4511::merkle::UnsignedRoot(self.root())
    }

    /// Returns an inclusion proof for a resolved-state binding.
    #[must_use]
    pub fn inclusion_proof(
        &self,
        event_type: &str,
        state_key: &str,
        event_id: &str,
    ) -> Option<(Vec<StateProofStep>, MerkleHash)> {
        let key = state_key_hash(event_type, state_key);
        if self.leaves.get(&key) != Some(&state_leaf_hash(event_type, state_key, event_id)) {
            return None;
        }
        let (empty, entries) = self.proof_inputs();
        let (_, path) = descend(&entries, &key, 0, &empty);
        Some((path, self.root()))
    }

    /// Returns a non-inclusion proof for an absent state key.
    #[must_use]
    pub fn non_inclusion_proof(
        &self,
        event_type: &str,
        state_key: &str,
    ) -> Option<(Vec<StateProofStep>, usize, MerkleHash)> {
        let key = state_key_hash(event_type, state_key);
        if self.leaves.contains_key(&key) {
            return None;
        }
        let (empty, entries) = self.proof_inputs();
        let (depth, path) = descend(&entries, &key, 0, &empty);
        Some((path, depth, self.root()))
    }
}

/// A `(left, right)` partition of state-map entries at one trie depth.
type EntryPartition = (Vec<(MerkleHash, MerkleHash)>, Vec<(MerkleHash, MerkleHash)>);

/// Splits `entries` into `(left, right)` by the bit of each key at `depth`.
fn partition(entries: &[(MerkleHash, MerkleHash)], depth: usize) -> EntryPartition {
    let mut left = Vec::new();
    let mut right = Vec::new();
    for entry in entries {
        if bit(&entry.0, depth) == 0 {
            left.push(*entry);
        } else {
            right.push(*entry);
        }
    }
    (left, right)
}

fn subtree(
    entries: &[(MerkleHash, MerkleHash)],
    depth: usize,
    empty: &[MerkleHash; STATE_DEPTH + 1],
) -> MerkleHash {
    if entries.is_empty() {
        return empty[depth];
    }
    if depth == STATE_DEPTH {
        return entries[0].1;
    }
    let (left, right) = partition(entries, depth);
    node(
        depth,
        subtree(&left, depth.saturating_add(1), empty),
        subtree(&right, depth.saturating_add(1), empty),
    )
}

fn descend(
    entries: &[(MerkleHash, MerkleHash)],
    key: &MerkleHash,
    depth: usize,
    empty: &[MerkleHash; STATE_DEPTH + 1],
) -> (usize, Vec<StateProofStep>) {
    if entries.is_empty() || depth == STATE_DEPTH {
        return (depth, Vec::new());
    }
    let (left, right) = partition(entries, depth);
    let (term, mut path) = if bit(key, depth) == 0 {
        descend(&left, key, depth.saturating_add(1), empty)
    } else {
        descend(&right, key, depth.saturating_add(1), empty)
    };
    let sibling = if bit(key, depth) == 0 {
        subtree(&right, depth.saturating_add(1), empty)
    } else {
        subtree(&left, depth.saturating_add(1), empty)
    };
    path.push(StateProofStep { hash: sibling });
    (term, path)
}

/// Verifies that a state key is bound to an event ID by `root`.
#[must_use]
pub fn verify_inclusion(
    event_type: &str,
    state_key: &str,
    event_id: &str,
    path: &[StateProofStep],
    root: MerkleHash,
) -> bool {
    verify(
        state_key_hash(event_type, state_key),
        state_leaf_hash(event_type, state_key, event_id),
        STATE_DEPTH,
        path,
        root,
    )
}

/// Verifies that a state key is absent from `root`.
#[must_use]
pub fn verify_non_inclusion(
    event_type: &str,
    state_key: &str,
    terminal_depth: usize,
    path: &[StateProofStep],
    root: MerkleHash,
) -> bool {
    if terminal_depth > STATE_DEPTH {
        return false;
    }
    if path.len() != terminal_depth {
        return false;
    }
    // Minimality: if the sibling at the terminal depth were also
    // canonical-empty, the parent at terminal_depth - 1 would have two
    // empty children and so be canonical-empty itself — the descent
    // would have stopped a level higher. Biconditional, so this is
    // exact, not a heuristic.
    let empty_at_depth = empty_table()[terminal_depth];
    if let Some(s0) = path.first() {
        if s0.hash == empty_at_depth {
            return false;
        }
    }
    verify(
        state_key_hash(event_type, state_key),
        empty_at_depth,
        terminal_depth,
        path,
        root,
    )
}

fn verify(
    key: MerkleHash,
    mut value: MerkleHash,
    terminal_depth: usize,
    path: &[StateProofStep],
    root: MerkleHash,
) -> bool {
    if path.len() != terminal_depth {
        return false;
    }
    for (i, step) in path.iter().enumerate() {
        let depth = terminal_depth.saturating_sub(1).saturating_sub(i);
        value = if bit(&key, depth) == 0 {
            node(depth, value, step.hash)
        } else {
            node(depth, step.hash, value)
        };
    }
    value == root
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use alloc::string::String;

    use super::*;

    fn state() -> SharedState<String, String> {
        let mut state = SharedState::new();
        state.insert(
            ("m.room.create".into(), String::new()),
            "$create:example.org".into(),
        );
        state.insert(
            ("m.room.member".into(), "@alice:example.org".into()),
            "$alice:example.org".into(),
        );
        state
    }

    #[test]
    fn inclusion_proves_resolved_state_binding() {
        let map = StateMap::from_state(&state());
        let (path, root) = map
            .inclusion_proof("m.room.member", "@alice:example.org", "$alice:example.org")
            .unwrap();
        assert_eq!(path.len(), STATE_DEPTH);
        assert!(verify_inclusion(
            "m.room.member",
            "@alice:example.org",
            "$alice:example.org",
            &path,
            root,
        ));
        assert!(!verify_inclusion(
            "m.room.member",
            "@alice:example.org",
            "$wrong:example.org",
            &path,
            root,
        ));
    }

    #[test]
    fn non_inclusion_proves_absent_state_key() {
        let map = StateMap::from_state(&state());
        let (path, terminal_depth, root) = map.non_inclusion_proof("m.room.topic", "").unwrap();
        assert!(verify_non_inclusion(
            "m.room.topic",
            "",
            terminal_depth,
            &path,
            root,
        ));
        // A present key can never be proven absent. (An absent probe key may
        // legitimately share this proof's prefix, so it is not used here.)
        assert!(!verify_non_inclusion(
            "m.room.create",
            "",
            terminal_depth,
            &path,
            root,
        ));
    }

    /// Regression test for non-minimality attack on state-trie
    /// non-inclusion proofs. Prepend an empty-table step and bump
    /// `terminal_depth` by 1. Must fail before the minimality fix.
    #[test]
    fn non_minimal_terminal_depth_is_rejected() {
        let map = StateMap::from_state(&state());
        let (path, t, root) = map.non_inclusion_proof("m.room.topic", "").unwrap();
        assert!(verify_non_inclusion("m.room.topic", "", t, &path, root));

        let mut extended = alloc::vec![StateProofStep {
            hash: empty_table()[t + 1],
        }];
        extended.extend_from_slice(&path);
        assert!(!verify_non_inclusion(
            "m.room.topic",
            "",
            t + 1,
            &extended,
            root
        ));
    }

    #[test]
    fn roots_change_when_a_winner_changes() {
        let before = StateMap::from_state(&state()).root();
        let mut changed = state();
        changed.insert(
            ("m.room.member".into(), "@alice:example.org".into()),
            "$alice-new:example.org".into(),
        );
        assert_ne!(before, StateMap::from_state(&changed).root());
    }
}
