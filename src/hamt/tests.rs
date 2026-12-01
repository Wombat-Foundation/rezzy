use super::*;
use crate::hamt::codec::PersistedInternalNode;
use crate::hamt::delta::{diff_hamt_nodes, HamtTraversalError};
use crate::hamt::{build_hamt, build_hamt_root_handle};
use crate::incremental::LtHash;
use alloc::{boxed::Box, vec};
use std::collections::BTreeSet;
#[cfg(feature = "std")]
use std::error::Error as _;
#[cfg(feature = "std")]
use std::format;
use std::sync::Arc;

fn collision_node<K, V>(mut node: &HamtNode<K, V>) -> &HamtNode<K, V> {
    while !node.is_collision() {
        let NodeRef::Resolved(child) = &node.children[0] else {
            panic!("collision path must be materialized");
        };
        node = child;
    }
    node
}

fn collision_root(key: &[u8], entries: Vec<(u64, u64)>) -> Arc<HamtNode<u64, u64>> {
    crate::hamt::build_hamt_with_routing(key, entries, |key: &u64| constant_routing(*key))
}

fn assert_collision_entries(root: &HamtNode<u64, u64>, entries: &[(u64, u64)]) {
    assert_eq!(collision_node(root).leaves.len(), entries.len());
    for (key, value) in entries {
        assert_eq!(root.get_by_path_hash(key, &[0_u8; 32]), Some(value));
    }
}

fn misplaced_collision(key: &[u8]) -> Arc<HamtNode<u64, u64>> {
    rebuild_node(key, 0, 0, vec![(1_u64, 10_u64), (2_u64, 20_u64)], vec![])
}

/// Wraps `node` in `wrappers` ordinary single-child nodes.
fn chain_over(
    key: &[u8],
    wrappers: usize,
    mut node: Arc<HamtNode<u64, u64>>,
) -> Arc<HamtNode<u64, u64>> {
    for _ in 0..wrappers {
        node = internal_root(key, 0, NodeRef::Resolved(node));
    }
    node
}

/// Wraps a terminal collision bucket in `wrappers` ordinary single-child
/// nodes, so the bucket sits exactly `wrappers` levels below the root.
fn collision_chain(key: &[u8], wrappers: usize, leaves: &[(u64, u64)]) -> Arc<HamtNode<u64, u64>> {
    let bucket = rebuild_node(key, 0, 0, leaves.to_vec(), vec![]);
    chain_over(key, wrappers, bucket)
}

/// A collision-shaped node whose leaves may violate canonical key order, as
/// only an unverified public-field construction can produce.
fn unverified_collision(tag: u8, leaves: Vec<(u64, u64)>) -> Arc<HamtNode<u64, u64>> {
    Arc::new(HamtNode {
        datamap: 0,
        nodemap: 0,
        leaves,
        children: vec![],
        structural_hash: [tag; 32],
    })
}

macro_rules! impl_u64_hamt_codec {
    ($ty:ty) => {
        impl HamtCodec for $ty {
            fn encode_hamt(&self, out: &mut Vec<u8>) {
                self.0.encode_hamt(out);
            }

            fn decode_hamt(input: &[u8], cursor: &mut usize) -> Result<Self, &'static str> {
                u64::decode_hamt(input, cursor).map(Self)
            }
        }
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VariableBytes(&'static [u8]);

impl HamtCodec for VariableBytes {
    fn encode_hamt(&self, out: &mut Vec<u8>) {
        self.0.to_vec().encode_hamt(out);
    }

    fn decode_hamt(input: &[u8], cursor: &mut usize) -> Result<Self, &'static str> {
        let bytes = Vec::<u8>::decode_hamt(input, cursor)?;
        Ok(Self(Box::leak(bytes.into_boxed_slice())))
    }
}

#[test]
fn test_structural_hash_equivalence() {
    let key = b"dummy_server_key";
    let leaf1 = rebuild_node(key, 1, 0, vec![(1, 100)], vec![]);
    let leaf2 = rebuild_node(key, 1, 0, vec![(1, 100)], vec![]);
    let leaf3 = rebuild_node(key, 1, 0, vec![(2, 200)], vec![]);

    // Identical leaves should have the same structural hash
    assert_eq!(leaf1.structural_hash, leaf2.structural_hash);
    assert_ne!(leaf1.structural_hash, leaf3.structural_hash);

    let internal1 = rebuild_node(key, 0, 1, vec![], vec![NodeRef::Resolved(leaf1.clone())]);

    let internal2 = rebuild_node(key, 0, 1, vec![], vec![NodeRef::Resolved(leaf2.clone())]);

    // Even though they are different Arc instances, their structural hashes must match
    assert_eq!(internal1.structural_hash, internal2.structural_hash);
}

#[test]
fn test_structural_hash_separates_variable_length_leaf_fields() {
    let key = b"dummy_server_key";

    let left = HamtNode::compute_structural_hash(
        key,
        1,
        0,
        &[(VariableBytes(b"ab"), VariableBytes(b"c"))],
        &[],
    );
    let right = HamtNode::compute_structural_hash(
        key,
        1,
        0,
        &[(VariableBytes(b"a"), VariableBytes(b"bc"))],
        &[],
    );

    assert_ne!(left, right);
}

#[test]
#[cfg(feature = "std")]
fn test_hamt_mutate_error_display_and_source() {
    let max_depth = HamtMutateError::<std::io::Error>::MaxDepthExceeded { depth: 7 };
    assert_eq!(
        format!("{max_depth}"),
        "hamt mutation max depth exceeded at depth 7"
    );
    assert!(max_depth.source().is_none());

    let resolve = HamtMutateError::Resolve(std::io::Error::other("boom"));
    assert_eq!(format!("{resolve}"), "hamt mutation resolver failed: boom");
    let source = resolve
        .source()
        .expect("resolve variant should expose source");
    assert_eq!(format!("{source}"), "boom");
}

#[test]
#[cfg(feature = "std")]
fn test_hamt_traversal_error_display_and_source() {
    let max_depth = HamtTraversalError::<std::io::Error>::MaxDepthExceeded { depth: 42 };
    assert_eq!(
        format!("{max_depth}"),
        "hamt traversal exceeded max depth at 42"
    );
    assert!(max_depth.source().is_none());

    let resolve = HamtTraversalError::Resolve(std::io::Error::other("boom"));
    assert_eq!(format!("{resolve}"), "hamt traversal resolver failed: boom");
    let source = resolve
        .source()
        .expect("resolve variant should expose source");
    assert_eq!(format!("{source}"), "boom");
}

#[test]
fn test_diff_hamt_nodes_resolves_lazy_child() {
    let key = b"dummy_server_key";
    let leaf = rebuild_node(key, 1, 0, vec![(1, 100)], vec![]);
    let root_a = rebuild_node(
        key,
        0,
        1,
        vec![],
        vec![NodeRef::<u64, u64>::Lazy(leaf.structural_hash)],
    );
    let root_b = rebuild_node::<u64, u64>(key, 0, 0, vec![], vec![]);

    let mut resolver = |hash: &StructuralHash| {
        assert_eq!(hash, &leaf.structural_hash);
        Ok::<_, ()>(leaf.clone())
    };

    let (added, removed) =
        diff_hamt_nodes(&root_a, &root_b, &mut resolver).expect("delta should resolve lazy child");

    assert_eq!(added.len(), 0);
    assert_eq!(removed, vec![(1, 100)]);
}

#[test]
fn test_persisted_internal_node_round_trip() {
    let node = PersistedInternalNode {
        datamap: 0b011,
        nodemap: 0b100,
        leaves: vec![(1_i32, 10_i32), (2_i32, 20_i32)],
        child_hashes: vec![[0x11; 32]],
    };

    let encoded = node.encode_v1();
    let decoded =
        PersistedInternalNode::decode_v1_unverified(&encoded).expect("round-trip must decode");

    assert_eq!(decoded, node);
}

#[test]
fn test_encode_v1_writes_current_wire_version() {
    let node = PersistedInternalNode::<i32, i32> {
        datamap: 0b0,
        nodemap: 0b0,
        leaves: vec![],
        child_hashes: vec![],
    };
    let encoded = node.encode_v1();
    assert_eq!(&encoded[..4], super::codec::HAMT_NODE_MAGIC);
    assert_eq!(encoded[4], super::codec::HAMT_WIRE_VERSION);
}

#[test]
fn test_node_decoder_rejects_state_root_record_kind() {
    let node = PersistedInternalNode::<i32, i32> {
        datamap: 0,
        nodemap: 0,
        leaves: vec![],
        child_hashes: vec![],
    };
    let mut encoded = node.encode_v1();
    encoded[..4].copy_from_slice(super::codec::HAMT_ROOT_MAGIC);

    assert_eq!(
        PersistedInternalNode::<i32, i32>::decode_v1_unverified(&encoded),
        Err("Invalid HAMT node magic")
    );
}

fn legacy_node_body() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1_u32.to_le_bytes()); // datamap (bit 0)
    body.extend_from_slice(&2_u32.to_le_bytes()); // nodemap (bit 1)
    body.extend_from_slice(&1_u32.to_le_bytes()); // leaf_count
    body.extend_from_slice(&1_u32.to_le_bytes()); // child_count
    body.extend_from_slice(&5_i32.to_le_bytes()); // leaf key
    body.extend_from_slice(&50_i32.to_le_bytes()); // leaf value
    body.extend_from_slice(&[0xAB; 16]); // legacy child hash
    body
}

#[test]
fn test_decode_v1_rejects_short_legacy_layout() {
    // Hand-crafted current-format record with a legacy-width child hash:
    // kind + version + datamap + nodemap +
    // leaf_count + child_count + one i32 leaf + one 16-byte child hash.
    let mut legacy = Vec::new();
    legacy.extend_from_slice(super::codec::HAMT_NODE_MAGIC);
    legacy.push(super::codec::HAMT_WIRE_VERSION);
    legacy.extend_from_slice(&legacy_node_body());

    assert_eq!(
        PersistedInternalNode::<i32, i32>::decode_v1_unverified(&legacy),
        Err("Buffer too short for child hashes")
    );
}

#[test]
fn test_structural_hash_commits_to_canonical_persisted_bytes() {
    let structural_key = b"canonical_persisted_bytes";
    let child_hash = [0x42; 32];
    let persisted = PersistedInternalNode {
        datamap: 0b01,
        nodemap: 0b10,
        leaves: vec![(7_u32, 11_u64)],
        child_hashes: vec![child_hash],
    };
    let children = vec![NodeRef::Lazy(child_hash)];

    let actual = HamtNode::compute_structural_hash(
        structural_key,
        persisted.datamap,
        persisted.nodemap,
        &persisted.leaves,
        &children,
    );
    let mut expected = super::hash::StructuralHashBuilder::new(structural_key);
    expected.update(STRUCTURAL_HASH_DOMAIN_V1);
    expected.update(&persisted.encode_v1());

    assert_eq!(actual, expected.finalize());
}

#[test]
fn test_key_path_hash_is_stable() {
    use alloc::string::{String, ToString};
    use core::fmt::Write as _;

    // Any pair of length-prefixed strings; an `(EventType, String)` key encodes
    // to the same bytes.
    let key: (String, String) = (
        "m.room.member".to_string(),
        "@alice:example.org".to_string(),
    );
    let hash = key_path_hash(b"!room:example.org", &key);
    assert_eq!(
        hash,
        key_path_hash(b"!room:example.org", &key),
        "default routing is canonical"
    );
    let mut hex = String::with_capacity(64);
    for byte in hash {
        let _ = write!(hex, "{byte:02x}");
    }
    // Pinned so a Rust `Hash` change or an accidental codec change cannot move
    // routing and node identity without a test failure.
    assert_eq!(
        hex,
        "0cb2aa2f2ab4408a3353cd968b0c1b8d822a12aa2f76cedaf8ed589f0b2a929e"
    );
}

#[test]
fn test_borrowed_lookups_route_like_owned_keys() {
    use alloc::string::String;

    let key = b"borrowed-routing";
    let entries: Vec<(String, u64)> = (0..200_u64).map(|i| (alloc::format!("k{i}"), i)).collect();
    let root = build_hamt(key, entries.clone());
    for (k, v) in &entries {
        assert_eq!(key_path_hash(key, k.as_str()), key_path_hash(key, k));
        assert_eq!(root.get(key, k.as_str()), Some(v));
    }
    assert_eq!(root.get(key, "absent"), None);
}

#[test]
fn test_verified_decode_rejects_shape_valid_node_under_wrong_storage_hash() {
    let structural_key = b"verified_decode_key";
    let root = build_hamt(structural_key, [(1_u32, 10_u64)]);
    let expected_hash = root.structural_hash;
    let mut persisted = PersistedInternalNode::from(root.as_ref());

    // The altered bytes remain syntactically valid. Their recomputed hash is
    // different, but the storage lookup still requested the original hash.
    persisted.leaves[0].1 = 11;
    let bytes = persisted.encode_v1();

    let error = PersistedInternalNode::<u32, u64>::decode_v1_verified(
        &bytes,
        structural_key,
        expected_hash,
    )
    .expect_err("tampered node must not verify under the requested storage hash");
    assert_eq!(
        error,
        "persisted node contents do not match expected structural hash"
    );
}

#[test]
fn test_decode_v1_rejects_trailing_bytes() {
    let node = PersistedInternalNode {
        datamap: 0b1,
        nodemap: 0b0,
        leaves: vec![(1_i32, 10_i32)],
        child_hashes: vec![],
    };

    let mut encoded = node.encode_v1();
    encoded.extend_from_slice(&[0xde, 0xad]);

    assert!(PersistedInternalNode::<i32, i32>::decode_v1_unverified(&encoded).is_err());
}

#[test]
fn test_decode_v1_rejects_shape_mismatches() {
    let node = PersistedInternalNode {
        datamap: 0b01,
        nodemap: 0b10,
        leaves: vec![(1_i32, 10_i32)],
        child_hashes: vec![[0x11; 32]],
    };
    let encoded = node.encode_v1();

    assert_eq!(
        PersistedInternalNode::<i32, i32>::decode_v1_unverified(&[]),
        Err("Invalid HAMT node magic")
    );
    assert_eq!(
        PersistedInternalNode::<i32, i32>::decode_v1_unverified(&encoded[..5]),
        Err("Buffer too short for v1 header")
    );

    let mut bad_leaf_count = encoded.clone();
    bad_leaf_count[13..17].copy_from_slice(&0_u32.to_le_bytes());
    assert_eq!(
        PersistedInternalNode::<i32, i32>::decode_v1_unverified(&bad_leaf_count),
        Err("Leaf count does not match datamap")
    );

    let mut bad_child_count = encoded.clone();
    bad_child_count[17..21].copy_from_slice(&0_u32.to_le_bytes());
    assert_eq!(
        PersistedInternalNode::<i32, i32>::decode_v1_unverified(&bad_child_count),
        Err("Child count does not match nodemap")
    );

    let mut truncated = encoded.clone();
    truncated.pop();
    assert_eq!(
        PersistedInternalNode::<i32, i32>::decode_v1_unverified(&truncated),
        Err("Buffer too short for child hashes")
    );
}

#[test]
fn test_decode_v1_rejects_overlapping_datamap_nodemap() {
    let node = PersistedInternalNode {
        datamap: 0b01,
        nodemap: 0b10,
        leaves: vec![(1_i32, 10_i32)],
        child_hashes: vec![[0x11; 32]],
    };
    let mut encoded = node.encode_v1();

    // Overlap bit 1 in both datamap and nodemap.
    encoded[5] |= 0x02;
    encoded[9] |= 0x02;

    assert_eq!(
        PersistedInternalNode::<i32, i32>::decode_v1_unverified(&encoded),
        Err("Datamap and nodemap overlap: node is corrupt")
    );
}

#[test]
#[should_panic(expected = "datamap and nodemap must not overlap")]
fn test_encode_v1_panics_when_datamap_nodemap_overlap() {
    let node = PersistedInternalNode::<i32, i32> {
        datamap: 0b11,
        nodemap: 0b01,
        leaves: vec![(1_i32, 10_i32), (2_i32, 20_i32)],
        child_hashes: vec![[0x11; 32]],
    };
    let _ = node.encode_v1();
}

#[test]
fn test_verified_persisted_node_conversion_rejects_overlapping_maps() {
    let node = PersistedInternalNode::<i32, i32> {
        datamap: 0b01,
        nodemap: 0b01,
        leaves: vec![(1, 10)],
        child_hashes: vec![[0x11; 32]],
    };

    let error = node
        .into_hamt_node_verified(b"conversion_test", [0; 32])
        .expect_err("overlapping maps must be rejected before hash verification");
    assert_eq!(error, "PersistedInternalNode datamap and nodemap overlap");
}

#[test]
fn test_hamt_codec_numeric_round_trips() {
    use crate::hamt::codec::HamtCodec;

    macro_rules! round_trip {
        ($ty:ty, $value:expr) => {{
            let mut out = Vec::new();
            let value: $ty = $value;
            value.encode_hamt(&mut out);
            let mut cursor = 0;
            assert_eq!(<$ty>::decode_hamt(&out, &mut cursor), Ok(value));
            assert_eq!(cursor, out.len());
        }};
    }

    round_trip!(u8, 7);
    round_trip!(u16, 7_000);
    round_trip!(u32, 7_000_000);
    round_trip!(u64, 7_000_000_000);
    round_trip!(u128, 7_000_000_000_000);
    round_trip!(i8, -7);
    round_trip!(i16, -7_000);
    round_trip!(i32, -7_000_000);
    round_trip!(i64, -7_000_000_000);
    round_trip!(i128, -7_000_000_000_000);
    round_trip!(usize, 7);
    round_trip!(isize, -7);

    let mut cursor = 0;
    assert_eq!(
        usize::decode_hamt(&[1, 2, 3], &mut cursor),
        Err("HAMT codec buffer too short")
    );
    let mut cursor = 0;
    assert_eq!(
        isize::decode_hamt(&[1, 2, 3], &mut cursor),
        Err("HAMT codec buffer too short")
    );
}

#[test]
#[should_panic(expected = "leaf count must match datamap bits")]
fn test_encode_v1_panics_when_leaf_count_mismatches_datamap() {
    let node = PersistedInternalNode::<i32, i32> {
        datamap: 0b1,
        nodemap: 0,
        leaves: vec![],
        child_hashes: vec![],
    };
    let _ = node.encode_v1();
}

#[test]
#[should_panic(expected = "child count must match nodemap bits")]
fn test_encode_v1_panics_when_child_count_mismatches_nodemap() {
    let node = PersistedInternalNode::<i32, i32> {
        datamap: 0,
        nodemap: 0b1,
        leaves: vec![],
        child_hashes: vec![],
    };
    let _ = node.encode_v1();
}

#[test]
fn test_structural_hash_accepts_long_key() {
    let key = [0x5au8; 100];
    let hash = HamtNode::<u8, u8>::compute_structural_hash(&key, 0, 0, &[], &[]);
    assert_eq!(hash.len(), 32);
}

#[test]
fn test_root_handle_uses_distinct_state_group_id() {
    let lattice = LtHash::default();
    let structural_hash = [0x42; 32];
    let handle = RootHandle::from_lthash(structural_hash, &lattice);

    assert_eq!(handle.structural_hash, structural_hash);
    assert_eq!(handle.state_group_id, state_group_id_from_lthash(&lattice));
    assert_eq!(handle.state_group_id.len(), 32);
}

#[test]
fn test_build_hamt_creates_expected_root_shape() {
    let key = b"dummy_server_key";
    let root = build_hamt(key, vec![(1_u8, 10_u8), (2_u8, 20_u8)]);

    assert_eq!(root.leaves.len(), 2);
    assert_eq!(root.children.len(), 0);
    assert_eq!(root.datamap.count_ones(), 2);
    assert_eq!(root.nodemap, 0);
}

#[test]
fn test_build_hamt_root_handle_tracks_root_identity() {
    let key = b"dummy_server_key";
    let lattice = LtHash::default();
    let (handle, root) = build_hamt_root_handle(key, &lattice, vec![(1_u8, 10_u8)]);

    assert_eq!(handle.structural_hash, root.structural_hash);
    assert_eq!(handle.codec_version, super::HAMT_CODEC_VERSION);
    assert_eq!(handle.state_group_id, state_group_id_from_lthash(&lattice));
}

#[test]
fn test_hamt_get_resolved_lookup() {
    let key = b"dummy_server_key";
    let root = build_hamt(key, vec![(1_u64, 10_u64)]);

    assert_eq!(root.get(key, &1_u64), Some(&10_u64));
    assert_eq!(root.get(key, &2_u64), None);
}

#[test]
fn test_hamt_get_mismatched_leaf_returns_none() {
    let key = b"dummy_server_key";
    let stored_key = find_key_with_root_slot(key, 4);
    let query_key = find_different_key_with_root_slot(key, 4, stored_key);
    let root = rebuild_node(key, 1_u32 << 4, 0, vec![(stored_key, 10_u64)], vec![]);

    assert_eq!(root.get(key, &query_key), None);
}

#[test]
fn test_hamt_get_returns_none_for_lazy_child() {
    let key = b"dummy_server_key";
    let query_key = find_key_with_path_slots(key, 3, 7);
    let root = lazy_leaf_child(key, 3, 1_u32 << 7, vec![(query_key, 42_u64)]).root;

    assert_eq!(root.get(key, &query_key), None);
}

#[test]
fn test_hamt_search_resolves_lazy_child() {
    let QueryLazyChild {
        key,
        query,
        root,
        child,
    } = query_lazy_child();

    let calls = core::cell::Cell::new(0_usize);
    let mut resolver = single_child_resolver(&child, &calls);

    let found = root
        .search(key, &query, &mut resolver)
        .expect("search should succeed");
    assert_eq!(found, Some(42_u64));
    assert_eq!(calls.get(), 1);
}

/// Covers the `NodeRef::Resolved` child recursion in
/// `search_by_path_hash_inner` (mod.rs:459-461): a search whose path descends
/// through an already-materialized (non-lazy) internal child must recurse into
/// it directly, never invoking the resolver. Mirrors
/// `test_hamt_search_resolves_lazy_child`, but with the child resolved instead
/// of lazy, exercising the sibling branch of the same `slot_at` dispatch.
#[test]
fn test_hamt_search_descends_resolved_child() {
    let key = b"dummy_server_key";
    let query = find_key_with_path_slots(key, 3, 7);
    let child = leaf_child(key, 1_u32 << 7, vec![(query, 42_u64)]);
    let root = rebuild_node(
        key,
        0,
        1_u32 << 3,
        vec![],
        vec![NodeRef::<u64, u64>::Resolved(child.clone())],
    );

    let mut resolver = unreachable_resolver();

    let found = root
        .search(key, &query, &mut resolver)
        .expect("search should succeed");
    assert_eq!(found, Some(42_u64));
}

/// Covers the `depth >= HAMT_MAX_DEPTH` guard in
/// `search_by_path_hash_inner` (mod.rs:450-452): a search that recurses past
/// the deepest a legitimately-built HAMT can be must return `Ok(None)` rather
/// than keep descending (or overflow the stack). A zero path-hash routes to
/// slot 0 at every level, so searching the single-child `build_deep_chain`
/// descends one level per recursion until the guard fires.
#[test]
fn test_hamt_search_by_path_hash_rejects_excessive_depth() {
    let root = build_deep_chain(HAMT_MAX_DEPTH, 0xAA);

    let mut resolver = unreachable_resolver();

    let result = root.search_by_path_hash(&0_u64, &[0u8; 32], &mut resolver);
    assert_eq!(
        result,
        Ok(None),
        "search must terminate at HAMT_MAX_DEPTH, not recurse further"
    );
}

/// Covers the `depth >= HAMT_MAX_DEPTH` guard in `get_by_path_hash_inner`
/// (mod.rs:423-425): a resolved (non-lazy) lookup that recurses past the
/// deepest a legitimately-built HAMT can be must return `None` rather than
/// keep descending. A zero path-hash routes slot 0 at every level, so
/// descending the single-child `build_deep_chain` hits the guard exactly at
/// `HAMT_MAX_DEPTH`.
#[test]
fn test_hamt_get_by_path_hash_rejects_excessive_depth() {
    let root = build_deep_chain(HAMT_MAX_DEPTH, 0xAA);

    assert_eq!(
        root.get_by_path_hash(&0_u64, &[0u8; 32]),
        None,
        "get must terminate at HAMT_MAX_DEPTH, not recurse further"
    );
}

#[test]
fn test_hamt_search_propagates_resolver_error() {
    let key = b"dummy_server_key";
    let query = find_key_with_path_slots(key, 3, 7);
    let root = lazy_leaf_hash_root(key, 3, 1_u32 << 7, &[(query, 42_u64)]);

    let mut calls = 0_usize;
    let mut resolver = |_hash: &StructuralHash| {
        calls = calls.wrapping_add(1);
        Err::<Arc<HamtNode<u64, u64>>, _>("boom")
    };

    assert_eq!(root.search(key, &query, &mut resolver), Err("boom"));
    assert_eq!(calls, 1);
}

#[test]
fn test_hamt_visit_entries_resolves_lazy_child() {
    let QueryLazyChild {
        query, root, child, ..
    } = query_lazy_child();

    let mut resolver = |hash: &StructuralHash| {
        assert_eq!(hash, &child.structural_hash);
        Ok::<_, ()>(child.clone())
    };
    let mut entries = Vec::new();

    root.visit_entries(&mut resolver, &mut |k, v| {
        entries.push((*k, *v));
        Ok::<_, ()>(())
    })
    .expect("walk should succeed");

    assert_eq!(entries, vec![(query, 42_u64)]);
}

#[test]
fn test_hamt_visit_entries_propagates_visitor_error() {
    let key = b"dummy_server_key";
    let child_datamap = (1_u32 << 7) | (1_u32 << 9);
    let root = lazy_leaf_hash_root(key, 3, child_datamap, &[(1_u64, 10_u64), (2_u64, 20_u64)]);
    let child_hash = root.children[0].structural_hash();

    let mut resolver_calls = 0_usize;
    let mut visitor_calls = 0_usize;
    let mut resolver = |_hash: &StructuralHash| {
        resolver_calls = resolver_calls.wrapping_add(1);
        Ok::<_, &str>(Arc::new(HamtNode {
            datamap: child_datamap,
            nodemap: 0,
            leaves: vec![(1_u64, 10_u64), (2_u64, 20_u64)],
            children: vec![],
            structural_hash: child_hash,
        }))
    };
    let mut visitor = |_k: &u64, _v: &u64| -> Result<(), &str> {
        visitor_calls = visitor_calls.wrapping_add(1);
        Err("nope")
    };

    assert_eq!(
        root.visit_entries(&mut resolver, &mut visitor),
        Err(HamtVisitError::Visitor("nope"))
    );
    assert_eq!(resolver_calls, 1);
    assert_eq!(visitor_calls, 1);
}

#[test]
fn test_hamt_visit_entries_propagates_resolver_error() {
    let key = b"dummy_server_key";
    let child_datamap = (1_u32 << 7) | (1_u32 << 9);
    let root = lazy_leaf_hash_root(key, 3, child_datamap, &[(1_u64, 10_u64), (2_u64, 20_u64)]);

    let mut visitor_calls = 0_usize;
    let mut resolver = |_hash: &StructuralHash| Err::<Arc<HamtNode<u64, u64>>, _>("boom");
    let mut visitor = |_k: &u64, _v: &u64| -> Result<(), &str> {
        visitor_calls = visitor_calls.wrapping_add(1);
        Err("unreachable")
    };

    assert_eq!(
        root.visit_entries(&mut resolver, &mut visitor),
        Err(HamtVisitError::Resolve("boom"))
    );
    assert_eq!(visitor_calls, 0);
}

#[test]
fn test_visit_entries_keeps_resolver_and_visitor_errors_distinct() {
    use core::convert::Infallible;

    let key = b"dummy_server_key";
    let root = build_hamt(key, vec![(1_u64, 10_u64)]);
    let mut resolver = unreachable_resolver();
    let mut visitor = |_k: &u64, _v: &u64| -> Result<(), Infallible> { Ok(()) };

    let result: Result<(), HamtVisitError<(), Infallible>> =
        root.visit_entries(&mut resolver, &mut visitor);
    assert_eq!(result, Ok(()));
}

#[test]
fn test_hamt_is_empty() {
    let empty_node = HamtNode::<u64, u64> {
        datamap: 0,
        nodemap: 0,
        leaves: vec![],
        children: vec![],
        structural_hash: [0; 32],
    };
    assert!(empty_node.is_empty());

    let leaf_node = HamtNode::<u64, u64> {
        datamap: 1,
        nodemap: 0,
        leaves: vec![(1, 10)],
        children: vec![],
        structural_hash: [1; 32],
    };
    assert!(!leaf_node.is_empty(), "leaf node should be non-empty");
}

/// Deterministic PRNG (`splitmix64`) so the property test below is
/// reproducible without adding a `rand` dependency.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// For random insert/remove sequences, the incrementally mutated tree must
/// stay semantically correct after every mutation and match a rebuilt tree
/// at the end. The per-step checks validate the touched key, and the final
/// step performs the rebuild plus one full semantic sweep.
#[test]
fn test_hamt_insert_remove_matches_build_hamt() {
    let key = b"dummy_server_key";
    let mut rng_state = 0x1234_5678_9abc_def0_u64;
    let mut model: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
    let mut root: Arc<HamtNode<u64, u64>> = build_hamt(key, Vec::new());
    let total_steps = 2000_u32;
    let mut unreachable_resolver = |_hash: &StructuralHash| -> Result<Arc<HamtNode<u64, u64>>, ()> {
        unreachable!("fully resolved tree should never need to resolve a lazy child")
    };

    for step in 0..total_steps {
        let op = splitmix64(&mut rng_state) % 3;
        let k = splitmix64(&mut rng_state) % 200;

        if op == 0 || op == 1 {
            let v = splitmix64(&mut rng_state);
            let (new_root, displaced) =
                crate::hamt::insert(&root, key, k, v, &mut unreachable_resolver)
                    .expect("insert should not collide within this key space");
            assert_eq!(displaced, model.insert(k, v));
            root = new_root;
        } else {
            let (new_root, displaced) =
                crate::hamt::remove(&root, key, &k, &mut unreachable_resolver)
                    .expect("remove should not need to resolve anything");
            assert_eq!(displaced, model.remove(&k));
            root = new_root;
        }

        // Fast path: validate the key touched by this mutation on every step.
        assert_eq!(root.get(key, &k), model.get(&k));

        // Rebuild and compare canonical shape periodically, plus one final full sweep.
        if (step + 1) % 64 == 0 || step + 1 == total_steps {
            let expected = build_hamt(key, model.iter().map(|(&k, &v)| (k, v)));
            assert_eq!(root.structural_hash, expected.structural_hash);
            assert_eq!(root.datamap, expected.datamap);
            assert_eq!(root.nodemap, expected.nodemap);
        }

        if step + 1 == total_steps {
            for (&k, &v) in &model {
                assert_eq!(root.get(key, &k), Some(&v));
            }
        }
    }
}

#[test]
fn test_hamt_insert_replaces_existing_value() {
    let key = b"dummy_server_key";
    let root = two_entry_root();

    let mut resolver = unreachable_resolver();
    let (new_root, displaced) =
        crate::hamt::insert(&root, key, 1_u64, 99_u64, &mut resolver).expect("insert should work");

    assert_eq!(displaced, Some(10_u64));
    assert_eq!(new_root.get(key, &1_u64), Some(&99_u64));
    assert_eq!(new_root.get(key, &2_u64), Some(&20_u64));
}

#[test]
fn test_hamt_insert_resolves_lazy_child() {
    let key = b"dummy_server_key";
    let existing = find_key_with_path_slots(key, 3, 7);
    let new_key = find_key_with_path_slots(key, 3, 11);
    let LazyLeafChild { root, child } =
        lazy_leaf_child(key, 3, 1_u32 << 7, vec![(existing, 1_u64)]);

    let calls = core::cell::Cell::new(0_usize);
    let mut resolver = single_child_resolver(&child, &calls);

    let (new_root, displaced) = crate::hamt::insert(&root, key, new_key, 2_u64, &mut resolver)
        .expect("insert through a lazy child should succeed");

    assert_eq!(displaced, None);
    assert_eq!(calls.get(), 1);
    assert_eq!(new_root.get(key, &existing), Some(&1_u64));
    assert_eq!(new_root.get(key, &new_key), Some(&2_u64));
}

#[test]
fn test_hamt_insert_propagates_resolver_error() {
    let key = b"dummy_server_key";
    let existing = find_key_with_path_slots(key, 3, 7);
    let new_key = find_key_with_path_slots(key, 3, 11);
    let root = lazy_leaf_hash_root(key, 3, 1_u32 << 7, &[(existing, 1_u64)]);

    let mut resolver = |_hash: &StructuralHash| Err::<Arc<HamtNode<u64, u64>>, _>("boom");

    assert!(matches!(
        crate::hamt::insert(&root, key, new_key, 2_u64, &mut resolver),
        Err(HamtMutateError::Resolve("boom"))
    ));
}

#[test]
fn test_hamt_remove_missing_key_is_noop() {
    let key = b"dummy_server_key";
    let root = two_entry_root();

    let mut resolver = unreachable_resolver();
    let (new_root, displaced) =
        crate::hamt::remove(&root, key, &999_u64, &mut resolver).expect("remove should work");

    assert_eq!(displaced, None);
    assert_eq!(new_root.structural_hash, root.structural_hash);
}

#[test]
fn test_hamt_remove_collapses_sibling_to_leaf() {
    let key = b"dummy_server_key";
    let a = find_key_with_path_slots(key, 3, 7);
    let b = find_key_with_path_slots(key, 3, 11);
    let root = build_hamt(key, vec![(a, 1_u64), (b, 2_u64)]);
    // Both keys route through the same root slot 3, forcing a child node.
    assert_eq!(root.nodemap.count_ones(), 1);
    assert_eq!(root.datamap, 0);

    let mut resolver = unreachable_resolver();
    let (new_root, displaced) =
        crate::hamt::remove(&root, key, &a, &mut resolver).expect("remove should work");

    assert_eq!(displaced, Some(1_u64));
    // The remaining key must have collapsed back into a root-level leaf,
    // matching what build_hamt would produce for the single remaining key.
    let expected = build_hamt(key, vec![(b, 2_u64)]);
    assert_eq!(new_root.structural_hash, expected.structural_hash);
    assert_eq!(new_root.nodemap, 0);
    assert_eq!(new_root.datamap.count_ones(), 1);
    assert_eq!(new_root.get(key, &b), Some(&2_u64));
    assert_eq!(new_root.get(key, &a), None);
}

#[test]
fn test_hamt_remove_resolves_lazy_child() {
    let key = b"dummy_server_key";
    let a = find_key_with_path_slots(key, 3, 7);
    let b = find_key_with_path_slots(key, 3, 11);
    let child_datamap = (1_u32 << 7) | (1_u32 << 11);
    let LazyLeafChild { root, child } =
        lazy_leaf_child(key, 3, child_datamap, vec![(a, 1_u64), (b, 2_u64)]);

    let calls = core::cell::Cell::new(0_usize);
    let mut resolver = single_child_resolver(&child, &calls);

    let (new_root, displaced) = crate::hamt::remove(&root, key, &a, &mut resolver)
        .expect("remove through a lazy child should succeed");

    assert_eq!(displaced, Some(1_u64));
    assert_eq!(calls.get(), 1);
    assert_eq!(new_root.get(key, &b), Some(&2_u64));
}

#[test]
fn test_hamt_remove_propagates_resolver_error() {
    let key = b"dummy_server_key";
    let a = find_key_with_path_slots(key, 3, 7);
    let root = lazy_leaf_hash_root(key, 3, 1_u32 << 7, &[(a, 1_u64)]);

    let mut resolver = |_hash: &StructuralHash| Err::<Arc<HamtNode<u64, u64>>, _>("boom");

    assert!(matches!(
        crate::hamt::remove(&root, key, &a, &mut resolver),
        Err(HamtMutateError::Resolve("boom"))
    ));
}

/// A routing function that returns one constant hash for every key, so every
/// entry lands in a single terminal collision bucket after the full depth.
fn constant_routing(_: u64) -> StructuralHash {
    [0u8; 32]
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InMemoryOnlyKey(u64);

#[derive(Clone, Debug, PartialEq, Eq)]
struct InMemoryOnlyValue(u64);

impl_u64_hamt_codec!(InMemoryOnlyKey);
impl_u64_hamt_codec!(InMemoryOnlyValue);

#[test]
fn test_in_memory_mutation_with_hamt_codec() {
    let structural_key = b"in_memory_only_mutation";
    let root = build_hamt(
        structural_key,
        vec![(InMemoryOnlyKey(1), InMemoryOnlyValue(10))],
    );
    let mut no_resolver =
        |_hash: &StructuralHash| -> Result<Arc<HamtNode<InMemoryOnlyKey, InMemoryOnlyValue>>, ()> {
            panic!("resident mutation must not resolve a lazy node")
        };

    let (root, displaced) = insert(
        &root,
        structural_key,
        InMemoryOnlyKey(2),
        InMemoryOnlyValue(20),
        &mut no_resolver,
    )
    .expect("insert with persistence codec");
    assert_eq!(displaced, None);

    let (root, removed) = remove(&root, structural_key, &InMemoryOnlyKey(1), &mut no_resolver)
        .expect("remove with persistence codec");
    assert_eq!(removed, Some(InMemoryOnlyValue(10)));
    assert_eq!(
        root.get(structural_key, &InMemoryOnlyKey(2)),
        Some(&InMemoryOnlyValue(20))
    );
}

#[test]
fn test_build_hamt_with_routing_makes_collision_node() {
    let key = b"dummy_server_key";
    let root = collision_root(key, vec![(1_u64, 10_u64), (2_u64, 20_u64)]);
    assert_collision_entries(&root, &[(1, 10), (2, 20)]);
}

#[test]
fn test_build_hamt_adversarial_multi_key_collision() {
    let key = b"dummy_server_key";
    let entries = (1_u64..=5).map(|i| (i, i * 10)).collect::<Vec<_>>();
    let root = collision_root(key, entries);

    let node = collision_node(&root);
    assert_eq!(node.leaves.len(), 5);
    for i in 1_u64..=5 {
        assert_eq!(root.get_by_path_hash(&i, &[0u8; 32]), Some(&(i * 10)));
    }
}

#[test]
fn test_collision_node_round_trips_as_zero_wire_mthn() {
    let key = b"dummy_server_key";
    let root = collision_root(key, vec![(2_u64, 20_u64), (1_u64, 10_u64)]);
    let node = collision_node(&root);

    let bytes = PersistedInternalNode::from(node).encode_v1();
    assert_eq!(&bytes[..5], b"MTHN\x01");
    assert_eq!(&bytes[5..13], &[0_u8; 8], "maps stay clear on the wire");

    let decoded =
        PersistedInternalNode::<u64, u64>::decode_v1_verified(&bytes, key, node.structural_hash)
            .expect("collision record must verify");
    assert!(decoded.is_collision());
    assert_eq!(decoded.leaves, [(1, 10), (2, 20)]);
}

#[test]
fn test_descend_level_returns_every_key_in_a_collision_bucket() {
    let key = b"dummy_server_key";
    let root = collision_root(key, vec![(1_u64, 10_u64), (2_u64, 20_u64), (3_u64, 30_u64)]);
    let node = collision_node(&root);
    let bytes = PersistedInternalNode::from(node).encode_v1();
    let result: DescendResult<u64, u64> = descend_level_impl(
        key,
        &[(node.structural_hash, &bytes, HAMT_MAX_DEPTH, &[[0_u8; 32]])],
        |key: &u64| constant_routing(*key),
    )
    .expect("batched descent into a collision bucket");

    assert_eq!(
        result.found,
        [
            ([0_u8; 32], 1, 10),
            ([0_u8; 32], 2, 20),
            ([0_u8; 32], 3, 30),
        ]
    );
    assert!(result.absent.is_empty());
}

#[test]
fn test_descend_level_rejects_collision_bucket_on_wrong_ancestor_path() {
    let key = b"dummy_server_key";
    let root = collision_root(key, vec![(1_u64, 10_u64), (2_u64, 20_u64)]);
    let node = collision_node(&root);
    let bytes = PersistedInternalNode::from(node).encode_v1();

    // The first and last hash bits. The last one picks the slot in the
    // bucket's parent, so it is part of the path like every other bit.
    for (byte, bit) in [(0, 0x01), (31, 0x80)] {
        let mut requested = [0_u8; 32];
        requested[byte] = bit;
        let result: Result<DescendResult<u64, u64>, DescendError> = descend_level_impl(
            key,
            &[(node.structural_hash, &bytes, HAMT_MAX_DEPTH, &[requested])],
            |key: &u64| constant_routing(*key),
        );
        assert_eq!(
            result,
            Err(DescendError::CorruptNode(
                "collision bucket does not match its trie path"
            )),
            "mismatch in hash byte {byte}"
        );
    }
}

#[test]
fn test_descend_level_rejects_a_collision_bucket_with_mixed_routing() {
    let key = b"dummy_server_key";
    let node = rebuild_node(key, 0, 0, vec![(1_u64, 10_u64), (2_u64, 20_u64)], vec![]);
    let bytes = PersistedInternalNode::from(node.as_ref()).encode_v1();
    let req_hash = key_path_hash(key, &1_u64);

    assert_eq!(
        descend_level::<u64, u64>(
            key,
            &[(node.structural_hash, &bytes, HAMT_MAX_DEPTH, &[req_hash])],
        ),
        Err(DescendError::CorruptNode("leaf routed to wrong slot"))
    );
}

#[test]
fn test_descend_level_rejects_ordinary_leaf_under_wrong_ancestor_path() {
    let key = b"wrong_ancestor_leaf_key";
    // Leaf routes to depth-0 slot 5, depth-1 slot 3 (`(3 << 5) | 5`), so it is
    // valid at slot 3 of its depth-1 node, but the request reached depth 1 via
    // depth-0 slot 0 (`3 << 5`).
    let child = rebuild_node(key, 1_u32 << 3, 0, vec![(1_u64, 10_u64)], vec![]);
    let bytes = PersistedInternalNode::from(child.as_ref()).encode_v1();
    let mut req_hash = [0_u8; 32];
    req_hash[0] = 3 << 5;

    let res: Result<DescendResult<u64, u64>, DescendError> = descend_level_impl(
        key,
        &[(child.structural_hash, &bytes, 1, &[req_hash])],
        |_| {
            let mut h = [0_u8; 32];
            h[0] = (3 << 5) | 5;
            h
        },
    );
    assert_eq!(
        res,
        Err(DescendError::CorruptNode(
            "leaf does not match its trie path"
        ))
    );
}

#[test]
fn test_hamt_insert_builds_collision_node() {
    let key = b"dummy_server_key";
    let root = collision_root(key, vec![(1_u64, 10_u64)]);

    let mut route = |key: &u64| constant_routing(*key);
    let mut resolver = unreachable_resolver();

    // Both keys route to the same 256-bit hash, so the insert exhausts the
    // trie depth and lands in a terminal collision node instead of failing.
    let (root, displaced) =
        crate::hamt::insert_with_routing(&root, key, 2_u64, 20_u64, &mut route, &mut resolver)
            .expect("collision insert must succeed");

    assert_eq!(displaced, None);
    assert_collision_entries(&root, &[(1, 10), (2, 20)]);
}

#[test]
fn test_collision_insert_is_order_independent_and_replaces_values() {
    let key = b"dummy_server_key";
    let empty = build_hamt::<u64, u64, _>(key, []);
    let mut route = |key: &u64| constant_routing(*key);
    let mut resolver = unreachable_resolver();

    let (root, _) =
        crate::hamt::insert_with_routing(&empty, key, 1_u64, 10_u64, &mut route, &mut resolver)
            .expect("first insert");
    let (root, _) =
        crate::hamt::insert_with_routing(&root, key, 3_u64, 30_u64, &mut route, &mut resolver)
            .expect("third key insert");
    let (root, displaced) =
        crate::hamt::insert_with_routing(&root, key, 2_u64, 20_u64, &mut route, &mut resolver)
            .expect("middle key insert");
    assert_eq!(displaced, None);
    assert_eq!(collision_node(&root).leaves.len(), 3);

    // Replacing an existing key keeps the bucket size and reports the old value.
    let (root, displaced) =
        crate::hamt::insert_with_routing(&root, key, 2_u64, 99_u64, &mut route, &mut resolver)
            .expect("value replacement");
    assert_eq!(displaced, Some(20));
    let node = collision_node(&root);
    assert_eq!(node.leaves.len(), 3);
    assert_eq!(node.leaves, [(1, 10), (2, 99), (3, 30)]);

    // Building the same final map in a different input order must produce the
    // same canonical tree, byte-for-byte.
    let rebuilt = collision_root(key, vec![(3_u64, 30_u64), (2_u64, 99_u64), (1_u64, 10_u64)]);
    assert_eq!(rebuilt.structural_hash, root.structural_hash);
}

#[test]
fn test_collision_remove_shrinks_and_collapses_to_a_leaf() {
    let key = b"dummy_server_key";
    let root = collision_root(key, vec![(1_u64, 10_u64), (2_u64, 20_u64), (3_u64, 30_u64)]);
    let mut route = |key: &u64| constant_routing(*key);
    let mut resolver = unreachable_resolver();

    let (root, removed) =
        crate::hamt::remove_with_routing(&root, key, &2_u64, &mut route, &mut resolver)
            .expect("remove from collision bucket");
    assert_eq!(removed, Some(20));
    let node = collision_node(&root);
    assert_eq!(node.leaves, [(1, 10), (3, 30)]);

    // Removing down to one entry must collapse the whole 52-level spine back
    // into a canonical one-leaf root, not leave a collision node behind.
    let (root, removed) =
        crate::hamt::remove_with_routing(&root, key, &1_u64, &mut route, &mut resolver)
            .expect("collapse collision bucket");
    assert_eq!(removed, Some(10));
    assert!(!root.is_collision());
    assert_eq!(root.leaves, [(3, 30)]);
    assert_eq!(root.nodemap, 0);
    let rebuilt = collision_root(key, vec![(3_u64, 30_u64)]);
    assert_eq!(rebuilt.structural_hash, root.structural_hash);
    assert_eq!(root.get_by_path_hash(&3_u64, &[0u8; 32]), Some(&30));
}

#[test]
fn test_collision_remove_of_absent_key_is_a_noop() {
    let key = b"dummy_server_key";
    let root = collision_root(key, vec![(1_u64, 10_u64), (2_u64, 20_u64)]);
    let mut route = |key: &u64| constant_routing(*key);
    let mut resolver = unreachable_resolver();

    let (after, removed) =
        crate::hamt::remove_with_routing(&root, key, &99_u64, &mut route, &mut resolver)
            .expect("absent removal must not fail");
    assert_eq!(removed, None);
    assert_eq!(after.structural_hash, root.structural_hash);
}

#[test]
fn test_build_hamt_duplicate_keys_last_value_wins_without_a_spine() {
    let key = b"dummy_server_key";
    let root = build_hamt(key, vec![(1_u64, 10_u64), (1_u64, 20_u64)]);

    assert_eq!(root.leaves, [(1, 20)]);
    assert_eq!(root.nodemap, 0);
    assert_eq!(root.get(key, &1_u64), Some(&20));
}

fn collision_record(declared_leaf_count: u32, leaves: &[(u64, u64)]) -> Vec<u8> {
    let mut out = HAMT_NODE_MAGIC.to_vec();
    out.push(HAMT_WIRE_VERSION);
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&declared_leaf_count.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    for (key, value) in leaves {
        out.extend_from_slice(&key.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

#[test]
fn test_collision_decoder_rejects_non_canonical_and_hostile_records() {
    use crate::hamt::codec::PersistedInternalNode;

    let unsorted = collision_record(2, &[(2, 20), (1, 10)]);
    assert_eq!(
        PersistedInternalNode::<u64, u64>::decode_v1_unverified(&unsorted),
        Err("MTHC keys are not in canonical order")
    );

    let duplicate = collision_record(2, &[(1, 10), (1, 20)]);
    assert_eq!(
        PersistedInternalNode::<u64, u64>::decode_v1_unverified(&duplicate),
        Err("MTHC keys are not in canonical order")
    );
    let directly_constructed = PersistedInternalNode {
        datamap: 0,
        nodemap: 0,
        leaves: vec![(2_u64, 20_u64), (1_u64, 10_u64)],
        child_hashes: vec![],
    };
    assert_eq!(
        directly_constructed
            .into_hamt_node_verified(b"key", [0_u8; 32])
            .unwrap_err(),
        "MTHC keys are not in canonical order"
    );

    // A hostile count must fail on the payload-size bound, before any loop or
    // allocation proportional to `u32::MAX` can run.
    let hostile = collision_record(u32::MAX, &[]);
    assert_eq!(
        PersistedInternalNode::<u64, u64>::decode_v1_unverified(&hostile),
        Err("Leaf count exceeds remaining payload")
    );
    assert_eq!(
        PersistedInternalNode::<[u8; 0], [u8; 0]>::decode_v1_unverified(&hostile),
        Err("Leaf count exceeds remaining payload")
    );
}

#[test]
fn test_collision_persisted_reader_resolves_lazy_spine_and_visits_bucket() {
    fn store(
        node: &Arc<HamtNode<u64, u64>>,
        out: &mut std::collections::HashMap<StructuralHash, Vec<u8>>,
    ) {
        out.insert(
            node.structural_hash,
            PersistedInternalNode::from(node.as_ref()).encode_v1(),
        );
        for child in &node.children {
            if let NodeRef::Resolved(child) = child {
                store(child, out);
            }
        }
    }

    let key = b"dummy_server_key";
    let root = collision_root(key, vec![(1_u64, 10_u64), (2_u64, 20_u64), (3_u64, 30_u64)]);
    let mut storage = std::collections::HashMap::new();
    store(&root, &mut storage);

    let mut reader: crate::hamt::PersistedHamtReader<'_, u64, u64, (), _> =
        crate::hamt::PersistedHamtReader::new_with_route(
            key,
            |hash| Ok::<_, ()>(storage.get(hash).cloned()),
            |_, _| [0_u8; 32],
        );
    assert_eq!(
        reader
            .get_by_path_hash(root.structural_hash, &2_u64, &[0_u8; 32])
            .expect("collision lookup"),
        Some(20)
    );
    let mut visited = Vec::new();
    reader
        .for_each_entry(root.structural_hash, |k, v| visited.push((*k, *v)))
        .expect("collision traversal");
    assert_eq!(visited, [(1, 10), (2, 20), (3, 30)]);

    let mut resolver = |hash: &StructuralHash| -> Result<Arc<HamtNode<u64, u64>>, ()> {
        let bytes = storage.get(hash).ok_or(())?;
        PersistedInternalNode::<u64, u64>::decode_v1_verified(bytes, key, *hash)
            .map(Arc::new)
            .map_err(|_| ())
    };
    assert_eq!(
        root.search_by_path_hash(&3_u64, &[0_u8; 32], &mut resolver)
            .expect("resolved collision search"),
        Some(30)
    );
}

#[test]
fn test_diff_rejects_unsorted_in_memory_collision_bucket() {
    let key = b"dummy_server_key";
    let bucket_a = unverified_collision(0xA1, vec![(2_u64, 20_u64), (1_u64, 10_u64)]);
    let bucket_b = unverified_collision(0xB2, vec![(3_u64, 30_u64), (1_u64, 10_u64)]);
    let root_a = chain_over(key, HAMT_MAX_DEPTH, bucket_a);
    let root_b = chain_over(key, HAMT_MAX_DEPTH, bucket_b);
    let mut resolver = unreachable_resolver();

    assert!(matches!(
        diff_hamt_nodes(&root_a, &root_b, &mut resolver),
        Err(HamtTraversalError::CorruptNode(
            "MTHC keys are not in canonical order"
        ))
    ));
}

#[test]
fn test_diff_rejects_unsorted_collision_bucket_in_one_sided_subtree() {
    let key = b"dummy_server_key";
    let unsorted = unverified_collision(0xA1, vec![(2_u64, 20_u64), (1_u64, 10_u64)]);
    let before = chain_over(key, HAMT_MAX_DEPTH, unsorted);
    let after = crate::hamt::build_hamt::<u64, u64, _>(key, []);
    let mut resolver = unreachable_resolver();

    assert!(matches!(
        diff_hamt_nodes(&before, &after, &mut resolver),
        Err(HamtTraversalError::CorruptNode(
            "MTHC keys are not in canonical order"
        ))
    ));
}

#[test]
fn test_diff_rejects_unsorted_collision_bucket_in_leaf_subtree_walk() {
    let key = b"dummy_server_key";
    let unsorted = unverified_collision(0xA1, vec![(2_u64, 20_u64), (1_u64, 10_u64)]);
    let before = rebuild_node(key, 1, 0, vec![(99_u64, 0_u64)], vec![]);
    let after = chain_over(key, HAMT_MAX_DEPTH, unsorted);
    let mut resolver = unreachable_resolver();

    assert!(matches!(
        diff_hamt_nodes(&before, &after, &mut resolver),
        Err(HamtTraversalError::CorruptNode(
            "MTHC keys are not in canonical order"
        ))
    ));
}

#[test]
fn test_remove_rejects_unsorted_in_memory_collision_bucket() {
    let key = b"dummy_server_key";
    let bucket = unverified_collision(0xA1, vec![(2_u64, 20_u64), (1_u64, 10_u64)]);
    let root = chain_over(key, HAMT_MAX_DEPTH, bucket);
    let mut route = |_: &u64| [0_u8; 32];
    let mut resolver = unreachable_resolver();

    assert!(matches!(
        crate::hamt::remove_with_routing(&root, key, &2_u64, &mut route, &mut resolver),
        Err(HamtMutateError::CorruptNode(
            "MTHC keys are not in canonical order"
        ))
    ));
}

#[test]
fn test_collision_nodes_diff_like_an_ordered_map() {
    let key = b"dummy_server_key";
    let before = collision_root(key, vec![(1_u64, 10_u64), (2_u64, 20_u64), (3_u64, 30_u64)]);
    let after = collision_root(key, vec![(1_u64, 10_u64), (2_u64, 99_u64), (4_u64, 40_u64)]);
    let mut resolver = unreachable_resolver();

    let (mut added, mut removed) =
        diff_hamt_nodes(&before, &after, &mut resolver).expect("collision diff");
    added.sort_unstable();
    removed.sort_unstable();
    assert_eq!(added, [(2, 99), (4, 40)]);
    assert_eq!(removed, [(2, 20), (3, 30)]);
}

#[test]
fn test_malformed_node_shape_is_absent_for_reads_and_rejected_for_mutation() {
    let key = b"dummy_server_key";
    let corrupt = Arc::new(HamtNode::<u64, u64> {
        datamap: 1,
        nodemap: 0,
        leaves: vec![],
        children: vec![],
        structural_hash: [0_u8; 32],
    });
    let mut resolver = unreachable_resolver();

    // Route slot 0, which the malformed datamap claims is occupied. Both
    // reads must reject the shape instead of indexing the empty leaf array.
    assert_eq!(corrupt.get_by_path_hash(&1_u64, &[0_u8; 32]), None);
    assert_eq!(
        corrupt.search_by_path_hash(&1_u64, &[0_u8; 32], &mut resolver),
        Ok(None)
    );
    assert!(matches!(
        crate::hamt::insert(&corrupt, key, 1_u64, 10_u64, &mut resolver),
        Err(HamtMutateError::CorruptNode(
            "leaf count does not match datamap"
        ))
    ));
}

#[test]
fn test_misplaced_collision_is_rejected_even_when_hashes_match() {
    let key = b"dummy_server_key";
    let corrupt = misplaced_collision(key);
    let mut resolver = unreachable_resolver();

    assert!(matches!(
        diff_hamt_nodes(&corrupt, &corrupt, &mut resolver),
        Err(HamtTraversalError::CorruptNode(
            "misplaced collision bucket"
        ))
    ));

    let mut mark = |_hash: StructuralHash| false;
    assert!(matches!(
        walk_reachable_node_hashes(&corrupt, &mut resolver, &mut mark),
        Err(HamtTraversalError::CorruptNode(
            "misplaced collision bucket"
        ))
    ));
}

#[test]
fn test_reachability_rechecks_a_seen_hash_at_a_new_depth() {
    let key = b"dummy_server_key";
    let misplaced_child = rebuild_node(key, 0, 0, vec![(1_u64, 10_u64), (2_u64, 20_u64)], vec![]);
    let root = Arc::new(HamtNode {
        datamap: 0,
        nodemap: 1,
        leaves: vec![],
        children: vec![NodeRef::Resolved(Arc::clone(&misplaced_child))],
        // Deliberately repeat the child hash. Content is marked already, but
        // the collision shape still needs validation at this new depth.
        structural_hash: misplaced_child.structural_hash,
    });
    let mut resolver = unreachable_resolver();
    let mut marked = BTreeSet::new();

    assert!(matches!(
        crate::hamt::walk_reachable_node_hashes(&root, &mut resolver, &mut |hash| marked
            .insert(hash)),
        Err(HamtTraversalError::CorruptNode(
            "misplaced collision bucket"
        ))
    ));
}

#[test]
fn test_reachability_audit_rechecks_a_shared_subtree_at_a_new_root_depth() {
    let key = b"dummy_server_key";
    // Valid at depth 1 under `outer`, but using the same subtree as a root
    // pulls its collision bucket up one level to the misplaced depth 51.
    let shared = collision_chain(key, HAMT_MAX_DEPTH - 1, &[(1_u64, 10_u64), (2_u64, 20_u64)]);
    let outer = internal_root(key, 0, NodeRef::Resolved(shared.clone()));
    let mut resolver = unreachable_resolver();

    assert!(matches!(
        crate::hamt::node_reachability_audit([outer, shared], [], &mut resolver),
        Err(HamtTraversalError::CorruptNode(
            "misplaced collision bucket"
        ))
    ));
}

#[test]
fn test_collision_bucket_above_routing_limit_is_rejected() {
    let key = b"dummy_server_key";
    let corrupt = misplaced_collision(key);
    assert!(
        corrupt.is_collision(),
        "test fixture has the collision shape"
    );

    let mut resolver = unreachable_resolver();
    assert!(matches!(
        crate::hamt::insert(&corrupt, key, 3_u64, 30_u64, &mut resolver),
        Err(HamtMutateError::CorruptNode(_))
    ));
    assert!(matches!(
        crate::hamt::remove(&corrupt, key, &1_u64, &mut resolver),
        Err(HamtMutateError::CorruptNode(_))
    ));
    assert!(matches!(
        reachable_node_hashes(&corrupt, &mut resolver),
        Err(HamtTraversalError::CorruptNode(
            "misplaced collision bucket"
        ))
    ));
}

#[test]
fn test_visit_entries_rejects_a_misplaced_collision_bucket() {
    let key = b"dummy_server_key";
    let corrupt = misplaced_collision(key);
    let mut resolver = unreachable_resolver();
    let mut visitor = |_k: &u64, _v: &u64| -> Result<(), ()> { Ok(()) };

    assert_eq!(
        corrupt.visit_entries(&mut resolver, &mut visitor),
        Err(HamtVisitError::CorruptNode("misplaced collision bucket"))
    );
}

#[test]
fn test_insert_node_rejects_ordinary_leaf_at_max_depth() {
    // At the routing limit only a terminal collision bucket is legal.
    // `check_node_depth` must reject an ordinary leaf before any slot lookup,
    // rather than treating the exhausted depth as a miss.
    let key = b"dummy_server_key";
    let node = single_leaf_node(1_u64, 10_u64);

    let mut resolver = unreachable_resolver();
    let mut key_hash_fn = |k: &u64| key_path_hash(key, k);
    let mut sink = |_: &Arc<HamtNode<u64, u64>>| {};
    let mut ctx = InsertCtx {
        structural_key: key,
        key_hash: &mut key_hash_fn,
        resolver: &mut resolver,
        sink: &mut sink,
    };

    let result = ctx.insert_node(&node, 2_u64, 20_u64, [0u8; 32], HAMT_MAX_DEPTH);

    assert_eq!(
        result.unwrap_err(),
        HamtMutateError::MaxDepthExceeded {
            depth: HAMT_MAX_DEPTH,
        }
    );
}

/// An ordinary leaf at the routing limit is malformed. Its depth check must
/// report `MaxDepthExceeded` instead of silently returning "key not found", so
/// callers such as `persist_mutation` cannot mistake corruption for absence.
#[test]
fn test_remove_node_with_ctx_rejects_ordinary_leaf_at_max_depth() {
    let key = b"dummy_server_key";
    let node = single_leaf_node(1_u64, 10_u64);

    let mut resolver = unreachable_resolver();
    let mut sink = |_: &Arc<HamtNode<u64, u64>>| {};

    let mut ctx = crate::hamt::RemoveCtx {
        structural_key: key,
        resolver: &mut resolver,
        sink: &mut sink,
    };

    let result = remove_node_with_ctx(&node, &1_u64, &[0u8; 32], HAMT_MAX_DEPTH, &mut ctx);
    assert_eq!(
        result.unwrap_err(),
        HamtMutateError::MaxDepthExceeded {
            depth: HAMT_MAX_DEPTH,
        }
    );
}

/// A child loaded from the last routing level is checked before it is used.
/// An ordinary leaf at `HAMT_MAX_DEPTH` must report `MaxDepthExceeded`
/// instead of being treated as an absent key.
#[test]
fn test_remove_node_with_ctx_rejects_child_at_max_depth() {
    let key = b"dummy_server_key";
    let child = single_leaf_node(2_u64, 20_u64);
    let node = Arc::new(HamtNode::<u64, u64> {
        datamap: 0,
        nodemap: 1,
        leaves: vec![],
        children: vec![NodeRef::Resolved(child)],
        structural_hash: [0; 32],
    });

    let mut resolver = unreachable_resolver();
    let mut sink = |_: &Arc<HamtNode<u64, u64>>| {};

    let depth = HAMT_MAX_DEPTH - 1;
    let mut ctx = crate::hamt::RemoveCtx {
        structural_key: key,
        resolver: &mut resolver,
        sink: &mut sink,
    };
    let result = remove_node_with_ctx(&node, &2_u64, &[0u8; 32], depth, &mut ctx);
    assert_eq!(
        result.unwrap_err(),
        HamtMutateError::MaxDepthExceeded {
            depth: HAMT_MAX_DEPTH,
        }
    );
}

#[test]
fn test_hamt_insert_value_replacement() {
    let key = b"dummy_server_key";
    let root = build_hamt(key, vec![(10_u64, 100_u64)]);

    let mut resolver = unreachable_resolver();

    // Replace value for existing key 10
    let (new_root, old_val) = crate::hamt::insert(&root, key, 10_u64, 200_u64, &mut resolver)
        .expect("insert should succeed");

    assert_eq!(old_val, Some(100_u64));
    assert_eq!(new_root.get(key, &10_u64), Some(&200_u64));
}

#[test]
fn test_hamt_error_display_formatting() {
    use alloc::string::ToString;

    let mutate_err_resolve: HamtMutateError<&str> = HamtMutateError::Resolve("missing node");
    assert_eq!(
        mutate_err_resolve.to_string(),
        "hamt mutation resolver failed: missing node"
    );

    let mutate_err_depth: HamtMutateError<std::io::Error> =
        HamtMutateError::MaxDepthExceeded { depth: 9 };
    assert_eq!(
        mutate_err_depth.to_string(),
        "hamt mutation max depth exceeded at depth 9"
    );
    assert!(std::error::Error::source(&mutate_err_depth).is_none());

    let traversal_resolve: HamtMutateError<&str> =
        HamtTraversalError::Resolve("resolver failed").into();
    assert!(matches!(
        traversal_resolve,
        HamtMutateError::Resolve("resolver failed")
    ));
    let traversal_depth: HamtMutateError<&str> =
        HamtTraversalError::MaxDepthExceeded { depth: 11 }.into();
    assert!(matches!(
        traversal_depth,
        HamtMutateError::MaxDepthExceeded { depth: 11 }
    ));
}

#[test]
fn test_persist_mutations_insert_and_remove() {
    let structural_key = b"persist_mutations_test";
    let root = build_hamt::<u64, u64, _>(structural_key, []);
    let mut resolver = unreachable_resolver();

    let (new_root, displaced, created) = persist_mutations(
        &root,
        structural_key,
        vec![(1_u64, Some(10_u64)), (999_u64, None)],
        &mut resolver,
    )
    .expect("persisting mutations should succeed");

    assert_eq!(displaced, vec![None, None]);
    assert_eq!(new_root.get(structural_key, &1), Some(&10));
    assert_ne!(created.len(), 0);
}

#[test]
fn test_persist_mutations_single_item_matches_single_mutation() {
    let structural_key = b"persist_mutations_single_fast_path";
    let root = build_hamt(structural_key, [(1_u64, 10_u64), (2_u64, 20_u64)]);
    let mut resolver = unreachable_resolver();

    let (batch_root, batch_displaced, batch_created) = persist_mutations(
        &root,
        structural_key,
        vec![(1_u64, Some(11_u64))],
        &mut resolver,
    )
    .expect("single-item batch should succeed");
    let (single_root, single_displaced, single_created) =
        persist_mutation(&root, structural_key, 1_u64, Some(11_u64), &mut resolver)
            .expect("single mutation should succeed");

    assert_eq!(batch_root.structural_hash, single_root.structural_hash);
    assert_eq!(batch_displaced, vec![single_displaced]);
    assert_eq!(batch_created, single_created);
}

fn created_map(
    created: Vec<(StructuralHash, Vec<u8>)>,
) -> std::collections::BTreeMap<StructuralHash, Vec<u8>> {
    let mut map = std::collections::BTreeMap::new();
    for (hash, bytes) in created {
        assert!(
            map.insert(hash, bytes).is_none(),
            "created must not emit the same node twice"
        );
    }
    map
}

#[test]
fn test_persist_mutations_batch_matches_sequential_reference() {
    let structural_key = b"persist_batch_equivalence";
    let base: Vec<(u64, u64)> = (0_u64..200)
        .map(|key| (key, key.wrapping_mul(10)))
        .collect();
    let root = build_hamt(structural_key, base.clone());
    let mutations: Vec<(u64, Option<u64>)> = (100_u64..320)
        .map(|key| (key, Some(key.wrapping_mul(37))))
        .collect();

    let mut batch_resolver = unreachable_resolver();
    let (batch_root, batch_displaced, batch_created) = persist_mutations_batch(
        &root,
        structural_key,
        mutations.clone(),
        &mut batch_resolver,
    )
    .expect("batch merge");
    let mut sequential_resolver = unreachable_resolver();
    let (sequential_root, sequential_displaced, sequential_created) = persist_mutations(
        &root,
        structural_key,
        mutations.clone(),
        &mut sequential_resolver,
    )
    .expect("sequential reference");

    assert_eq!(batch_root.structural_hash, sequential_root.structural_hash);
    for (index, (batch, sequential)) in batch_displaced
        .iter()
        .zip(&sequential_displaced)
        .enumerate()
    {
        assert_eq!(
            batch, sequential,
            "displaced mismatch at {index} for key {}",
            mutations[index].0
        );
    }
    assert_eq!(
        created_map(batch_created),
        created_map(sequential_created),
        "batch created set must match the sequential diff"
    );

    let mut rebuilt = base
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
    for (key, value) in mutations {
        rebuilt.insert(key, value.expect("insert-only fixture"));
    }
    let canonical = build_hamt(structural_key, rebuilt);
    assert_eq!(
        batch_root.structural_hash, canonical.structural_hash,
        "batch root must match a from-scratch build"
    );
}

fn assert_same_structure(left: &HamtNode<u64, u64>, right: &HamtNode<u64, u64>, depth: usize) {
    assert_eq!(left.datamap, right.datamap, "datamap at depth {depth}");
    assert_eq!(left.nodemap, right.nodemap, "nodemap at depth {depth}");
    assert_eq!(left.leaves, right.leaves, "ordered leaves at depth {depth}");
    assert_eq!(
        left.children.len(),
        right.children.len(),
        "child count at depth {depth}"
    );
    for (left_child, right_child) in left.children.iter().zip(&right.children) {
        let (NodeRef::Resolved(left_child), NodeRef::Resolved(right_child)) =
            (left_child, right_child)
        else {
            panic!("structure comparison requires resolved children at depth {depth}");
        };
        assert_same_structure(left_child, right_child, depth.saturating_add(1));
    }
}

#[test]
fn test_persist_mutations_batch_randomized_equivalence() {
    let structural_key = b"persist_batch_randomized";
    for seed in 0_u64..250 {
        let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut next = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state >> 33
        };

        let base_len = usize::try_from(next() % 64).expect("modulo 64 fits in usize");
        let base = (0..base_len)
            .map(|key| {
                let key = u64::try_from(key).expect("base length fits in u64");
                (key, key.wrapping_mul(3))
            })
            .collect::<Vec<_>>();
        let root = build_hamt(structural_key, base.clone());

        // Draw with replacement from a compact key universe, mixing inserts,
        // overwrites, duplicate-key chains, no-ops, and removals (`None`).
        let universe = u64::try_from(base_len)
            .expect("base length fits in u64")
            .saturating_add(24)
            .max(4);
        let count = 1 + usize::try_from(next() % 48).expect("modulo 48 fits in usize");
        let mutations = (0..count)
            .map(|_| {
                let key = next() % universe;
                let op = match next() % 4 {
                    0 => None,
                    1 => Some(key.wrapping_mul(3)),
                    _ => Some(next()),
                };
                (key, op)
            })
            .collect::<Vec<_>>();

        let mut batch_resolver = unreachable_resolver();
        let (batch_root, batch_displaced, batch_created) = persist_mutations_batch(
            &root,
            structural_key,
            mutations.clone(),
            &mut batch_resolver,
        )
        .expect("randomized batch");
        let mut sequential_resolver = unreachable_resolver();
        let (sequential_root, sequential_displaced, sequential_created) = persist_mutations(
            &root,
            structural_key,
            mutations.clone(),
            &mut sequential_resolver,
        )
        .expect("randomized sequential reference");

        assert_eq!(
            batch_root.structural_hash, sequential_root.structural_hash,
            "root mismatch at seed {seed}"
        );
        assert_eq!(batch_displaced, sequential_displaced, "seed {seed}");
        assert_eq!(
            created_map(batch_created.clone()),
            created_map(sequential_created),
            "created mismatch at seed {seed}"
        );

        let mut logical = base
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>();
        for (key, value) in &mutations {
            if let Some(value) = value {
                logical.insert(*key, *value);
            } else {
                logical.remove(key);
            }
        }
        let canonical = build_hamt(structural_key, logical);
        assert_same_structure(&batch_root, &canonical, 0);

        let mut hash_resolver = unreachable_resolver();
        let old_hashes = reachable_node_hashes(&root, &mut hash_resolver)
            .expect("old reachability")
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        let new_hashes = reachable_node_hashes(&batch_root, &mut hash_resolver)
            .expect("new reachability")
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        let expected_new = new_hashes
            .difference(&old_hashes)
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        let mut created_hashes = std::collections::BTreeSet::new();
        for (hash, bytes) in batch_created {
            assert!(
                created_hashes.insert(hash),
                "duplicate created hash at seed {seed}"
            );
            PersistedInternalNode::<u64, u64>::decode_v1_verified(&bytes, structural_key, hash)
                .expect("created payload must verify under its structural hash");
        }
        assert_eq!(
            created_hashes, expected_new,
            "created coverage mismatch at seed {seed}"
        );
    }
}

#[test]
fn test_persist_mutations_batch_keeps_lazy_sibling_during_child_contraction() {
    let key = b"persist_batch_lazy_sibling";
    let root_slot = 5usize;
    let leaf_slot = 3usize;
    let child_slot = 7usize;
    let grandchild_slot_a = 1usize;
    let grandchild_slot_b = 2usize;

    let deleted = find_key_with_path_slots(key, root_slot, leaf_slot);
    let k1 = find_key_with_three_slots(key, root_slot, child_slot, grandchild_slot_a);
    let k2 = find_key_with_three_slots(key, root_slot, child_slot, grandchild_slot_b);

    let grandchild = rebuild_node(
        key,
        (1_u32 << grandchild_slot_a) | (1_u32 << grandchild_slot_b),
        0,
        vec![(k1, 1_u64), (k2, 2_u64)],
        vec![],
    );
    let child = rebuild_node(
        key,
        1_u32 << leaf_slot,
        1_u32 << child_slot,
        vec![(deleted, 9_u64)],
        vec![NodeRef::Lazy(grandchild.structural_hash)],
    );
    let root = internal_root(key, root_slot, NodeRef::Resolved(child));

    let other_slot = (root_slot + 1) % HAMT_BRANCH_FACTOR;
    let other = find_key_with_root_slot(key, other_slot);
    let mutations = vec![(deleted, None), (other, Some(42_u64))];

    // The lazy grandchild is an untouched sibling of the deleted leaf. The
    // fast path must not resolve it just because the child node is rebuilt.
    let mut batch_resolver = unreachable_resolver();
    let batch = persist_mutations_batch(&root, key, mutations.clone(), &mut batch_resolver)
        .expect("lazy sibling batch");
    let mut sequential_resolver = unreachable_resolver();
    let sequential = persist_mutations(&root, key, mutations, &mut sequential_resolver)
        .expect("lazy sibling sequential reference");

    assert_eq!(batch.0.structural_hash, sequential.0.structural_hash);
    assert_eq!(batch.1, sequential.1);
    assert_eq!(created_map(batch.2), created_map(sequential.2));
}

#[test]
fn test_persist_mutations_batch_noop_batch_reuses_root() {
    let structural_key = b"persist_batch_noop";
    let root = build_hamt(structural_key, [(1_u64, 10_u64), (2_u64, 20_u64)]);
    let mutations = vec![(1_u64, Some(10_u64)), (2_u64, Some(20_u64))];
    let mut resolver = unreachable_resolver();
    let (new_root, displaced, created) =
        persist_mutations_batch(&root, structural_key, mutations, &mut resolver)
            .expect("no-op batch");
    assert_eq!(new_root.structural_hash, root.structural_hash);
    assert_eq!(displaced, vec![Some(10), Some(20)]);
    assert!(created.is_empty());
}

#[test]
fn test_persist_mutations_batch_duplicates_and_removals_native() {
    let structural_key = b"persist_batch_duplicates_and_removals";
    let root = build_hamt(
        structural_key,
        [(1_u64, 10_u64), (2_u64, 20_u64), (3_u64, 30_u64)],
    );

    // Insert -> overwrite -> delete -> re-insert on existing and absent keys.
    let duplicate_batch = vec![
        (1_u64, Some(11_u64)),
        (1_u64, None),
        (1_u64, Some(12_u64)),
        (9_u64, Some(90_u64)),
        (9_u64, None),
        (2_u64, None),
    ];
    let mut batch_resolver = unreachable_resolver();
    let batch = persist_mutations_batch(
        &root,
        structural_key,
        duplicate_batch.clone(),
        &mut batch_resolver,
    )
    .expect("duplicate batch merge");
    let mut sequential_resolver = unreachable_resolver();
    let sequential = persist_mutations(
        &root,
        structural_key,
        duplicate_batch,
        &mut sequential_resolver,
    )
    .expect("sequential duplicate reference");
    assert_eq!(batch.0.structural_hash, sequential.0.structural_hash);
    assert_eq!(batch.1, sequential.1);
    assert_eq!(created_map(batch.2), created_map(sequential.2));

    let empty_all = vec![(1_u64, None), (2_u64, None), (3_u64, None), (99_u64, None)];
    let mut batch_resolver = unreachable_resolver();
    let batch = persist_mutations_batch(
        &root,
        structural_key,
        empty_all.clone(),
        &mut batch_resolver,
    )
    .expect("empty-all batch");
    let mut sequential_resolver = unreachable_resolver();
    let sequential = persist_mutations(&root, structural_key, empty_all, &mut sequential_resolver)
        .expect("empty-all sequential reference");
    assert_eq!(batch.0.structural_hash, sequential.0.structural_hash);
    assert_eq!(batch.1, sequential.1);
    assert_eq!(created_map(batch.2), created_map(sequential.2));

    let removal_batch = vec![(1_u64, None), (4_u64, Some(40_u64))];
    let mut batch_resolver = unreachable_resolver();
    let batch = persist_mutations_batch(
        &root,
        structural_key,
        removal_batch.clone(),
        &mut batch_resolver,
    )
    .expect("removal batch");
    let mut sequential_resolver = unreachable_resolver();
    let sequential = persist_mutations(
        &root,
        structural_key,
        removal_batch,
        &mut sequential_resolver,
    )
    .expect("sequential removal reference");
    assert_eq!(batch.0.structural_hash, sequential.0.structural_hash);
    assert_eq!(batch.1, sequential.1);
    assert_eq!(created_map(batch.2), created_map(sequential.2));
}

#[test]
fn test_persist_mutations_batch_handles_partial_collision_path() {
    let key = COLLISION_FIXTURE_KEY;
    let (first, second) = COLLISION_FIXTURE_PAIR;
    let root = build_hamt(key, [(first, 10_u64), (second, 20_u64)]);
    let mutations = vec![
        (first, Some(11_u64)),
        (second, Some(21_u64)),
        (3_u64, Some(30_u64)),
    ];

    let mut batch_resolver = unreachable_resolver();
    let batch = persist_mutations_batch(&root, key, mutations.clone(), &mut batch_resolver)
        .expect("collision-path batch");
    let mut sequential_resolver = unreachable_resolver();
    let sequential = persist_mutations(&root, key, mutations, &mut sequential_resolver)
        .expect("sequential collision reference");

    assert_eq!(batch.0.structural_hash, sequential.0.structural_hash);
    assert_eq!(batch.1, sequential.1);
    assert_eq!(created_map(batch.2), created_map(sequential.2));
}

#[test]
fn test_persist_mutations_batch_resolves_lazy_child() {
    let key = b"dummy_server_key";
    let query = find_key_with_path_slots(key, 3, 7);
    let sibling = find_key_with_path_slots(key, 3, 8);
    let LazyLeafChild { root, child } = lazy_leaf_child(
        key,
        3,
        (1_u32 << 7) | (1_u32 << 8),
        vec![(query, 42_u64), (sibling, 43_u64)],
    );
    let new_key = find_key_with_path_slots(key, 2, 1);
    let mutations = vec![(query, Some(99_u64)), (new_key, Some(7_u64))];

    let calls = core::cell::Cell::new(0);
    let mut resolver = single_child_resolver(&child, &calls);
    let batch =
        persist_mutations_batch(&root, key, mutations.clone(), &mut resolver).expect("lazy batch");
    assert!(calls.get() >= 1, "lazy child must be resolved");

    let mut reference_resolver = single_child_resolver(&child, &calls);
    let sequential = persist_mutations(&root, key, mutations, &mut reference_resolver)
        .expect("lazy sequential reference");
    assert_eq!(batch.0.structural_hash, sequential.0.structural_hash);
    assert_eq!(batch.1, sequential.1);
    assert_eq!(created_map(batch.2), created_map(sequential.2));
}

#[test]
fn test_persist_mutations_noop_and_remove_existing() {
    let structural_key = b"persist_mutations_noop";
    let root = build_hamt(structural_key, [(1_u64, 10_u64), (2_u64, 20_u64)]);
    let mut resolver = unreachable_resolver();

    let (same_root, displaced, created) = persist_mutations(
        &root,
        structural_key,
        Vec::<(u64, Option<u64>)>::new(),
        &mut resolver,
    )
    .expect("empty mutation batch should succeed");
    assert_eq!(same_root.structural_hash, root.structural_hash);
    assert_eq!(displaced.len(), 0);
    assert_eq!(created.len(), 0);

    let (removed_root, displaced, created) =
        persist_mutations(&root, structural_key, vec![(1_u64, None)], &mut resolver)
            .expect("remove mutation should succeed");
    assert_eq!(displaced, vec![Some(10)]);
    assert_eq!(removed_root.get(structural_key, &1), None);
    assert_eq!(removed_root.get(structural_key, &2), Some(&20));
    assert_ne!(created.len(), 0);

    let (single_removed_root, displaced, created) =
        persist_mutation(&root, structural_key, 1_u64, None, &mut resolver)
            .expect("single remove mutation should succeed");
    assert_eq!(displaced, Some(10));
    assert_eq!(single_removed_root.get(structural_key, &2), Some(&20));
    assert_ne!(created.len(), 0);
}

#[test]
fn test_persist_mutations_emits_resolved_child_nodes() {
    let structural_key = b"persist_mutations_child";
    let first = 0_u64;
    let first_slot = bucket_index(&leaf_hash_for_key(structural_key, first), 0);
    let second = (1_u64..1_000_000)
        .find(|candidate| {
            *candidate != first
                && bucket_index(&leaf_hash_for_key(structural_key, *candidate), 0) == first_slot
        })
        .expect("find colliding key");
    let root = build_hamt(structural_key, [(first, 10_u64), (second, 20_u64)]);
    assert!(
        !root.children.is_empty(),
        "collision should create a child node"
    );

    let third = (second + 1..1_000_000)
        .find(|candidate| {
            bucket_index(&leaf_hash_for_key(structural_key, *candidate), 0) == first_slot
        })
        .expect("find another colliding key");
    let mut resolver = unreachable_resolver();
    let (new_root, _, created) = persist_mutations(
        &root,
        structural_key,
        vec![(third, Some(30_u64))],
        &mut resolver,
    )
    .expect("persisting child mutation should succeed");

    assert_eq!(new_root.get(structural_key, &third), Some(&30));
    assert!(
        created.len() >= 2,
        "root and changed child should be emitted"
    );
}

fn find_key_with_slot_at_depth(key: &[u8], depth: usize, slot: usize) -> u64 {
    for candidate in 0_u64..1_000_000 {
        let hash = leaf_hash_for_key(key, candidate);
        if bucket_index(&hash, depth) == slot {
            return candidate;
        }
    }
    panic!("no key found for requested depth/slot");
}

fn find_different_key_with_slot_at_depth(
    key: &[u8],
    depth: usize,
    slot: usize,
    excluded: u64,
) -> u64 {
    for candidate in 0_u64..1_000_000 {
        if candidate == excluded {
            continue;
        }
        let hash = leaf_hash_for_key(key, candidate);
        if bucket_index(&hash, depth) == slot {
            return candidate;
        }
    }
    panic!("no alternate key found for requested depth/slot");
}

/// White-box test of `insert_node` at the last routing level: two keys that
/// still share a slot at `HAMT_MAX_DEPTH - 1` cannot be split any further, so
/// they must land in a terminal collision bucket. Real trees never reach this
/// depth through ordinary hashing, so this constructs the node directly rather
/// than building up to it through `insert`.
#[test]
fn test_insert_node_builds_collision_bucket_at_max_depth_boundary() {
    let key = b"dummy_server_key";
    let depth = HAMT_MAX_DEPTH - 1;
    // At depth = HAMT_MAX_DEPTH - 1 (depth 51 for a 256-bit hash with 5-bit levels),
    // one bit remains in the hash, so slot 1 is a valid, reachable slot index (< 2).
    let slot = 1_usize;
    let existing = find_key_with_slot_at_depth(key, depth, slot);
    let new_key = find_different_key_with_slot_at_depth(key, depth, slot, existing);

    let node = rebuild_node(key, 1_u32 << slot, 0, vec![(existing, 1_u64)], vec![]);
    // Inject the same full routing hash for both keys: a terminal split must
    // create a bucket whose leaves all share that route, not merely agree on
    // the final routing bit.
    let shared_path_hash = leaf_hash_for_key(key, existing);
    let new_path_hash = shared_path_hash;
    let mut resolver = unreachable_resolver();
    let mut route = |_: &u64| shared_path_hash;
    let mut sink = |_: &NodePtr<u64, u64>| {};

    let result = insert_via_ctx(
        &node,
        key,
        new_key,
        2_u64,
        new_path_hash,
        depth,
        &mut route,
        &mut resolver,
        &mut sink,
    );

    let (new_node, old_value) = result.expect("terminal split must produce a collision node");
    assert_eq!(old_value, None);
    assert_eq!(new_node.datamap, 0);
    assert_eq!(new_node.nodemap, 1_u32 << slot);
    let NodeRef::Resolved(child) = &new_node.children[0] else {
        panic!("builder must materialize the collision child");
    };
    assert!(child.is_collision());
    assert_eq!(child.leaves.len(), 2);
    assert_eq!(
        child.get_by_path_hash_inner(&existing, &shared_path_hash, HAMT_MAX_DEPTH),
        Some(&1)
    );
    assert_eq!(
        child.get_by_path_hash_inner(&new_key, &shared_path_hash, HAMT_MAX_DEPTH),
        Some(&2)
    );
}

/// A leaf legitimately placed at `HAMT_MAX_DEPTH - 1` (a singleton bucket,
/// which `build_node` permits) must still be updatable in place: matching
/// the existing key is a value replacement, not a split, so it must not hit
/// the max-depth collision guard.
#[test]
fn test_insert_node_updates_existing_leaf_at_max_depth_boundary() {
    let key = b"dummy_server_key";
    let depth = HAMT_MAX_DEPTH - 1;
    let residual_bits =
        (core::mem::size_of::<StructuralHash>() * 8).saturating_sub(depth * HAMT_BRANCH_BITS);
    let slot = 1_usize << residual_bits.saturating_sub(1);
    let existing = find_key_with_slot_at_depth(key, depth, slot);

    let node = rebuild_node(key, 1_u32 << slot, 0, vec![(existing, 1_u64)], vec![]);
    let existing_path_hash = leaf_hash_for_key(key, existing);
    let mut resolver = unreachable_resolver();

    let (new_node, old_value) = insert_node(
        &node,
        key,
        existing,
        2_u64,
        &existing_path_hash,
        depth,
        &mut resolver,
    )
    .expect("updating an existing max-depth leaf must succeed");

    assert_eq!(old_value, Some(1_u64));
    assert_eq!(new_node.leaves, vec![(existing, 2_u64)]);
}

#[test]
fn test_hamt_remove_empties_root() {
    let key = b"dummy_server_key";
    let only = find_key_with_root_slot(key, 4);
    let root = build_hamt(key, vec![(only, 42_u64)]);

    let mut resolver = unreachable_resolver();
    let (new_root, displaced) =
        crate::hamt::remove(&root, key, &only, &mut resolver).expect("remove should work");

    assert_eq!(displaced, Some(42_u64));
    assert_eq!(new_root.datamap, 0);
    assert_eq!(new_root.nodemap, 0);
    assert_eq!(new_root.leaves.len(), 0);
    assert!(new_root.children.is_empty());
}

/// A `NodeRef::Resolved` child holding exactly one leaf can't arise from
/// `build_hamt` (single-entry buckets are always inlined as leaves), but
/// `HamtNode`'s fields are public, so a caller assembling a tree from
/// persisted/foreign data could still hand `remove` one. When removing that
/// child's only entry empties it out, the parent must drop the child slot
/// entirely — exercising `remove_node`'s nodemap-branch `RemoveOutcome::Empty`
/// cascade — while any of the parent's own unrelated leaves survive intact.
#[test]
fn test_hamt_remove_drops_child_that_becomes_fully_empty() {
    let key = b"dummy_server_key";
    let leaf_b = find_key_with_root_slot(key, 1);
    let leaf_d = find_different_key_with_root_slot(key, 2, leaf_b);
    let child_key = find_key_with_path_slots(key, 3, 7);

    let child = rebuild_node(key, 1_u32 << 7, 0, vec![(child_key, 30_u64)], vec![]);
    let root_leaves = vec![(leaf_b, 10_u64), (leaf_d, 20_u64)];
    let root_children = vec![NodeRef::Resolved(child)];
    let root = rebuild_node(
        key,
        (1_u32 << 1) | (1_u32 << 2),
        1_u32 << 3,
        root_leaves,
        root_children,
    );

    let mut resolver = unreachable_resolver();
    let (new_root, displaced) =
        crate::hamt::remove(&root, key, &child_key, &mut resolver).expect("remove should work");

    assert_eq!(displaced, Some(30_u64));
    assert_eq!(new_root.nodemap, 0);
    assert!(new_root.children.is_empty());
    assert_eq!(new_root.get(key, &leaf_b), Some(&10_u64));
    assert_eq!(new_root.get(key, &leaf_d), Some(&20_u64));
    assert_eq!(new_root.get(key, &child_key), None);
}

fn find_key_with_three_slots(
    key: &[u8],
    root_slot: usize,
    child_slot: usize,
    grandchild_slot: usize,
) -> u64 {
    for candidate in 0_u64..1_000_000 {
        let hash = leaf_hash_for_key(key, candidate);
        if bucket_index(&hash, 0) == root_slot
            && bucket_index(&hash, 1) == child_slot
            && bucket_index(&hash, 2) == grandchild_slot
        {
            return candidate;
        }
    }
    panic!("no key found for requested three-level path slots");
}

fn find_key_with_path_slots(key: &[u8], root_slot: usize, child_slot: usize) -> u64 {
    for candidate in 0_u64..1_000_000 {
        let hash = leaf_hash_for_key(key, candidate);
        if bucket_index(&hash, 0) == root_slot && bucket_index(&hash, 1) == child_slot {
            return candidate;
        }
    }
    panic!("no key found for requested path slots");
}

fn leaf_hash_for_key(key: &[u8], value: u64) -> StructuralHash {
    key_path_hash(key, &value)
}

fn find_key_with_root_slot(key: &[u8], root_slot: usize) -> u64 {
    for candidate in 0_u64..1_000_000 {
        let hash = leaf_hash_for_key(key, candidate);
        if bucket_index(&hash, 0) == root_slot {
            return candidate;
        }
    }
    panic!("no key found for requested root slot");
}

fn find_different_key_with_root_slot(key: &[u8], root_slot: usize, excluded: u64) -> u64 {
    for candidate in 0_u64..1_000_000 {
        if candidate == excluded {
            continue;
        }
        let hash = leaf_hash_for_key(key, candidate);
        if bucket_index(&hash, 0) == root_slot {
            return candidate;
        }
    }
    panic!("no alternate key found for requested root slot");
}

#[test]
fn test_build_hamt_creates_terminal_collision() {
    let key = b"dummy_server_key";
    let root =
        crate::hamt::build_hamt_with_routing(key, vec![(1_u8, 10_u8), (2_u8, 20_u8)], |_| {
            [0u8; 32]
        });

    let node = collision_node(&root);
    assert_eq!(node.leaves.len(), 2);
}

#[test]
fn test_build_hamt_uses_final_partial_hash_chunk() {
    let key = b"dummy_server_key";
    let root =
        crate::hamt::build_hamt_with_routing(key, vec![(1_u8, 10_u8), (2_u8, 20_u8)], |entry| {
            match entry {
                1 => {
                    let mut hash = [0_u8; 32];
                    hash[15] = 0b0010_0000;
                    hash
                }
                2 => {
                    let mut hash = [0_u8; 32];
                    hash[15] = 0b0100_0000;
                    hash
                }
                _ => unreachable!("unexpected test key"),
            }
        });

    let mut node = &root;
    while let [child] = node.children.as_slice() {
        match child {
            NodeRef::Resolved(next) => node = next,
            NodeRef::Lazy(_) => panic!("builder should materialize resolved children"),
        }
    }

    assert_eq!(node.leaves.len(), 2);
    assert_eq!(node.children.len(), 0);
    assert_eq!(node.datamap.count_ones(), 2);
    assert_eq!(node.nodemap, 0);
}

#[test]
fn test_diff_hamt_nodes_shortcut() {
    let RootPair { root_a, root_b } = diff_pair_roots();

    let mut resolver = unreachable_resolver();

    let (added, removed) =
        crate::hamt::diff_hamt_nodes(&root_a, &root_b, &mut resolver).expect("diff should succeed");

    assert_eq!(added, vec![(2, 250)]);
    assert_eq!(removed, vec![(2, 200)]);

    // Identical structural hash fast-path
    let (added_same, removed_same) =
        crate::hamt::diff_hamt_nodes(&root_a, &root_a, &mut resolver).expect("diff should succeed");
    assert_eq!(added_same.len(), 0);
    assert_eq!(removed_same.len(), 0);
}

#[test]
fn test_diff_node_hashes_root_only_change() {
    let RootPair { root_a, root_b } = diff_pair_roots();

    let mut resolver = unreachable_resolver();

    let delta = crate::hamt::diff_node_hashes(&root_a, &root_b, &mut resolver)
        .expect("diff should succeed");

    // Both roots are single, leaf-only nodes: the whole "spine" is just the
    // root itself changing shape.
    assert_eq!(delta.superseded_node_hashes, vec![root_a.structural_hash]);
    assert_eq!(delta.new_node_hashes, vec![root_b.structural_hash]);

    // Identical roots: nothing superseded, nothing new.
    let delta_same = crate::hamt::diff_node_hashes(&root_a, &root_a, &mut resolver)
        .expect("diff should succeed");
    assert_eq!(delta_same.superseded_node_hashes.len(), 0);
    assert_eq!(delta_same.new_node_hashes.len(), 0);
}

#[test]
fn test_diff_node_hashes_tracks_insert_and_remove_spine() {
    let key = b"dummy_server_key";
    let root_a = entries_64_root();

    let mut resolver = unreachable_resolver();

    // Insert a new key: the new root and every node along the path to the
    // new leaf get a new structural hash; the old nodes on that path are
    // superseded.
    let (root_b, displaced) =
        insert(&root_a, key, 1000_u64, 9999_u64, &mut resolver).expect("insert should succeed");
    assert_eq!(displaced, None);
    assert_ne!(root_a.structural_hash, root_b.structural_hash);

    let delta = crate::hamt::diff_node_hashes(&root_a, &root_b, &mut resolver)
        .expect("diff should succeed");

    // The root itself always changed (it commits to every hash below it).
    assert!(delta
        .superseded_node_hashes
        .contains(&root_a.structural_hash));
    assert!(delta.new_node_hashes.contains(&root_b.structural_hash));
    assert_ne!(delta.superseded_node_hashes.len(), 0);
    assert_ne!(delta.new_node_hashes.len(), 0);

    assert_diff_is_gc_safe(
        &root_a,
        &root_b,
        &delta.superseded_node_hashes,
        &delta.new_node_hashes,
        &mut resolver,
    );

    // Removing the same key should walk (roughly) the same spine back down,
    // superseding root_b's path nodes and reintroducing root_a's.
    let (root_c, removed_value) =
        remove(&root_b, key, &1000_u64, &mut resolver).expect("remove should succeed");
    assert_eq!(removed_value, Some(9999_u64));
    assert_eq!(root_c.structural_hash, root_a.structural_hash);

    let delta_rm = crate::hamt::diff_node_hashes(&root_b, &root_c, &mut resolver)
        .expect("diff should succeed");
    assert!(delta_rm
        .superseded_node_hashes
        .contains(&root_b.structural_hash));
    assert!(delta_rm.new_node_hashes.contains(&root_c.structural_hash));

    assert_diff_is_gc_safe(
        &root_b,
        &root_c,
        &delta_rm.superseded_node_hashes,
        &delta_rm.new_node_hashes,
        &mut resolver,
    );
}

/// Checks the safety properties a refcount-based GC scheme actually depends
/// on for a diff between adjacent roots `root_a` -> `root_b`:
///
/// - `new` only contains hashes genuinely reachable from `root_b`.
/// - `superseded` only contains hashes genuinely reachable from `root_a`.
/// - No hash in `superseded` is still reachable from `root_b` — deleting it
///   once `root_a` retires must never remove something `root_b` still uses.
/// - Every hash newly reachable from `root_b` (i.e. not reachable from
///   `root_a`) is accounted for in `new` — otherwise a store incrementing
///   only from `new` would silently under-count and eventually GC a live
///   node.
fn assert_diff_is_gc_safe<F>(
    root_a: &Arc<HamtNode<u64, u64>>,
    root_b: &Arc<HamtNode<u64, u64>>,
    superseded: &[StructuralHash],
    new: &[StructuralHash],
    resolver: &mut F,
) where
    F: FnMut(&StructuralHash) -> Result<Arc<HamtNode<u64, u64>>, ()>,
{
    use std::collections::BTreeSet;

    let reachable_a: BTreeSet<_> = crate::hamt::reachable_node_hashes(root_a, resolver)
        .expect("reachability walk over root_a should succeed")
        .into_iter()
        .collect();
    let reachable_b: BTreeSet<_> = crate::hamt::reachable_node_hashes(root_b, resolver)
        .expect("reachability walk over root_b should succeed")
        .into_iter()
        .collect();

    for hash in new {
        assert!(
            reachable_b.contains(hash),
            "new_node_hashes contained a hash not reachable from the new root"
        );
    }
    for hash in superseded {
        assert!(
            reachable_a.contains(hash),
            "superseded_node_hashes contained a hash not reachable from the old root"
        );
        assert!(
            !reachable_b.contains(hash),
            "superseded_node_hashes contained a hash still reachable from the new root \
             — deleting it on retirement of the old root would corrupt live data"
        );
    }

    let new_set: BTreeSet<_> = new.iter().copied().collect();
    for hash in reachable_b.difference(&reachable_a) {
        assert!(
            new_set.contains(hash),
            "a hash newly reachable from the new root was not reported in new_node_hashes \
             — a refcount store would under-count and could GC it later"
        );
    }
}

#[test]
fn test_diff_node_hashes_structural_hash_fast_path_without_ptr_eq() {
    let key = b"dummy_server_key";
    let entries: Vec<(u64, u64)> = (0_u64..64).map(|i| (i, i.wrapping_mul(10))).collect();

    // Two independently-built trees from identical entries: same content and
    // therefore the same structural_hash, but distinct `Arc` allocations, so
    // `Arc::ptr_eq` is false and only the structural-hash comparison can
    // short-circuit the recursion.
    let root_a = build_hamt(key, entries.clone());
    let root_b = build_hamt(key, entries);
    assert!(!Arc::ptr_eq(&root_a, &root_b));
    assert_eq!(root_a.structural_hash, root_b.structural_hash);

    let mut resolver = unreachable_resolver();

    let delta = crate::hamt::diff_node_hashes(&root_a, &root_b, &mut resolver)
        .expect("diff should succeed");
    assert_eq!(delta.superseded_node_hashes.len(), 0);
    assert_eq!(delta.new_node_hashes.len(), 0);
}

#[test]
fn test_diff_node_hashes_resolves_lazy_children() {
    let key = b"dummy_server_key";

    // A leaf-bearing subtree that will be referenced only lazily by both
    // roots, so any code path that forgets to resolve `NodeRef::Lazy` will
    // either panic (via the resolver below) or silently drop its hash.
    let shared_leaf = rebuild_node(key, 1, 0, vec![(1_u64, 100_u64)], vec![]);
    // A second subtree, unique to root_a, that will be resolved via the
    // `(true, false)` "whole subtree only on one side" arm.
    let removed_leaf = rebuild_node(key, 1, 0, vec![(2_u64, 200_u64)], vec![]);
    // A third subtree, unique to root_b, resolved via the `(false, true)` arm.
    let added_leaf = rebuild_node(key, 1, 0, vec![(3_u64, 300_u64)], vec![]);

    let shared_lazy = NodeRef::<u64, u64>::Lazy(shared_leaf.structural_hash);
    let removed_lazy = NodeRef::<u64, u64>::Lazy(removed_leaf.structural_hash);
    let added_lazy = NodeRef::<u64, u64>::Lazy(added_leaf.structural_hash);

    let root_a = rebuild_node(
        key,
        0,
        0b11,
        vec![],
        vec![shared_lazy.clone(), removed_lazy.clone()],
    );
    let root_b = rebuild_node(
        key,
        0,
        0b101,
        vec![],
        vec![shared_lazy.clone(), added_lazy.clone()],
    );

    let mut resolved: Vec<StructuralHash> = Vec::new();
    let mut resolver = |hash: &StructuralHash| -> Result<Arc<HamtNode<u64, u64>>, ()> {
        resolved.push(*hash);
        if *hash == shared_leaf.structural_hash {
            Ok(shared_leaf.clone())
        } else if *hash == removed_leaf.structural_hash {
            Ok(removed_leaf.clone())
        } else if *hash == added_leaf.structural_hash {
            Ok(added_leaf.clone())
        } else {
            panic!("unexpected lazy resolution: {hash:?}")
        }
    };

    let delta = crate::hamt::diff_node_hashes(&root_a, &root_b, &mut resolver)
        .expect("diff should succeed");
    let superseded = &delta.superseded_node_hashes;
    let new = &delta.new_node_hashes;

    // The shared lazy child must never be resolved: its structural hash is
    // identical on both sides, so the fast path should skip it entirely.
    assert!(!resolved.contains(&shared_leaf.structural_hash));
    assert!(!superseded.contains(&shared_leaf.structural_hash));
    assert!(!new.contains(&shared_leaf.structural_hash));

    // A lazy-only subtree unique to root_a must land in `superseded`, not `new`.
    assert!(superseded.contains(&removed_leaf.structural_hash));
    assert!(!new.contains(&removed_leaf.structural_hash));

    // A lazy-only subtree unique to root_b must land in `new`, not `superseded`.
    assert!(new.contains(&added_leaf.structural_hash));
    assert!(!superseded.contains(&added_leaf.structural_hash));

    assert!(superseded.contains(&root_a.structural_hash));
    assert!(new.contains(&root_b.structural_hash));
}

#[test]
fn test_reachable_node_hashes_resolves_lazy_children() {
    let LazyLeafChild {
        root, child: leaf, ..
    } = lazy_leaf_root_1();

    let mut resolve_called = false;
    let mut resolver = |hash: &StructuralHash| -> Result<Arc<HamtNode<u64, u64>>, ()> {
        assert_eq!(*hash, leaf.structural_hash);
        resolve_called = true;
        Ok(leaf.clone())
    };

    let hashes = crate::hamt::reachable_node_hashes(&root, &mut resolver)
        .expect("walk should resolve the lazy child");

    assert!(resolve_called);
    assert!(hashes.contains(&root.structural_hash));
    assert!(hashes.contains(&leaf.structural_hash));
    assert_eq!(hashes.len(), 2);
}

#[test]
fn test_diff_node_hashes_propagates_resolver_error() {
    let key = b"dummy_server_key";
    let leaf = rebuild_node(key, 1, 0, vec![(1_u64, 100_u64)], vec![]);
    let other_leaf = rebuild_node(key, 1, 0, vec![(2_u64, 200_u64)], vec![]);
    let child_lazy = NodeRef::<u64, u64>::Lazy(leaf.structural_hash);
    let root_a = internal_root(key, 0, child_lazy);
    let root_b = Arc::new(HamtNode {
        datamap: 1,
        nodemap: 0,
        leaves: vec![(2_u64, 200_u64)],
        children: vec![],
        structural_hash: other_leaf.structural_hash,
    });

    let mut resolver = |_hash: &StructuralHash| -> Result<Arc<HamtNode<u64, u64>>, &'static str> {
        Err("resolve failed")
    };

    let err = crate::hamt::diff_node_hashes(&root_a, &root_b, &mut resolver)
        .expect_err("resolver failure should propagate");
    assert_eq!(
        err,
        crate::hamt::HamtTraversalError::Resolve("resolve failed")
    );
}

#[test]
fn test_walk_reachable_node_hashes_shares_subtrees_across_roots() {
    use std::collections::BTreeSet;

    let key = b"dummy_server_key";
    // Two independently built trees from identical entries: distinct `Arc`
    // allocations, identical content, and therefore identical node hashes at
    // every level. Walking the second one must mark nothing new.
    let entries_a: Vec<(u64, u64)> = (0_u64..64).map(|i| (i, i.wrapping_mul(10))).collect();
    let entries_b: Vec<(u64, u64)> = (0_u64..64).map(|i| (i, i.wrapping_mul(10))).collect();
    let root_a = build_hamt(key, entries_a);
    let root_b = build_hamt(key, entries_b);
    assert!(!Arc::ptr_eq(&root_a, &root_b));
    assert_eq!(
        root_a.structural_hash, root_b.structural_hash,
        "identical entries must build identical trees, just as different allocations"
    );

    let mut resolve_calls: usize = 0;
    let mut resolver = |_hash: &StructuralHash| -> Result<Arc<HamtNode<u64, u64>>, ()> {
        resolve_calls = resolve_calls.saturating_add(1);
        unreachable!("no lazy children in either tree")
    };

    let mut seen: BTreeSet<StructuralHash> = BTreeSet::new();

    walk_into_seen(
        &root_a,
        &mut resolver,
        &mut seen,
        "walk over root_a should succeed",
    );
    let total_after_a = seen.len();
    assert!(total_after_a > 1, "a 64-entry tree has more than one node");

    // Walking root_b, which is structurally identical to root_a, must mark
    // nothing new: every node hash it would visit was already recorded by
    // the walk over root_a, and the walk must never call `resolver` (no
    // lazy children exist, but more importantly, it must never even
    // *attempt* to recurse into an already-marked subtree).
    walk_into_seen(
        &root_b,
        &mut resolver,
        &mut seen,
        "walk over root_b should succeed",
    );
    assert_eq!(
        seen.len(),
        total_after_a,
        "walking a structurally-identical second root must not grow the seen set"
    );
    assert_eq!(
        resolve_calls, 0,
        "neither tree has lazy children to resolve"
    );
}

#[test]
fn test_walk_reachable_node_hashes_skips_shared_lazy_child_without_resolving() {
    use std::collections::BTreeSet;

    let key = b"dummy_server_key";

    // A lazy subtree shared by both roots. If the walk ever resolves an
    // already-marked child (instead of checking `mark` on the child's hash
    // first), this resolver call is where that shows up.
    let shared_leaf = rebuild_node(key, 1, 0, vec![(1_u64, 100_u64)], vec![]);
    let unique_leaf_a = rebuild_node(key, 1, 0, vec![(2_u64, 200_u64)], vec![]);
    let unique_leaf_b = rebuild_node(key, 1, 0, vec![(3_u64, 300_u64)], vec![]);

    let shared_lazy = NodeRef::<u64, u64>::Lazy(shared_leaf.structural_hash);
    let unique_a_lazy = NodeRef::<u64, u64>::Lazy(unique_leaf_a.structural_hash);
    let unique_b_lazy = NodeRef::<u64, u64>::Lazy(unique_leaf_b.structural_hash);

    // Two roots with genuinely different structural hashes (different
    // second child), each sharing the same first child subtree.
    let root_a = rebuild_node(
        key,
        0,
        0b11,
        vec![],
        vec![shared_lazy.clone(), unique_a_lazy.clone()],
    );
    let root_b = rebuild_node(
        key,
        0,
        0b11,
        vec![],
        vec![shared_lazy.clone(), unique_b_lazy.clone()],
    );
    assert_ne!(
        root_a.structural_hash, root_b.structural_hash,
        "roots must genuinely differ so root-level mark() can't short-circuit the whole walk"
    );

    let shared_resolve_count = core::cell::Cell::new(0_usize);
    let mut resolver = shared_leaf_resolver(
        shared_leaf.clone(),
        unique_leaf_a.clone(),
        Some(unique_leaf_b.clone()),
        &shared_resolve_count,
    );

    let mut seen: BTreeSet<StructuralHash> = BTreeSet::new();
    walk_into_seen(
        &root_a,
        &mut resolver,
        &mut seen,
        "walk over root_a should succeed",
    );
    walk_into_seen(
        &root_b,
        &mut resolver,
        &mut seen,
        "walk over root_b should succeed",
    );

    // A shared content mark at the same previously checked placement skips
    // resolution, preserving the GC-safe behavior of separate walk calls.
    assert_eq!(shared_resolve_count.get(), 1);
    assert!(seen.contains(&root_a.structural_hash));
    assert!(seen.contains(&root_b.structural_hash));
    assert!(seen.contains(&shared_leaf.structural_hash));
    assert!(seen.contains(&unique_leaf_a.structural_hash));
    assert!(seen.contains(&unique_leaf_b.structural_hash));
    assert_eq!(seen.len(), 5);
}

#[test]
fn test_walk_reachable_node_hashes_root_already_seen_short_circuits() {
    let root = entries_64_root();

    let mut resolver = unreachable_resolver();
    let mut mark = |_hash: StructuralHash| false;

    crate::hamt::walk_reachable_node_hashes(&root, &mut resolver, &mut mark)
        .expect("walk should succeed even though nothing gets visited");
}

#[test]
fn test_walk_reachable_node_hashes_propagates_resolver_error() {
    let LazyLeafChild { root, .. } = lazy_leaf_root_1();

    let mut resolver = |_hash: &StructuralHash| -> Result<Arc<HamtNode<u64, u64>>, &'static str> {
        Err("resolve failed")
    };
    let mut mark = |_hash: StructuralHash| true;

    let err = crate::hamt::walk_reachable_node_hashes(&root, &mut resolver, &mut mark)
        .expect_err("resolver failure should propagate");
    assert_eq!(
        err,
        crate::hamt::HamtTraversalError::Resolve("resolve failed")
    );
}

/// Builds an internal-node chain `depth` levels deep, tagged with `tag` so
/// two chains built with different tags never share a `structural_hash` at
/// any level (needed to keep [`diff_node_hashes`](crate::hamt::diff_node_hashes)
/// from short-circuiting before it ever recurses deep enough to hit a depth
/// guard). The hashes here are synthetic, not computed via
/// `compute_structural_hash` — this fixture exists purely to exercise
/// recursion depth, not routing correctness.
fn build_deep_chain(depth: usize, tag: u8) -> Arc<HamtNode<u64, u64>> {
    let mut node = Arc::new(HamtNode {
        datamap: 1,
        nodemap: 0,
        leaves: vec![(0_u64, u64::from(tag))],
        children: vec![],
        structural_hash: [tag; 32],
    });
    for i in 0..depth {
        let mut hash = [tag; 32];
        hash[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        node = Arc::new(HamtNode {
            datamap: 0,
            nodemap: 1,
            leaves: vec![],
            children: vec![NodeRef::Resolved(node)],
            structural_hash: hash,
        });
    }
    node
}

#[test]
fn test_reachable_node_hashes_rejects_excessive_depth() {
    let root = build_deep_chain(HAMT_MAX_DEPTH.saturating_add(3), 0xAA);

    let mut resolver = unreachable_resolver();

    let err = crate::hamt::reachable_node_hashes(&root, &mut resolver)
        .expect_err("a chain deeper than HAMT_MAX_DEPTH must be rejected, not stack-overflow");
    assert_max_depth_exceeded(&err);
}

#[test]
fn test_walk_reachable_node_hashes_rejects_excessive_depth() {
    let root = build_deep_chain(HAMT_MAX_DEPTH.saturating_add(3), 0xAA);

    let mut resolver = unreachable_resolver();
    let mut mark = |_hash: StructuralHash| true;

    let err = crate::hamt::walk_reachable_node_hashes(&root, &mut resolver, &mut mark)
        .expect_err("a chain deeper than HAMT_MAX_DEPTH must be rejected, not stack-overflow");
    assert_max_depth_exceeded(&err);
}

#[test]
fn test_diff_node_hashes_rejects_excessive_depth() {
    // Two chains that differ (via distinct tags) at every level, so the
    // diff can never short-circuit on a matching structural_hash before it
    // recurses past HAMT_MAX_DEPTH.
    let RootPair { root_a, root_b } = deep_diff_roots();

    let mut resolver = unreachable_resolver();

    let err = crate::hamt::diff_node_hashes(&root_a, &root_b, &mut resolver)
        .expect_err("a chain deeper than HAMT_MAX_DEPTH must be rejected, not stack-overflow");
    assert_max_depth_exceeded(&err);
}

#[test]
fn test_diff_hamt_nodes_rejects_excessive_depth() {
    // Two chains that differ (via distinct tags) at every level, so the
    // diff can never short-circuit on a matching structural_hash before it
    // recurses past HAMT_MAX_DEPTH.
    let RootPair { root_a, root_b } = deep_diff_roots();

    let mut resolver = unreachable_resolver();

    let err = crate::hamt::diff_hamt_nodes(&root_a, &root_b, &mut resolver)
        .expect_err("a chain deeper than HAMT_MAX_DEPTH must be rejected, not stack-overflow");
    assert_max_depth_exceeded(&err);
}

#[test]
fn test_diff_hamt_nodes_rejects_excessive_depth_via_collect_all_leaves() {
    // One side is a chain deeper than HAMT_MAX_DEPTH while the other has no
    // matching nodemap child, so diff_nodes takes the (true, false) branch
    // and routes the whole chain through collect_all_leaves — whose own
    // depth guard (not diff_nodes') is what must fire here.
    let root_a = build_deep_chain(HAMT_MAX_DEPTH, 0xAA);
    let root_b = Arc::new(HamtNode {
        datamap: 1,
        nodemap: 0,
        leaves: vec![(1_u64, 1_u64)],
        children: vec![],
        structural_hash: [0xBB; 32],
    });

    let mut resolver = unreachable_resolver();

    let err = crate::hamt::diff_hamt_nodes(&root_a, &root_b, &mut resolver).expect_err(
        "collect_all_leaves must reject a chain deeper than HAMT_MAX_DEPTH, not stack-overflow",
    );
    assert_max_depth_exceeded(&err);
}

#[test]
fn test_reachable_node_hashes_matches_manual_walk() {
    let root = entries_64_root();

    let mut resolver = unreachable_resolver();

    let hashes =
        crate::hamt::reachable_node_hashes(&root, &mut resolver).expect("walk should succeed");

    // The root is always included, and every entry must be unique per node
    // identity — a HAMT built from 64 distinct keys necessarily has more
    // than one internal node.
    assert!(hashes.contains(&root.structural_hash));
    assert!(hashes.len() > 1);
    assert_eq!(hashes.len(), manual_node_count(&root));
}

fn manual_node_count<K, V>(node: &Arc<HamtNode<K, V>>) -> usize {
    let children_count: usize = node
        .children
        .iter()
        .map(|child| match child {
            NodeRef::Resolved(child) => manual_node_count(child),
            NodeRef::Lazy(_) => panic!("no lazy children in this tree"),
        })
        .sum();
    1_usize.saturating_add(children_count)
}

#[test]
fn test_diff_nodes_and_lazy_resolver() {
    let key = b"dummy_server_key";

    // Create a few basic nodes containing 1 leaf each.
    // They will act as children to our test roots.
    let leaf1 = rebuild_node(key, 1, 0, vec![(1, 100)], vec![]);
    let leaf2 = rebuild_node(key, 1, 0, vec![(2, 200)], vec![]);
    let leaf3 = rebuild_node(key, 1, 0, vec![(3, 300)], vec![]);
    let leaf4 = rebuild_node(key, 1, 0, vec![(4, 400)], vec![]);

    // Node A will have:
    // Slot 0: leaf1 (Resolved)
    // Slot 1: leaf2 (Resolved)
    // Slot 2: leaf3 (Lazy - will need to be resolved)
    let child_a1 = NodeRef::Resolved(leaf1.clone());
    let child_a2 = NodeRef::Resolved(leaf2.clone());
    let child_a3_lazy = NodeRef::Lazy(leaf3.structural_hash);

    let root_a = rebuild_node(
        key,
        0,
        0b0111,
        vec![],
        vec![child_a1.clone(), child_a2.clone(), child_a3_lazy.clone()],
    );

    // Node B will have:
    // Slot 0: leaf1 (Resolved - matches Node A)
    // Slot 1: leaf4 (Resolved - replaces leaf2)
    // Slot 3: leaf3 (Resolved - added new slot)
    let child_b1 = NodeRef::Resolved(leaf1.clone());
    let child_b2 = NodeRef::Resolved(leaf4.clone());
    let child_b4 = NodeRef::Resolved(leaf3.clone());

    let root_b = rebuild_node(
        key,
        0,
        0b1011,
        vec![],
        vec![child_b1.clone(), child_b2.clone(), child_b4.clone()],
    );

    let mut resolve_called = false;
    let mut resolver = |hash: &StructuralHash| {
        if hash == &leaf3.structural_hash {
            resolve_called = true;
            Ok::<_, ()>(leaf3.clone())
        } else {
            panic!("Unexpected lazy resolution");
        }
    };

    let (added, removed) = diff_hamt_nodes(&root_a, &root_b, &mut resolver).unwrap();

    assert!(
        resolve_called,
        "Resolver should have been called for the lazy leaf3 child"
    );

    // Removals expected: leaf2 (slot 1 diff) and leaf3 (slot 2 removed in B)
    assert_eq!(removed.len(), 2);
    assert!(removed.contains(&(2, 200)));
    assert!(removed.contains(&(3, 300)));

    // Additions expected: leaf4 (slot 1 diff) and leaf3 (slot 3 added in B)
    assert_eq!(added.len(), 2);
    assert!(added.contains(&(4, 400)));
    assert!(added.contains(&(3, 300)));
}

#[test]
fn test_hamt_codec_types() {
    use crate::hamt::codec::HamtCodec;
    use alloc::string::String;
    let mut out = Vec::new();

    // bool
    true.encode_hamt(&mut out);
    false.encode_hamt(&mut out);
    let mut cursor = 0;
    assert_eq!(bool::decode_hamt(&out, &mut cursor), Ok(true));
    assert_eq!(bool::decode_hamt(&out, &mut cursor), Ok(false));
    assert!(bool::decode_hamt(&[2u8], &mut 0).is_err());

    out.clear();
    // String
    let s1 = String::from("hello");
    let s2 = String::new();
    s1.encode_hamt(&mut out);
    s2.encode_hamt(&mut out);
    let mut cursor = 0;
    assert_eq!(String::decode_hamt(&out, &mut cursor), Ok(s1));
    assert_eq!(String::decode_hamt(&out, &mut cursor), Ok(s2));
    assert!(String::decode_hamt(&out[0..2], &mut 0).is_err());

    out.clear();
    // Vec<u8>
    let v1 = vec![1, 2, 3, 4, 5];
    let v2: Vec<u8> = vec![];
    v1.encode_hamt(&mut out);
    v2.encode_hamt(&mut out);
    let mut cursor = 0;
    assert_eq!(Vec::<u8>::decode_hamt(&out, &mut cursor), Ok(v1));
    assert_eq!(Vec::<u8>::decode_hamt(&out, &mut cursor), Ok(v2));
    assert!(Vec::<u8>::decode_hamt(&out[0..2], &mut 0).is_err());

    // Tuple and EventType codecs are used by persisted HAMT leaves.
    out.clear();
    let value = (
        crate::basespec::event_types::EventType::from("m.room.create"),
        42u32,
    );
    value.encode_hamt(&mut out);
    let mut cursor = 0;
    assert_eq!(
        <(crate::basespec::event_types::EventType, u32)>::decode_hamt(&out, &mut cursor),
        Ok(value)
    );
    assert_eq!(cursor, out.len());
}

#[test]
fn test_leaf_differences() {
    let key = b"dummy_server_key";

    // Node A will have leaves at slots 0, 1
    let root_a = rebuild_node(key, 0b11, 0, vec![(1, 100), (2, 200)], vec![]);

    // Node B will have leaves at slots 1, 2
    let root_b = rebuild_node(key, 0b110, 0, vec![(2, 250), (3, 300)], vec![]);

    let HamtDiff { added, removed } = diff_hamt_nodes_default(&root_a, &root_b);

    // slot 0 (true, false): removed (1, 100)
    // slot 1 (true, true): differs, removed (2, 200) added (2, 250)
    // slot 2 (false, true): added (3, 300)
    assert_eq!(removed.len(), 2);
    assert!(removed.contains(&(1, 100)));
    assert!(removed.contains(&(2, 200)));

    assert_eq!(added.len(), 2);
    assert!(added.contains(&(2, 250)));
    assert!(added.contains(&(3, 300)));
}
fn panic_resolver<K, V>(_hash: &StructuralHash) -> Result<Arc<HamtNode<K, V>>, ()> {
    panic!("unexpected lazy");
}

fn unreachable_resolver<K, V>() -> impl FnMut(&StructuralHash) -> Result<Arc<HamtNode<K, V>>, ()> {
    panic_resolver::<K, V>
}

/// Diffs two `i32`-keyed roots with a fully resident resolver.
struct HamtDiff {
    added: Vec<(i32, i32)>,
    removed: Vec<(i32, i32)>,
}

fn diff_hamt_nodes_default(root_a: &NodePtr<i32, i32>, root_b: &NodePtr<i32, i32>) -> HamtDiff {
    let (added, removed) =
        diff_hamt_nodes(root_a, root_b, &mut panic_resolver).expect("diff_hamt_nodes");
    HamtDiff { added, removed }
}

fn internal_root<K, V>(key: &[u8], slot: usize, child: NodeRef<K, V>) -> Arc<HamtNode<K, V>>
where
    K: HamtCodec,
    V: HamtCodec,
{
    rebuild_node(key, 0, 1_u32 << slot, vec![], vec![child])
}

fn build_root(key: &[u8], count: u64) -> Arc<HamtNode<u64, u64>> {
    build_hamt(key, (0_u64..count).map(|i| (i, i)))
}

fn reachable_hashes(root: &Arc<HamtNode<u64, u64>>) -> Vec<StructuralHash> {
    crate::hamt::reachable_node_hashes(root, &mut panic_resolver).expect("walk")
}

/// A single leaf-only node with a zeroed structural hash, as built by the
/// mutation-context depth-guard tests.
fn single_leaf_node(key: u64, value: u64) -> Arc<HamtNode<u64, u64>> {
    Arc::new(HamtNode {
        datamap: 1,
        nodemap: 0,
        leaves: vec![(key, value)],
        children: vec![],
        structural_hash: [0; 32],
    })
}

/// A leaf-only child node with the given datamap and entries.
fn leaf_child(key: &[u8], child_datamap: u32, leaves: Vec<(u64, u64)>) -> Arc<HamtNode<u64, u64>> {
    rebuild_node(key, child_datamap, 0, leaves, vec![])
}

/// A root whose only child is `child_datamap`'s leaf node, left `Lazy`, plus
/// that materialized child so callers can assert on / return it.
struct LazyLeafChild {
    root: Arc<HamtNode<u64, u64>>,
    child: Arc<HamtNode<u64, u64>>,
}

fn lazy_leaf_child(
    key: &[u8],
    root_slot: usize,
    child_datamap: u32,
    leaves: Vec<(u64, u64)>,
) -> LazyLeafChild {
    let child = leaf_child(key, child_datamap, leaves);
    let root = internal_root(
        key,
        root_slot,
        NodeRef::<u64, u64>::Lazy(child.structural_hash),
    );
    LazyLeafChild { root, child }
}

/// A root holding a `Lazy` reference to a leaf node described only by its
/// structural hash (the child itself is never materialized).
fn lazy_leaf_hash_root(
    key: &[u8],
    root_slot: usize,
    child_datamap: u32,
    leaves: &[(u64, u64)],
) -> Arc<HamtNode<u64, u64>> {
    let hash = HamtNode::<u64, u64>::compute_structural_hash(key, child_datamap, 0, leaves, &[]);
    internal_root(key, root_slot, NodeRef::<u64, u64>::Lazy(hash))
}

/// Resolver that asserts it is asked exactly for `child`'s structural hash,
/// counts its invocations through `calls`, and returns a clone of `child`.
fn single_child_resolver<'a>(
    child: &'a Arc<HamtNode<u64, u64>>,
    calls: &'a core::cell::Cell<usize>,
) -> impl FnMut(&StructuralHash) -> Result<Arc<HamtNode<u64, u64>>, ()> + 'a {
    move |hash| {
        calls.set(calls.get().wrapping_add(1));
        assert_eq!(hash, &child.structural_hash);
        Ok(child.clone())
    }
}

/// Two fully disjoint 64-entry trees, keyed so they share no node hashes at any
/// level: `live` stands in for a still-referenced state group, `orphan` for one
/// whose only root record was already deleted upstream.
struct LiveAndOrphanRoots {
    live: Arc<HamtNode<u64, u64>>,
    orphan: Arc<HamtNode<u64, u64>>,
}

fn live_and_orphan_roots() -> LiveAndOrphanRoots {
    let live_entries: Vec<(u64, u64)> = (0_u64..64).map(|i| (i, i.wrapping_mul(10))).collect();
    let orphan_entries: Vec<(u64, u64)> = (0_u64..64).map(|i| (i, i.wrapping_mul(7))).collect();
    LiveAndOrphanRoots {
        live: build_hamt(b"live_key", live_entries),
        orphan: build_hamt(b"orphan_key", orphan_entries),
    }
}

/// The `dummy_server_key` + `(query, 42)` lazy child shared by the search and
/// visit lazy-resolution tests.
struct QueryLazyChild {
    key: &'static [u8],
    query: u64,
    root: Arc<HamtNode<u64, u64>>,
    child: Arc<HamtNode<u64, u64>>,
}

fn query_lazy_child() -> QueryLazyChild {
    let key = b"dummy_server_key";
    let query = find_key_with_path_slots(key, 3, 7);
    let LazyLeafChild { root, child } = lazy_leaf_child(key, 3, 1_u32 << 7, vec![(query, 42_u64)]);
    QueryLazyChild {
        key,
        query,
        root,
        child,
    }
}

/// The two-entry `{1: 10, 2: 20}` tree used by the basic insert/remove tests.
fn two_entry_root() -> Arc<HamtNode<u64, u64>> {
    build_hamt(b"dummy_server_key", vec![(1_u64, 10_u64), (2_u64, 20_u64)])
}

/// Two single-leaf roots differing only in key 2's value.
struct RootPair {
    root_a: Arc<HamtNode<u64, u64>>,
    root_b: Arc<HamtNode<u64, u64>>,
}

fn diff_pair_roots() -> RootPair {
    let key = b"dummy_server_key";
    RootPair {
        root_a: build_hamt(key, vec![(1_u64, 100_u64), (2_u64, 200_u64)]),
        root_b: build_hamt(key, vec![(1_u64, 100_u64), (2_u64, 250_u64)]),
    }
}

/// A 64-entry root with values `i * 10`.
fn entries_64_root() -> Arc<HamtNode<u64, u64>> {
    let entries: Vec<(u64, u64)> = (0_u64..64).map(|i| (i, i.wrapping_mul(10))).collect();
    build_hamt(b"dummy_server_key", entries)
}

/// A root whose only child is a `Lazy` single-entry leaf keyed 1, plus the
/// materialized child.
fn lazy_leaf_root_1() -> LazyLeafChild {
    let key = b"dummy_server_key";
    let leaf = rebuild_node(key, 1, 0, vec![(1_u64, 100_u64)], vec![]);
    let root = internal_root(key, 0, NodeRef::<u64, u64>::Lazy(leaf.structural_hash));
    LazyLeafChild { root, child: leaf }
}

/// Two chains that differ at every level and recurse past `HAMT_MAX_DEPTH`.
fn deep_diff_roots() -> RootPair {
    RootPair {
        root_a: build_deep_chain(HAMT_MAX_DEPTH.saturating_add(3), 0xAA),
        root_b: build_deep_chain(HAMT_MAX_DEPTH.saturating_add(3), 0xBB),
    }
}

/// Asserts `err` is the `HAMT_MAX_DEPTH` guard error.
fn assert_max_depth_exceeded<E>(err: &HamtTraversalError<E>)
where
    E: core::fmt::Debug + PartialEq,
{
    assert_eq!(
        err,
        &HamtTraversalError::MaxDepthExceeded {
            depth: HAMT_MAX_DEPTH
        }
    );
}

/// Walks `root`, recording visited hashes into `seen`.
fn walk_into_seen<F, E>(
    root: &Arc<HamtNode<u64, u64>>,
    resolver: &mut F,
    seen: &mut BTreeSet<StructuralHash>,
    expect_msg: &str,
) where
    F: FnMut(&StructuralHash) -> Result<Arc<HamtNode<u64, u64>>, E>,
    E: core::fmt::Debug,
{
    let mut mark = |hash: StructuralHash| seen.insert(hash);
    crate::hamt::walk_reachable_node_hashes(root, resolver, &mut mark).expect(expect_msg);
}

/// The shared live/orphan fixture, its reachable-hash sets, and their union.
struct LiveOrphanUniverse {
    root_live: Arc<HamtNode<u64, u64>>,
    expected_live_hashes: BTreeSet<StructuralHash>,
    expected_orphan_hashes: BTreeSet<StructuralHash>,
    universe: Vec<StructuralHash>,
}

fn live_orphan_universe() -> LiveOrphanUniverse {
    let LiveAndOrphanRoots {
        live: root_live,
        orphan: root_orphan,
    } = live_and_orphan_roots();
    let mut resolver = unreachable_resolver();
    let expected_live_hashes: BTreeSet<StructuralHash> =
        crate::hamt::reachable_node_hashes(&root_live, &mut resolver)
            .expect("live walk should succeed")
            .into_iter()
            .collect();
    let expected_orphan_hashes: BTreeSet<StructuralHash> =
        crate::hamt::reachable_node_hashes(&root_orphan, &mut resolver)
            .expect("orphan walk should succeed")
            .into_iter()
            .collect();
    let universe: Vec<StructuralHash> = expected_live_hashes
        .iter()
        .copied()
        .chain(expected_orphan_hashes.iter().copied())
        .collect();
    LiveOrphanUniverse {
        root_live,
        expected_live_hashes,
        expected_orphan_hashes,
        universe,
    }
}

/// The reachable hashes of an 8-entry `dummy_server_key` root.
fn root8_hashes() -> Vec<StructuralHash> {
    reachable_hashes(&build_root(b"dummy_server_key", 8))
}

/// Resolver that counts resolutions of `shared_leaf` and serves the unique
/// leaves (optionally a second one).
fn shared_leaf_resolver(
    shared_leaf: Arc<HamtNode<u64, u64>>,
    unique_leaf_a: Arc<HamtNode<u64, u64>>,
    unique_leaf_b: Option<Arc<HamtNode<u64, u64>>>,
    shared_resolve_count: &core::cell::Cell<usize>,
) -> impl FnMut(&StructuralHash) -> Result<Arc<HamtNode<u64, u64>>, ()> + '_ {
    move |hash| {
        if *hash == shared_leaf.structural_hash {
            shared_resolve_count.set(shared_resolve_count.get().saturating_add(1));
            Ok(shared_leaf.clone())
        } else if *hash == unique_leaf_a.structural_hash {
            Ok(unique_leaf_a.clone())
        } else if unique_leaf_b
            .as_ref()
            .is_some_and(|b| *hash == b.structural_hash)
        {
            Ok(unique_leaf_b.as_ref().expect("checked above").clone())
        } else {
            panic!("unexpected lazy resolution: {hash:?}")
        }
    }
}

/// The 5-byte v1 node header (magic + wire version) used to hand-build
/// malformed node buffers in the codec/descend corruption tests.
fn v1_header_prefix() -> Vec<u8> {
    vec![
        crate::hamt::codec::HAMT_NODE_MAGIC[0],
        crate::hamt::codec::HAMT_NODE_MAGIC[1],
        crate::hamt::codec::HAMT_NODE_MAGIC[2],
        crate::hamt::codec::HAMT_NODE_MAGIC[3],
        crate::hamt::codec::HAMT_WIRE_VERSION,
    ]
}

#[test]
fn test_collect_all_leaves_recursion() {
    let key = b"dummy_server_key";

    // Build a subtree: root -> internal -> leaf
    let leaf = rebuild_node(key, 1, 0, vec![(1, 100)], vec![]);

    let internal = rebuild_node(key, 0, 1, vec![], vec![NodeRef::Resolved(leaf.clone())]);

    let root_a = rebuild_node(key, 0, 1, vec![], vec![NodeRef::Resolved(internal.clone())]);

    // root_b has nothing in slot 0. So root_a's slot 0 will be completely removed,
    // triggering collect_all_leaves on internal, which then recurses into its children (leaf).
    let root_b = rebuild_node::<i32, i32>(key, 0, 0, vec![], vec![]);

    let HamtDiff { added, removed } = diff_hamt_nodes_default(&root_a, &root_b);

    assert_eq!(added.len(), 0);
    assert_eq!(removed.len(), 1);
    assert!(removed.contains(&(1, 100)));
}

#[test]
fn test_collect_all_leaves_recursion_added_side() {
    // Mirror of `test_collect_all_leaves_recursion`, but with a and b swapped:
    // root_a has nothing in slot 0, root_b has a whole subtree there. This is
    // the `else if in_b` arm of the nodemap loop in `diff_nodes` (a branch that
    // exists only on the b side), which the removed-side test above never
    // exercises.
    let key = b"dummy_server_key";

    let leaf = rebuild_node(key, 1, 0, vec![(1, 100)], vec![]);

    let internal = rebuild_node(key, 0, 1, vec![], vec![NodeRef::Resolved(leaf.clone())]);

    let root_b = rebuild_node(key, 0, 1, vec![], vec![NodeRef::Resolved(internal.clone())]);

    let root_a = rebuild_node::<i32, i32>(key, 0, 0, vec![], vec![]);

    let HamtDiff { added, removed } = diff_hamt_nodes_default(&root_a, &root_b);

    assert_eq!(removed.len(), 0);
    assert_eq!(added.len(), 1);
    assert!(added.contains(&(1, 100)));
}

#[test]
fn test_structural_hash_builder_is_deterministic() {
    use crate::hamt::hash::StructuralHashBuilder;

    let mut a = StructuralHashBuilder::new(b"key");
    a.update(b"payload");
    let mut b = StructuralHashBuilder::new(b"key");
    b.update(b"payload");
    assert_eq!(a.finalize(), b.finalize());
}

#[test]
fn test_diff_nodes_fast_paths() {
    let key = b"dummy_server_key";

    let node1 = rebuild_node(key, 1, 0, vec![(1, 100)], vec![]);

    let node2 = rebuild_node(key, 1, 0, vec![(1, 100)], vec![]);

    // -- Arc pointer equality --
    // node1 and node1 are the same Arc allocation.
    let (added1, removed1) = diff_hamt_nodes(&node1, &node1, &mut panic_resolver).unwrap();
    assert_eq!(added1.len(), 0);
    assert_eq!(removed1.len(), 0);

    // -- Structural hash equality --
    // node1 and node2 are different Arcs, but have the exact same structural hash.
    let (added2, removed2) = diff_hamt_nodes(&node1, &node2, &mut panic_resolver).unwrap();
    assert_eq!(added2.len(), 0);
    assert_eq!(removed2.len(), 0);
}

#[test]
fn test_hamt_node_persisted_round_trip() {
    use crate::hamt::codec::PersistedInternalNode;

    let key = b"dummy_server_key";

    // Build a HamtNode with leaves and children
    let leaf = rebuild_node(key, 1, 0, vec![(1, 100)], vec![]);

    let original = rebuild_node(
        key,
        0b10,
        0b1,
        vec![(2, 200)],
        vec![NodeRef::Resolved(leaf.clone())],
    );

    // 1. Convert to PersistedInternalNode
    let persisted: PersistedInternalNode<i32, i32> = original.as_ref().into();

    // 2. Encode to bytes
    let encoded = persisted.encode_v1();

    // 3. Decode and verify from the storage bytes and key.
    let restored = PersistedInternalNode::<i32, i32>::decode_v1_verified(
        &encoded,
        key,
        original.structural_hash,
    )
    .expect("verified decode failed");

    // Assertions
    assert_eq!(restored.structural_hash, original.structural_hash);
    assert_eq!(restored.datamap, original.datamap);
    assert_eq!(restored.nodemap, original.nodemap);
    assert_eq!(restored.leaves, original.leaves);

    // Check children (restored children will be Lazy, original are Resolved)
    assert_eq!(restored.children.len(), original.children.len());
    for (restored_child, original_child) in restored.children.iter().zip(original.children.iter()) {
        assert!(matches!(restored_child, NodeRef::Lazy(_)));
        assert_eq!(
            restored_child.structural_hash(),
            original_child.structural_hash()
        );
    }
}

#[test]
fn test_unreachable_node_hashes_reports_only_the_orphan() {
    use std::collections::BTreeSet;

    // Two entirely distinct trees keyed under different structural keys, so
    // they share no node hashes at any level: `root_live` stands in for a
    // still-referenced state group, `root_orphan` for one whose only root
    // record was already deleted upstream (the case this function exists to
    // find).
    let LiveAndOrphanRoots {
        live: root_live,
        orphan: root_orphan,
    } = live_and_orphan_roots();

    let mut resolver = unreachable_resolver();

    let expected_orphan_hashes: BTreeSet<StructuralHash> =
        crate::hamt::reachable_node_hashes(&root_orphan, &mut resolver)
            .expect("orphan walk should succeed")
            .into_iter()
            .collect();
    let live_hashes: BTreeSet<StructuralHash> =
        crate::hamt::reachable_node_hashes(&root_live, &mut resolver)
            .expect("live walk should succeed")
            .into_iter()
            .collect();
    assert!(
        expected_orphan_hashes.is_disjoint(&live_hashes),
        "fixture must not accidentally share node hashes between the two trees"
    );

    let universe = live_hashes
        .iter()
        .copied()
        .chain(expected_orphan_hashes.iter().copied());

    let unreachable: BTreeSet<StructuralHash> =
        crate::hamt::audit::unreachable_node_hashes([root_live], universe, &mut resolver)
            .expect("audit should succeed")
            .into_iter()
            .collect();

    assert_eq!(
        unreachable, expected_orphan_hashes,
        "only the orphan tree's node hashes should come back as unreachable"
    );
}

#[test]
fn test_reachability_audit_partitions_universe_and_agrees_with_unreachable_node_hashes() {
    use std::collections::BTreeSet;

    // Same two-disjoint-trees fixture as
    // `test_unreachable_node_hashes_reports_only_the_orphan`, reused here to
    // check the fuller `NodeReachabilityAudit` result: `reachable` must be the
    // exact complement of `unreachable` within `universe`, and must agree
    // with what `unreachable_node_hashes` reports for the same inputs (it
    // is defined as a thin wrapper over `node_reachability_audit`).
    let LiveOrphanUniverse {
        root_live,
        expected_live_hashes,
        expected_orphan_hashes,
        universe,
    } = live_orphan_universe();

    let mut resolver = unreachable_resolver();

    let audit =
        crate::hamt::node_reachability_audit([root_live.clone()], universe.clone(), &mut resolver)
            .expect("audit should succeed");

    let reachable_set: BTreeSet<StructuralHash> = audit.reachable.iter().copied().collect();
    assert_eq!(
        reachable_set, expected_live_hashes,
        "reachable side must be exactly the live tree's hashes"
    );
    let unreachable_set: BTreeSet<StructuralHash> = audit.unreachable.iter().copied().collect();
    assert_eq!(
        unreachable_set, expected_orphan_hashes,
        "unreachable side must be exactly the orphan tree's hashes"
    );

    // reachable and unreachable must partition universe: no overlap, and
    // together they account for every hash in it.
    assert!(reachable_set.is_disjoint(&unreachable_set));
    let universe_set: BTreeSet<StructuralHash> = universe.iter().copied().collect();
    let mut recombined: BTreeSet<StructuralHash> = reachable_set.clone();
    recombined.extend(unreachable_set.iter().copied());
    assert_eq!(recombined, universe_set);

    // Must agree with the unreachable_node_hashes convenience wrapper on
    // identical inputs.
    let via_wrapper: BTreeSet<StructuralHash> =
        crate::hamt::audit::unreachable_node_hashes([root_live], universe, &mut resolver)
            .expect("wrapper audit should succeed")
            .into_iter()
            .collect();
    assert_eq!(via_wrapper, unreachable_set);
}

#[test]
fn test_bitmap_reachability_audit_agrees_with_reachability_audit() {
    use std::collections::BTreeSet;

    // Same two-disjoint-trees fixture as
    // `test_reachability_audit_partitions_universe_and_agrees_with_unreachable_node_hashes`.
    // The bitmap variant must partition the same way and, once its dense
    // indexes are mapped back through `IndexedUniverse`, must agree exactly
    // with the `StructuralHash`-keyed `node_reachability_audit` result on the
    // same inputs.
    let LiveOrphanUniverse {
        root_live,
        expected_live_hashes,
        expected_orphan_hashes,
        universe,
    } = live_orphan_universe();

    let mut resolver = unreachable_resolver();

    let bitmap_audit = crate::hamt::bitmap_node_reachability_audit(
        [root_live.clone()],
        universe.clone(),
        &mut resolver,
    )
    .expect("bitmap audit should succeed");

    // Every index in `universe` must land in exactly one of the two bitmaps.
    assert!((&bitmap_audit.reachable & &bitmap_audit.unreachable).is_empty());
    let mut recombined = bitmap_audit.reachable.clone();
    recombined |= &bitmap_audit.unreachable;
    let all_indices: crate::bitmap::Bitmap =
        (0..u32::try_from(universe.len()).expect("small test universe")).collect();
    assert_eq!(recombined, all_indices);

    let reachable_via_bitmap: BTreeSet<StructuralHash> = bitmap_audit
        .reachable
        .iter()
        .map(|idx| {
            bitmap_audit
                .universe
                .hash_at(idx)
                .expect("every set index was assigned by IndexedUniverse::try_build")
        })
        .collect();
    assert_eq!(
        reachable_via_bitmap, expected_live_hashes,
        "bitmap reachable side, resolved back through IndexedUniverse, must match the live tree"
    );

    let unreachable_via_bitmap: BTreeSet<StructuralHash> = bitmap_audit
        .unreachable
        .iter()
        .map(|idx| {
            bitmap_audit
                .universe
                .hash_at(idx)
                .expect("every set index was assigned by IndexedUniverse::try_build")
        })
        .collect();
    assert_eq!(
        unreachable_via_bitmap, expected_orphan_hashes,
        "bitmap unreachable side, resolved back through IndexedUniverse, must match the orphan tree"
    );

    // Must agree with the StructuralHash-keyed node_reachability_audit on the
    // exact same inputs.
    let hash_audit = crate::hamt::node_reachability_audit([root_live], universe, &mut resolver)
        .expect("hash audit should succeed");
    let hash_reachable_set: BTreeSet<StructuralHash> =
        hash_audit.reachable.iter().copied().collect();
    assert_eq!(reachable_via_bitmap, hash_reachable_set);
}

/// Regression for the duplicate-unreachable dedup: `node_reachability_audit`'s
/// `unreachable` field is a `Vec` that must remain a *partition* of `universe`
/// (each hash at most once), matching the dedup the bitmap variant's
/// `IndexedUniverse` provides. When `universe` repeats an unreachable hash,
/// both audit paths must still emit it exactly once.
#[test]
fn test_reachability_audit_dedups_duplicate_unreachable_hashes() {
    use std::collections::BTreeSet;

    let entries: Vec<(u64, u64)> = (0_u64..8).map(|i| (i, i)).collect();
    let root_live = build_hamt(b"live_key", entries);

    let mut resolver = unreachable_resolver();

    let live_hashes: BTreeSet<StructuralHash> =
        crate::hamt::reachable_node_hashes(&root_live, &mut resolver)
            .expect("live walk should succeed")
            .into_iter()
            .collect();

    // An orphan hash that is NOT reachable from `root_live`.
    let orphan: StructuralHash = [0xFF; 32];
    assert!(!live_hashes.contains(&orphan));

    // Duplicate the orphan (and a live hash too) in `universe`.
    let mut universe: Vec<StructuralHash> = Vec::new();
    universe.extend(live_hashes.iter().copied());
    universe.push(orphan);
    universe.push(orphan); // duplicate unreachable
    universe.push(orphan); // triplicate

    let hash_audit =
        crate::hamt::node_reachability_audit([root_live.clone()], universe.clone(), &mut resolver)
            .expect("hash audit should succeed");
    // `unreachable` must be a partition: the orphan appears exactly once,
    // not once per occurrence in `universe`.
    let unreachable_count = hash_audit
        .unreachable
        .iter()
        .filter(|h| **h == orphan)
        .count();
    assert_eq!(
        unreachable_count, 1,
        "duplicate unreachable hash must be emitted exactly once, got {unreachable_count}"
    );

    // And it must agree with the bitmap variant's dedup.
    let bitmap_audit =
        crate::hamt::bitmap_node_reachability_audit([root_live], universe, &mut resolver)
            .expect("bitmap audit should succeed");
    let bitmap_unreachable: BTreeSet<StructuralHash> = bitmap_audit
        .unreachable
        .iter()
        .map(|idx| {
            bitmap_audit
                .universe
                .hash_at(idx)
                .expect("every set index was assigned by IndexedUniverse::try_build")
        })
        .collect();
    let hash_unreachable: BTreeSet<StructuralHash> =
        hash_audit.unreachable.iter().copied().collect();
    assert_eq!(
        hash_unreachable, bitmap_unreachable,
        "hash and bitmap audits must agree on the deduped unreachable set"
    );
    assert_eq!(hash_unreachable, BTreeSet::from([orphan]));
}

#[test]
fn test_indexed_universe_assigns_stable_dense_indices_and_collapses_duplicates() {
    let h1: StructuralHash = [1; 32];
    let h2: StructuralHash = [2; 32];
    let h3: StructuralHash = [3; 32];

    // h1 appears twice; it must collapse onto a single index rather than
    // being assigned two.
    let universe = crate::hamt::IndexedUniverse::try_build([h1, h2, h1, h3])
        .expect("small test universe fits in u32");

    assert_eq!(
        universe.len(),
        3,
        "duplicate hash must not inflate the count"
    );
    assert!(!universe.is_empty(), "universe should be non-empty");

    let idx1 = universe.index_of(&h1).expect("h1 was indexed");
    let idx2 = universe.index_of(&h2).expect("h2 was indexed");
    let idx3 = universe.index_of(&h3).expect("h3 was indexed");
    // Indexes are assigned in first-seen order (input is [h1, h2, h1, h3]):
    // h1 was first seen at 0, h2 at 1, h3 at 2. The duplicates collapse onto
    // the first-seen index, so these exact expectations are load-bearing for
    // the documented first-seen ordering, not just distinctness.
    assert_eq!(idx1, 0, "h1 is the first hash seen, so it must own index 0");
    assert_eq!(
        idx2, 1,
        "h2 is the second distinct hash seen, so it must own index 1"
    );
    assert_eq!(
        idx3, 2,
        "h3 is the third distinct hash seen, so it must own index 2"
    );
    assert_ne!(idx1, idx2);
    assert_ne!(idx1, idx3);
    assert_ne!(idx2, idx3);

    assert_eq!(universe.hash_at(idx1), Some(h1));
    assert_eq!(universe.hash_at(idx2), Some(h2));
    assert_eq!(universe.hash_at(idx3), Some(h3));

    let missing: StructuralHash = [9; 32];
    assert_eq!(universe.index_of(&missing), None);
    assert_eq!(
        universe.hash_at(u32::try_from(universe.len()).unwrap()),
        None
    );

    assert_eq!(universe.hashes().len(), 3);
}

/// `bucket_index`'s `hash.get(next_index)` is `None` exactly when
/// `byte_index` is the hash's last valid index (31, for the 32-byte
/// `StructuralHash`) -- i.e. at `depth` 50 and 51 (`HAMT_MAX_DEPTH - 2` and
/// `HAMT_MAX_DEPTH - 1`), where the 5-bit slot window runs past the hash's
/// available 256 bits. This is not a missing case to panic or early-return
/// on: it's intentional zero-extension -- the high byte simply isn't OR'd
/// into `word`, so the slot is computed from whatever low bits remain. It's
/// exactly what lets `HAMT_MAX_DEPTH` (`ceil(256 / 5)`) be reachable at all
/// without an out-of-bounds read, since 256 isn't a multiple of 5. Ordinary
/// (non-adversarial) routing hashes essentially never collide 250+ bits deep,
/// so this branch doesn't occur under random test data -- hence why it read
/// as uncovered. This directly exercises it (and depth 49, the last depth
/// where the high byte read still succeeds, as the contrasting case) rather
/// than changing behavior at the boundary.
#[test]
fn test_bucket_index_zero_extends_past_the_last_hash_byte() {
    // All-0xFF except the last two bytes, so a wrong zero-extension (e.g. if
    // it accidentally wrapped and read byte 0 as "next") would show up as a
    // nonzero high contribution instead of silently matching by coincidence.
    let mut hash: StructuralHash = [0xFF_u8; 32];
    hash[30] = 0b1010_1100; // byte_index for depth 49
    hash[31] = 0b0110_0101; // byte_index for depth 50 and 51 (last valid index)

    // depth 49: bit_offset=245, byte_index=30, bit_shift=5. next_index=31 is
    // in bounds, so word = hash[30] | (hash[31] << 8), matching the Some arm.
    let expected_49 = {
        let word = u16::from(hash[30]) | (u16::from(hash[31]) << 8);
        usize::from((word >> 5) & HAMT_BRANCH_MASK)
    };
    assert_eq!(bucket_index(&hash, 49), expected_49);

    // depth 50: bit_offset=250, byte_index=31, bit_shift=2. next_index=32 is
    // out of bounds (hash.get(32) is None) -- word is hash[31] alone, no OR.
    let expected_50 = usize::from((u16::from(hash[31]) >> 2) & HAMT_BRANCH_MASK);
    assert_eq!(bucket_index(&hash, 50), expected_50);

    // depth 51 (HAMT_MAX_DEPTH - 1, the deepest depth `bucket_index` is ever
    // called at): bit_offset=255, byte_index=31, bit_shift=7. Same None arm,
    // different shift -- only one bit of real hash remains (a StructuralHash
    // has no byte 32 to supply the rest), the top bits of the slot are 0.
    let expected_51 = usize::from((u16::from(hash[31]) >> 7) & HAMT_BRANCH_MASK);
    assert_eq!(bucket_index(&hash, 51), expected_51);
    assert_eq!(
        HAMT_MAX_DEPTH - 1,
        51,
        "assumption behind this test's depths"
    );
}

#[test]
// A universe past `u32::MAX` items needs a 64-bit `usize`.
#[cfg(target_pointer_width = "64")]
fn test_universe_too_large_from_index_too_large_preserves_distinct_count() {
    // The overflow-counting logic itself ("keep counting distinct items past
    // the bound") belongs to, and is already tested directly on,
    // `DenseIndex::try_build_bounded` (see `dense_index.rs`'s
    // `bounded_reports_true_distinct_count` /
    // `bounded_allows_exactly_bound_distinct_items`). The only thing
    // `IndexedUniverse` adds on top is this error-type conversion, which is
    // what's actually worth a dedicated test.
    use crate::dense_index::IndexTooLarge;
    use crate::hamt::audit::UniverseTooLarge;

    let err: UniverseTooLarge = IndexTooLarge {
        distinct_count: 4_294_967_297,
        allocation_failed: false,
    }
    .into();
    assert_eq!(err.distinct_count, 4_294_967_297);
}

#[test]
// A universe past `u32::MAX` items needs a 64-bit `usize`.
#[cfg(target_pointer_width = "64")]
fn test_universe_too_large_display() {
    use alloc::string::ToString;

    let err = crate::hamt::audit::UniverseTooLarge {
        distinct_count: 4_294_967_296,
        allocation_failed: false,
    };
    assert_eq!(
        err.to_string(),
        "universe has 4294967296 distinct hashes, more than u32::MAX can index"
    );
}

#[test]
// A universe past `u32::MAX` items needs a 64-bit `usize`.
#[cfg(target_pointer_width = "64")]
fn test_universe_too_large_display_allocation_failed() {
    use alloc::string::ToString;

    let err = crate::hamt::audit::UniverseTooLarge {
        distinct_count: 123,
        allocation_failed: true,
    };
    assert_eq!(
        err.to_string(),
        "universe has at least 123 distinct hashes (allocation failed before scanning complete), more than u32::MAX can index"
    );
}

#[test]
fn test_bitmap_audit_error_display_and_conversions() {
    use alloc::string::ToString;

    let universe_err = crate::hamt::audit::UniverseTooLarge {
        distinct_count: 42,
        allocation_failed: false,
    };
    let wrapped: crate::hamt::BitmapAuditError<&str> = universe_err.into();
    assert_eq!(
        wrapped.to_string(),
        "universe has 42 distinct hashes, more than u32::MAX can index"
    );
    assert!(matches!(
        wrapped,
        crate::hamt::BitmapAuditError::Universe(_)
    ));

    let traversal_err: HamtTraversalError<&str> = HamtTraversalError::MaxDepthExceeded { depth: 7 };
    let wrapped: crate::hamt::BitmapAuditError<&str> = traversal_err.into();
    assert_eq!(
        wrapped.to_string(),
        "hamt traversal exceeded max depth at 7"
    );
    assert!(matches!(
        wrapped,
        crate::hamt::BitmapAuditError::Traversal(_)
    ));
}

/// Exercises the `source()` chain on [`BitmapAuditError`] (audit.rs's
/// `std::error::Error` impl): both variants must forward their wrapped error,
/// and each must downcast back to the concrete inner type. This is the one
/// piece of the audit error surface not pinned down by
/// `test_bitmap_audit_error_display_and_conversions`, which only checks
/// Display and `From` conversion.
#[test]
#[cfg(feature = "std")]
fn test_bitmap_audit_error_source_and_downcast() {
    use alloc::string::ToString;
    use std::error::Error as _;

    // Universe variant: `source()` returns the wrapped UniverseTooLarge.
    let universe_err = crate::hamt::audit::UniverseTooLarge {
        distinct_count: 123,
        allocation_failed: false,
    };
    let wrapped: crate::hamt::BitmapAuditError<std::io::Error> = universe_err.into();
    assert_eq!(
        wrapped.to_string(),
        "universe has 123 distinct hashes, more than u32::MAX can index"
    );
    let source = wrapped
        .source()
        .expect("Universe variant must expose a source");
    let downcast = source
        .downcast_ref::<crate::hamt::audit::UniverseTooLarge>()
        .expect("Universe source must downcast to UniverseTooLarge");
    assert_eq!(downcast.distinct_count, 123);

    // Traversal variant: `source()` returns the wrapped HamtTraversalError,
    // whose own `source()` in turn exposes the inner resolver error.
    let traversal: crate::hamt::HamtTraversalError<std::io::Error> =
        crate::hamt::HamtTraversalError::Resolve(std::io::Error::other("boom"));
    let wrapped: crate::hamt::BitmapAuditError<std::io::Error> = traversal.into();
    assert_eq!(wrapped.to_string(), "hamt traversal resolver failed: boom");
    let source = wrapped
        .source()
        .expect("Traversal variant must expose a source");
    let downcast = source
        .downcast_ref::<crate::hamt::HamtTraversalError<std::io::Error>>()
        .expect("Traversal source must downcast to HamtTraversalError");
    assert!(matches!(
        downcast,
        crate::hamt::HamtTraversalError::Resolve(_)
    ));
    assert_eq!(downcast.to_string(), "hamt traversal resolver failed: boom");
    let inner_source = downcast
        .source()
        .expect("HamtTraversalError::Resolve must expose its inner io::Error");
    let io_downcast = inner_source
        .downcast_ref::<std::io::Error>()
        .expect("inner source must downcast to io::Error");
    assert_eq!(io_downcast.to_string(), "boom");
}

#[test]
fn test_bitmap_reachability_audit_dedupes_shared_hash_missing_from_universe() {
    // `universe` deliberately omits a hash the walk actually reaches, so
    // `bitmap_node_reachability_audit` must fall back to `visited_outside_universe`
    // for it. Two roots share that same out-of-universe subtree, so the
    // resolver must still only be asked to resolve it once across the whole
    // walk — proving the outside-universe fallback set is doing real dedup,
    // not just being populated and ignored.
    let key = b"outside_universe_key";
    let shared_leaf: Arc<HamtNode<u64, u64>> =
        rebuild_node(key, 1, 0, vec![(1_u64, 100_u64)], vec![]);

    // root_a and root_b each keep one leaf of their own (in different slots,
    // so their structural hashes differ) alongside a shared reference to the
    // same lazy child, `shared_leaf` — the case where dedup can't just rely
    // on the root-level check short-circuiting the whole walk.
    let root_a_leaves = [(2_u64, 200_u64)];
    let root_a_children = [NodeRef::<u64, u64>::Lazy(shared_leaf.structural_hash)];
    let root_a: Arc<HamtNode<u64, u64>> = Arc::new(HamtNode {
        datamap: 0b01,
        nodemap: 0b10,
        leaves: root_a_leaves.to_vec(),
        children: vec![NodeRef::Lazy(shared_leaf.structural_hash)],
        structural_hash: HamtNode::compute_structural_hash(
            key,
            0b01,
            0b10,
            &root_a_leaves,
            &root_a_children,
        ),
    });
    let root_b_leaves = [(3_u64, 300_u64)];
    let root_b_children = [NodeRef::<u64, u64>::Lazy(shared_leaf.structural_hash)];
    let root_b: Arc<HamtNode<u64, u64>> = Arc::new(HamtNode {
        datamap: 0b01,
        nodemap: 0b10,
        leaves: root_b_leaves.to_vec(),
        children: vec![NodeRef::Lazy(shared_leaf.structural_hash)],
        structural_hash: HamtNode::compute_structural_hash(
            key,
            0b01,
            0b10,
            &root_b_leaves,
            &root_b_children,
        ),
    });
    assert_ne!(
        root_a.structural_hash, root_b.structural_hash,
        "root_a and root_b must be distinct roots for this test to be meaningful"
    );

    let resolve_count = std::cell::Cell::new(0_u32);
    let mut resolver = |hash: &StructuralHash| -> Result<Arc<HamtNode<u64, u64>>, ()> {
        assert_eq!(*hash, shared_leaf.structural_hash);
        resolve_count.set(resolve_count.get() + 1);
        Ok(shared_leaf.clone())
    };

    // `universe` only covers the two roots' own hashes, not the shared leaf
    // they both lazily reference.
    let universe = vec![root_a.structural_hash, root_b.structural_hash];

    let bitmap_audit = crate::hamt::bitmap_node_reachability_audit(
        [root_a.clone(), root_b.clone()],
        universe,
        &mut resolver,
    )
    .expect("bitmap audit should succeed");

    assert_eq!(
        resolve_count.get(),
        1,
        "shared out-of-universe subtree must be resolved and walked only once"
    );
    // Both roots are in `universe` and reachable from themselves.
    assert_eq!(bitmap_audit.reachable.len(), 2);
    assert_eq!(bitmap_audit.unreachable.len(), 0);
}

#[test]
fn test_unreachable_node_hashes_shares_subtrees_across_roots() {
    let key = b"dummy_server_key";

    // Same shared-child fixture used by
    // `test_walk_reachable_node_hashes_skips_shared_lazy_child_without_resolving`:
    // both roots reference `shared_leaf`, so it must never show up as
    // unreachable, and the resolver must only be asked to resolve it once
    // across the whole multi-root audit.
    let shared_leaf = rebuild_node(key, 1, 0, vec![(1_u64, 100_u64)], vec![]);
    let unique_leaf_a = rebuild_node(key, 1, 0, vec![(2_u64, 200_u64)], vec![]);
    // An orphan leaf that neither root references at all.
    let orphan_leaf = rebuild_node(key, 1, 0, vec![(4_u64, 400_u64)], vec![]);

    let shared_lazy = NodeRef::<u64, u64>::Lazy(shared_leaf.structural_hash);
    let unique_a_lazy = NodeRef::<u64, u64>::Lazy(unique_leaf_a.structural_hash);

    let root_a = rebuild_node(
        key,
        0,
        0b11,
        vec![],
        vec![shared_lazy.clone(), unique_a_lazy.clone()],
    );
    // root_b only references the shared child, wrapped so its own hash
    // differs from root_a's.
    let root_b = internal_root(key, 0, shared_lazy);

    let shared_resolve_count = core::cell::Cell::new(0_usize);
    let mut resolver = shared_leaf_resolver(
        shared_leaf.clone(),
        unique_leaf_a.clone(),
        None,
        &shared_resolve_count,
    );

    let universe = [
        root_a.structural_hash,
        root_b.structural_hash,
        shared_leaf.structural_hash,
        unique_leaf_a.structural_hash,
        orphan_leaf.structural_hash,
    ];

    let unreachable =
        crate::hamt::audit::unreachable_node_hashes([root_a, root_b], universe, &mut resolver)
            .expect("audit should succeed");

    assert_eq!(
        unreachable,
        vec![orphan_leaf.structural_hash],
        "only the never-referenced leaf should be reported unreachable"
    );
    assert_eq!(
        shared_resolve_count.get(),
        1,
        "the shared child must be resolved once across both roots, not once per root"
    );
}

#[test]
fn test_unreachable_node_hashes_empty_roots_reports_entire_universe() {
    let root = Arc::new(HamtNode::<u64, u64> {
        datamap: 1,
        nodemap: 0,
        leaves: vec![(1, 100)],
        children: vec![],
        structural_hash: [0xEE; 32],
    });
    let mut resolver = unreachable_resolver::<u64, u64>();

    let universe = [root.structural_hash];
    let unreachable = crate::hamt::audit::unreachable_node_hashes([], universe, &mut resolver)
        .expect("audit over an empty root set should still succeed");

    assert_eq!(
        unreachable, universe,
        "with no live roots, every node in the universe is a GC candidate"
    );
}

#[test]
fn test_unreachable_node_hashes_propagates_resolver_error_without_partial_result() {
    let LazyLeafChild {
        root, child: leaf, ..
    } = lazy_leaf_root_1();

    let mut resolver = |_hash: &StructuralHash| -> Result<Arc<HamtNode<u64, u64>>, &'static str> {
        Err("resolve failed")
    };

    let universe = [root.structural_hash, leaf.structural_hash];
    let err = crate::hamt::audit::unreachable_node_hashes([root], universe, &mut resolver)
        .expect_err(
        "resolver failure during the mark phase must propagate, not degrade to a partial answer",
    );
    assert_eq!(
        err,
        crate::hamt::HamtTraversalError::Resolve("resolve failed")
    );
}

// --- diff_hamt_nodes order-invariance -----------------------------------
//
// `diff_nodes` (src/hamt/delta.rs) derives three disjoint slot classes per
// bitmap (both/only_a/only_b) via bitwise set ops instead of a naive 0..32
// scan. Within a class, bits are still visited in ascending slot order (the
// `bits & bits.wrapping_neg()` / `bits &= bits.wrapping_sub(1)` idiom always
// peels the lowest set bit first), but the *classes* are now emitted one
// after another rather than interleaved by slot number the way a single
// 0..32 pass would. `added`/`removed` are documented as unordered Vecs
// (see delta.rs), but nothing previously pinned that down against a
// consumer that assumes slot-major order. These tests do.
//
// The oracle is built independently of `diff_nodes`'s bitmask shape: full
// leaf enumeration of both roots via `visit_entries` into `BTreeMap`s, then
// a plain key/value set difference. A shape-twin oracle (e.g. a naive
// 0..32 loop) would agree with `diff_nodes` on every bug they share, so it
// is deliberately not used.

/// Sorted `(key, value)` pairs for one side of a delta, using `u32` keys and
/// values so no signed/narrowing conversion is ever required against the
/// `usize`-based bit-scan indices in `diff_nodes` or the `usize`-based
/// `Rng::below`.
type DeltaEntries = alloc::vec::Vec<(u32, u32)>;

/// Enumerates every leaf of `root` into a `BTreeMap`, resolving lazy
/// children with `resolver`. Independent of `diff_nodes`'s traversal shape.
fn oracle_leaves<F>(
    root: &Arc<HamtNode<u32, u32>>,
    resolver: &mut F,
) -> alloc::collections::BTreeMap<u32, u32>
where
    F: FnMut(&StructuralHash) -> Result<Arc<HamtNode<u32, u32>>, core::convert::Infallible>,
{
    let mut out = alloc::collections::BTreeMap::new();
    root.visit_entries(resolver, &mut |k: &u32, v: &u32| {
        out.insert(*k, *v);
        Ok::<(), core::convert::Infallible>(())
    })
    .expect("infallible resolver cannot fail");
    out
}

/// Computes `added`/`removed` as sorted `(key, value)` vectors from the
/// oracle leaf maps, independent of `diff_hamt_nodes`'s emission order.
fn oracle_delta(
    a: &alloc::collections::BTreeMap<u32, u32>,
    b: &alloc::collections::BTreeMap<u32, u32>,
) -> (DeltaEntries, DeltaEntries) {
    let mut removed: DeltaEntries = a
        .iter()
        .filter(|(k, v)| b.get(k) != Some(v))
        .map(|(k, v)| (*k, *v))
        .collect();
    let mut added: DeltaEntries = b
        .iter()
        .filter(|(k, v)| a.get(k) != Some(v))
        .map(|(k, v)| (*k, *v))
        .collect();
    removed.sort_unstable();
    added.sort_unstable();
    (added, removed)
}

/// Asserts `diff_hamt_nodes`'s output matches the oracle as sorted multisets,
/// i.e. up to reordering only (no missing/extra/duplicated entries).
fn assert_delta_matches_oracle(root_a: &Arc<HamtNode<u32, u32>>, root_b: &Arc<HamtNode<u32, u32>>) {
    let mut infallible =
        |_hash: &StructuralHash| -> Result<Arc<HamtNode<u32, u32>>, core::convert::Infallible> {
            unreachable!("fixtures below contain no lazy nodes")
        };

    let leaves_a = oracle_leaves(root_a, &mut infallible);
    let leaves_b = oracle_leaves(root_b, &mut infallible);
    let (mut want_added, mut want_removed) = oracle_delta(&leaves_a, &leaves_b);

    let (mut got_added, mut got_removed) = diff_hamt_nodes(root_a, root_b, &mut infallible)
        .expect("diff_hamt_nodes should succeed against lazy-free fixtures");
    got_added.sort_unstable();
    got_removed.sort_unstable();
    want_added.sort_unstable();
    want_removed.sort_unstable();

    assert_eq!(got_added, want_added, "added set diverges from oracle");
    assert_eq!(
        got_removed, want_removed,
        "removed set diverges from oracle"
    );
}

#[test]
fn test_diff_hamt_nodes_leaf_subtree_transition() {
    let key = b"leaf_subtree_delta";
    let leaf_root = rebuild_node(key, 1, 0, vec![(1_u32, 10_u32)], vec![]);
    let child = rebuild_node(key, 0b11, 0, vec![(1_u32, 10_u32), (2_u32, 20_u32)], vec![]);
    let subtree_root = rebuild_node(key, 0, 1, vec![], vec![NodeRef::Resolved(child)]);

    assert_delta_matches_oracle(&leaf_root, &subtree_root);
    assert_delta_matches_oracle(&subtree_root, &leaf_root);

    let changed_child = rebuild_node(key, 0b11, 0, vec![(1_u32, 11_u32), (2_u32, 20_u32)], vec![]);
    let changed_root = rebuild_node(key, 0, 1, vec![], vec![NodeRef::Resolved(changed_child)]);
    assert_delta_matches_oracle(&leaf_root, &changed_root);
    assert_delta_matches_oracle(&changed_root, &leaf_root);

    // The leaf's key is absent from the subtree: the leaf is wholly removed
    // (or added) and every subtree entry belongs to the other side.
    let absent_child = rebuild_node(key, 0b11, 0, vec![(2_u32, 20_u32), (3_u32, 30_u32)], vec![]);
    let absent_root = rebuild_node(key, 0, 1, vec![], vec![NodeRef::Resolved(absent_child)]);
    assert_delta_matches_oracle(&leaf_root, &absent_root);
    assert_delta_matches_oracle(&absent_root, &leaf_root);
}

/// A single HAMT node deliberately built to straddle all three bitmask
/// classes at once, at both the datamap and the nodemap level, so a
/// slot-major (single 0..32 pass) consumer and a class-major
/// (both-then-only_a-then-only_b) consumer would disagree on order:
///
/// datamap slots: 0 (both, differing value), 1 (`only_a`), 2 (`only_b`)
/// nodemap slots: 3 (both, differing child), 4 (`only_a`), 5 (`only_b`)
#[test]
fn test_diff_hamt_nodes_boundary_straddling_class_order_invariant() {
    let key = b"order_invariance_boundary";

    let child_a_leaf = rebuild_node(key, 1, 0, vec![(30_u32, 3000_u32)], vec![]);
    let child_b_leaf = rebuild_node(key, 1, 0, vec![(31_u32, 3100_u32)], vec![]);
    let only_a_child = rebuild_node(key, 1, 0, vec![(40_u32, 4000_u32)], vec![]);
    let only_b_child = rebuild_node(key, 1, 0, vec![(50_u32, 5000_u32)], vec![]);

    // datamap slot 0: differing value (both classes) -> removed(0,100)/added(0,101)
    // datamap slot 1: only in A -> removed(1,200)
    // datamap slot 2: only in B -> added(2,300)
    // nodemap slot 3: differing child (both) -> removed(30,3000)/added(31,3100)
    // nodemap slot 4: only in A -> removed(40,4000)
    // nodemap slot 5: only in B -> added(50,5000)
    let root_a = rebuild_node(
        key,
        0b011,
        0b011 << 3,
        vec![(0_u32, 100_u32), (1_u32, 200_u32)],
        vec![
            NodeRef::Resolved(child_a_leaf.clone()),
            NodeRef::Resolved(only_a_child.clone()),
        ],
    );
    let root_b = rebuild_node(
        key,
        0b101,
        0b101 << 3,
        vec![(0_u32, 101_u32), (2_u32, 300_u32)],
        vec![
            NodeRef::Resolved(child_b_leaf.clone()),
            NodeRef::Resolved(only_b_child.clone()),
        ],
    );

    assert_delta_matches_oracle(&root_a, &root_b);
}

#[path = "../../tests/support/deterministic_rng.rs"]
mod deterministic_rng;
use deterministic_rng::Rng;

impl Rng {
    /// Returns a value in `0..n` using checked conversion rather than narrowing
    /// the generator output implicitly.
    fn below_u32(&mut self, n: u32) -> u32 {
        let r64 = self
            .next()
            .checked_rem(u64::from(n))
            .expect("no call site passes n = 0");
        u32::try_from(r64).expect("r64 < u64::from(n: u32), so it fits in u32")
    }
}

#[test]
fn test_diff_hamt_nodes_order_invariant_randomized() {
    let mut rng = Rng::new(0xD15C_0DE1);

    // Trials that actually build both roots and run the assertions. Collisions
    // are skipped *without* counting, so a run where many trials collide does
    // not trip the floor below.
    let mut completed = 0_u32;

    for trial in 0..500_u32 {
        let key = format!("order_invariance_random_{trial}");
        let key_bytes = key.as_bytes();

        let n_a = 1 + rng.below_u32(24);
        let n_b = 1 + rng.below_u32(24);
        let key_space = 40_u32;

        let entries_a: DeltaEntries = (0..n_a)
            .map(|_| (rng.below_u32(key_space), rng.below_u32(1000)))
            .collect();
        let entries_b: DeltaEntries = (0..n_b)
            .map(|_| (rng.below_u32(key_space), rng.below_u32(1000)))
            .collect();

        // Later entries for the same key win (build_hamt inserts in order),
        // so dedupe the same way for the oracle input.
        let mut map_a: alloc::collections::BTreeMap<u32, u32> = alloc::collections::BTreeMap::new();
        for (k, v) in entries_a.iter().copied() {
            map_a.insert(k, v);
        }
        let mut map_b: alloc::collections::BTreeMap<u32, u32> = alloc::collections::BTreeMap::new();
        for (k, v) in entries_b.iter().copied() {
            map_b.insert(k, v);
        }

        let root_a = build_hamt::<u32, u32, _>(key_bytes, entries_a);
        let root_b = build_hamt::<u32, u32, _>(key_bytes, entries_b);
        completed = completed.saturating_add(1);

        let mut infallible =
            |_hash: &StructuralHash| -> Result<Arc<HamtNode<u32, u32>>, core::convert::Infallible> {
                unreachable!("build_hamt fixtures contain no lazy nodes")
            };

        let (mut want_added, mut want_removed) = oracle_delta(&map_a, &map_b);
        let (mut got_added, mut got_removed) = diff_hamt_nodes(&root_a, &root_b, &mut infallible)
            .expect("diff_hamt_nodes should succeed against lazy-free random fixtures");

        got_added.sort_unstable();
        got_removed.sort_unstable();
        want_added.sort_unstable();
        want_removed.sort_unstable();

        assert_eq!(
            got_added, want_added,
            "trial {trial}: added set diverges from oracle"
        );
        assert_eq!(
            got_removed, want_removed,
            "trial {trial}: removed set diverges from oracle"
        );
    }

    // Most trials must actually build both roots and run the assertions
    // (collisions are skipped without counting). Small integer keys collide
    // in path-hash space relatively often at this key_space size, so the
    // floor is deliberately modest -- it only guards against a regression
    // where the assertions effectively never run.
    assert!(
        completed >= 20,
        "too few completed (non-colliding) trials: {completed} < 20"
    );
}

#[test]
fn test_refcount_table_apply_new_increments() {
    use crate::hamt::gc::RefcountTable;

    let hashes = root8_hashes();

    let mut table = RefcountTable::new();
    assert!(table.is_empty());
    table.apply_new(&hashes);

    for h in &hashes {
        assert_eq!(table.count(h), 1);
    }
    assert_eq!(table.len(), hashes.len());

    // Applying the same new_node_hashes twice (e.g. two roots that happen to
    // share the same subtree) accumulates, not overwrites.
    table.apply_new(&hashes);
    for h in &hashes {
        assert_eq!(table.count(h), 2);
    }
}

#[test]
fn test_refcount_table_apply_superseded_decrements_and_reports_zeroed() {
    use crate::hamt::gc::RefcountTable;

    let hashes = root8_hashes();

    let mut table = RefcountTable::new();
    table.apply_new(&hashes);

    let zeroed = table
        .apply_superseded(&hashes)
        .expect("decrementing exactly what was incremented must succeed");

    let mut zeroed_sorted = zeroed.clone();
    zeroed_sorted.sort_unstable();
    let mut hashes_sorted = hashes.clone();
    hashes_sorted.sort_unstable();
    assert_eq!(
        zeroed_sorted, hashes_sorted,
        "every hash incremented exactly once must reach zero and be reported"
    );
    assert!(
        table.is_empty(),
        "a fully-decremented table has nothing left tracked"
    );
}

#[test]
fn test_refcount_table_shared_hash_not_zeroed_by_one_of_two_referrers() {
    use crate::hamt::gc::RefcountTable;

    // Two roots sharing a subtree: incrementing for both, then superseding
    // only one, must not zero out the shared hash -- the other root still
    // references it. This is exactly the structural-sharing scenario the
    // module doc's "branching hazard" note warns about; this test covers the
    // case that note says a *linear-chain* diff+retire correctly handles
    // (the shared hash simply never appears in either side's superseded
    // list unless truly unreferenced).
    let key = b"dummy_server_key";
    let shared_entries: Vec<(u64, u64)> = (0_u64..8).map(|i| (i, i)).collect();
    let root_a = build_hamt(key, shared_entries.clone());
    let root_b = build_hamt(key, shared_entries);
    assert_eq!(
        root_a.structural_hash, root_b.structural_hash,
        "identical content must structurally share, matching this test's premise"
    );

    let hashes: Vec<StructuralHash> =
        crate::hamt::reachable_node_hashes(&root_a, &mut panic_resolver).expect("walk");

    let mut table = RefcountTable::new();
    // Both roots persisted: each contributes its own increments.
    table.apply_new(&hashes);
    table.apply_new(&hashes);
    for h in &hashes {
        assert_eq!(table.count(h), 2);
    }

    // root_a retired: decrement once. Nothing should zero -- root_b still
    // references every one of these hashes.
    let zeroed = table
        .apply_superseded(&hashes)
        .expect("decrementing one of two referrers must succeed");
    assert!(
        zeroed.is_empty(),
        "shared hashes must not be reported as GC candidates while root_b is still live"
    );
    for h in &hashes {
        assert_eq!(table.count(h), 1);
    }
}

#[test]
fn test_refcount_table_apply_superseded_underflow_is_atomic() {
    use crate::hamt::gc::{RefcountTable, RefcountUnderflow};
    use alloc::string::ToString;

    let key = b"dummy_server_key";
    let root = build_root(key, 64);
    let hashes = reachable_hashes(&root);
    assert!(hashes.len() >= 2, "need at least 2 hashes for this test");

    let mut table = RefcountTable::new();
    // Only increment the first hash -- the rest are untracked (count 0).
    table.apply_new(&hashes[..1]);

    let before = table.clone();
    let err = table
        .apply_superseded(&hashes)
        .expect_err("decrementing untracked hashes must fail, not silently no-op");
    assert!(matches!(err, RefcountUnderflow { .. }));
    assert_eq!(
        err.to_string(),
        "refcount underflow: decremented a hash with no tracked positive count \
         (missing or out-of-order apply_new, or a double decrement)"
    );

    // Atomicity: the tracked hash's count must be untouched, even though it
    // appeared earlier in `hashes` than the untracked ones that caused the
    // failure -- apply_superseded validates the whole batch before mutating
    // anything.
    assert_eq!(table.count(&hashes[0]), before.count(&hashes[0]));
    assert_eq!(table.len(), before.len());
}

#[test]
fn test_refcount_table_underflow_reports_first_hash_in_input_order() {
    use crate::hamt::gc::{RefcountTable, RefcountUnderflow};

    let key = b"ordered_underflow";
    let root = build_hamt(key, (0_u64..32).map(|i| (i, i)));
    let hashes = crate::hamt::reachable_node_hashes(&root, &mut panic_resolver).expect("walk");
    assert!(hashes.len() >= 2);

    let mut table = RefcountTable::new();
    table.apply_new(&[hashes[1]]);
    let err = table
        .apply_superseded(&[hashes[0], hashes[1]])
        .expect_err("the first hash is untracked");
    assert_eq!(err, RefcountUnderflow { hash: hashes[0] });
    assert_eq!(table.count(&hashes[1]), 1, "validation remains atomic");
}

#[test]
fn test_refcount_table_apply_superseded_repeated_hash_in_one_batch() {
    use crate::hamt::gc::RefcountTable;

    let key = b"dummy_server_key";
    let root = build_root(key, 4);
    let hash = root.structural_hash;

    let mut table = RefcountTable::new();
    table.apply_new(&[hash, hash, hash]); // count = 3

    // A batch that repeats the same hash twice should decrement it by 2, not
    // treat repeats as redundant.
    let zeroed = table
        .apply_superseded(&[hash, hash])
        .expect("2 decrements against a count of 3 must succeed");
    assert!(
        zeroed.is_empty(),
        "count should be 1, not zero, after this batch"
    );
    assert_eq!(table.count(&hash), 1);

    let zeroed = table
        .apply_superseded(&[hash])
        .expect("final decrement must succeed");
    assert_eq!(zeroed, vec![hash]);
    assert_eq!(table.count(&hash), 0);
}

#[test]
fn test_refcount_table_bootstrap_seeds_counts_per_occurrence() {
    use crate::hamt::gc::RefcountTable;

    let key = b"dummy_server_key";
    let root = build_root(key, 4);
    let hashes = reachable_hashes(&root);

    let mut table = RefcountTable::new();
    // Bootstrapping from 3 roots that all reference the same tree (as a
    // real caller would by walking each currently-live root and chaining
    // the results) must count each hash 3 times, not once.
    table.bootstrap(hashes.iter().copied());
    table.bootstrap(hashes.iter().copied());
    table.bootstrap(hashes.iter().copied());

    for h in &hashes {
        assert_eq!(table.count(h), 3);
    }
}

/// End-to-end: drive a real `RefcountTable` from a real
/// [`diff_node_hashes`] output across an actual HAMT mutation, and confirm
/// the result agrees with an independent full reachability walk -- the same
/// property [`assert_diff_is_gc_safe`] checks for `diff_node_hashes` itself,
/// now checked through the incremental table a caller would actually use.
#[test]
fn test_refcount_table_end_to_end_with_diff_node_hashes_matches_reachability() {
    use crate::hamt::gc::RefcountTable;
    use std::collections::BTreeSet;

    let key = b"dummy_server_key";
    let entries: Vec<(u64, u64)> = (0_u64..64).map(|i| (i, i.wrapping_mul(7))).collect();
    let root_a = build_hamt(key, entries);

    let mut resolver = unreachable_resolver();

    let (root_b, _displaced) =
        insert(&root_a, key, 1000_u64, 9999_u64, &mut resolver).expect("insert should succeed");

    let delta = crate::hamt::diff_node_hashes(&root_a, &root_b, &mut resolver)
        .expect("diff should succeed");

    // Bootstrap as if root_a already existed in the store.
    let root_a_hashes: Vec<StructuralHash> =
        crate::hamt::reachable_node_hashes(&root_a, &mut resolver).expect("walk root_a");
    let mut table = RefcountTable::new();
    table.bootstrap(root_a_hashes.iter().copied());

    // New root persisted: increment immediately (per the timing contract).
    table.apply_new(&delta.new_node_hashes);

    // Old root retired later, and root_b is its one and only live successor
    // here (a strict linear chain -- exactly the case the module doc allows
    // apply_superseded to be the sole decrement source for).
    let zeroed = table
        .apply_superseded(&delta.superseded_node_hashes)
        .expect("superseding root_a's own spine, which bootstrap seeded, must succeed");

    // Cross-check against an independent full walk: everything the table
    // reports as zeroed must be unreachable from root_b, and everything
    // still tracked with a nonzero count must be reachable from root_b.
    let reachable_b: BTreeSet<StructuralHash> =
        crate::hamt::reachable_node_hashes(&root_b, &mut resolver)
            .expect("walk root_b")
            .into_iter()
            .collect();

    for hash in &zeroed {
        assert!(
            !reachable_b.contains(hash),
            "a hash the table reports as GC-safe must not be reachable from the live root"
        );
    }
    for hash in &root_a_hashes {
        if reachable_b.contains(hash) {
            assert!(
                table.count(hash) > 0,
                "a hash still reachable from root_b must still have a positive tracked count"
            );
        }
    }

    // The debug-only hazard guard must accept this run: nothing zeroed is
    // reachable from any *other* live root (there are none besides root_b
    // here, so an empty "other roots" reachable set trivially passes).
    RefcountTable::debug_assert_zeroed_not_reachable_elsewhere(&zeroed, &crate::HashSet::default());
}

/// [`RefcountTable::debug_assert_zeroed_not_reachable_elsewhere`] must catch
/// the exact branching hazard the module docs describe: a hash reported
/// zeroed by `apply_superseded` that is still reachable from a different
/// live root should trip the guard rather than pass silently.
#[test]
#[cfg_attr(debug_assertions, should_panic(expected = "GC branching hazard"))]
fn test_refcount_debug_guard_catches_branching_hazard() {
    use crate::hamt::gc::RefcountTable;

    let key = b"dummy_server_key";
    let root = build_root(key, 8);
    let hashes = reachable_hashes(&root);
    assert_ne!(hashes.len(), 0);

    // Simulate: `apply_superseded` reported `hashes[0]` as zeroed, but it is
    // in fact still reachable from a different, still-live root (the
    // "forked resolution branch" case the module docs warn about).
    let zeroed = alloc::vec![hashes[0]];
    let mut other_live_roots_reachable = crate::HashSet::default();
    other_live_roots_reachable.insert(hashes[0]);

    // In release builds (`debug_assertions` off) this is a documented no-op;
    // the `cfg_attr` above only expects a panic when debug assertions are
    // compiled in.
    RefcountTable::debug_assert_zeroed_not_reachable_elsewhere(
        &zeroed,
        &other_live_roots_reachable,
    );
}

#[derive(Default)]
struct FakeNodeStore {
    storage: std::collections::HashMap<StructuralHash, Vec<u8>>,
    resolutions: std::cell::Cell<usize>,
}

impl FakeNodeStore {
    fn new() -> Self {
        Self::default()
    }

    fn store_tree<K: HamtCodec + Clone, V: HamtCodec + Clone>(
        &mut self,
        node: &Arc<HamtNode<K, V>>,
    ) {
        let bytes = PersistedInternalNode::from(node.as_ref()).encode_v1();
        self.storage.insert(node.structural_hash, bytes);
        for child in &node.children {
            if let NodeRef::Resolved(child_node) = child {
                self.store_tree(child_node);
            }
        }
    }

    fn resolver<'a, K, V>(
        &'a self,
        structural_key: &'a [u8],
    ) -> impl FnMut(&StructuralHash) -> Result<Arc<HamtNode<K, V>>, &'static str> + 'a
    where
        K: HamtCodec,
        V: HamtCodec,
    {
        |hash| {
            self.resolutions
                .set(self.resolutions.get().saturating_add(1));
            let bytes = self.storage.get(hash).ok_or("node missing in fake store")?;
            PersistedInternalNode::<K, V>::decode_v1_verified(bytes, structural_key, *hash)
                .map(Arc::new)
                .map_err(|_| "failed to verify persisted node")
        }
    }
}

#[test]
fn test_persist_mutation_rebuild_equivalence() {
    let key = b"prop_test_server_key";
    let mut state: std::collections::BTreeMap<u32, u64> = std::collections::BTreeMap::new();
    for i in 0..50 {
        state.insert(i, u64::from(i) * 10);
    }

    let mut current_root = build_hamt(key, state.clone());

    let mut no_resolver = unreachable_resolver::<u32, u64>();

    // Perform sequence of 100 pseudo-random mutations (inserts, updates, deletes)
    let mut rng_state: u64 = 0xdead_beef;
    let mut next_rnd = || -> u64 {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        rng_state
    };

    for _ in 0..100 {
        let op = next_rnd() % 3;
        let k = (next_rnd() % 100) as u32;
        let v = next_rnd() % 1000;

        let opt_val = if op == 0 {
            // Remove
            state.remove(&k);
            None
        } else {
            // Insert / Update
            state.insert(k, v);
            Some(v)
        };

        let (new_root, _, created) =
            persist_mutation(&current_root, key, k, opt_val, &mut no_resolver)
                .expect("persist_mutation must succeed");

        // Rebuild from scratch and assert identical structural hash
        let rebuilt_root = build_hamt(key, state.clone());
        assert_eq!(
            new_root.structural_hash, rebuilt_root.structural_hash,
            "incremental persist_mutation root must match from-scratch rebuild exactly"
        );

        if new_root.structural_hash == current_root.structural_hash {
            assert!(
                created.is_empty(),
                "noop mutation must produce zero created nodes"
            );
        } else {
            assert!(
                !created.is_empty(),
                "real state change must produce at least one created node"
            );
        }

        current_root = new_root;
    }
}

#[test]
fn test_lazy_resolver_mutation_and_resolution_bounds() {
    let key = b"lazy_resolver_test_key";
    let entries: Vec<(u32, u64)> = (0_u32..60_u32).map(|i| (i, u64::from(i) * 100)).collect();
    let resident_root = build_hamt(key, entries);

    let mut store = FakeNodeStore::new();
    store.store_tree(&resident_root);

    // Decode root node directly from store so all its children are NodeRef::Lazy
    let root_bytes = store
        .storage
        .get(&resident_root.structural_hash)
        .expect("root in store");
    let lazy_root = Arc::new(
        PersistedInternalNode::<u32, u64>::decode_v1_verified(
            root_bytes,
            key,
            resident_root.structural_hash,
        )
        .expect("verified decode root"),
    );

    let mut resident_resolver =
        |_h: &StructuralHash| -> Result<Arc<HamtNode<u32, u64>>, &'static str> {
            panic!("unexpected resolution on resident root")
        };

    // Mutate multiple keys to test both root leaves and child subtrees.
    let mut exercised_lazy_child = false;
    for target_key in [5_u32, 25_u32, 45_u32, 999_u32] {
        let new_val = Some(u64::from(target_key) * 999);

        let (res_new_root, res_disp, res_created) = persist_mutation(
            &resident_root,
            key,
            target_key,
            new_val,
            &mut resident_resolver,
        )
        .expect("resident persist_mutation succeeds");

        store.resolutions.set(0);
        let mut lazy_res = store.resolver(key);
        let (lazy_new_root, lazy_disp, lazy_created) =
            persist_mutation(&lazy_root, key, target_key, new_val, &mut lazy_res)
                .expect("lazy persist_mutation succeeds");

        // Invariant assertions
        assert_eq!(res_new_root.structural_hash, lazy_new_root.structural_hash);
        assert_eq!(res_disp, lazy_disp);
        assert_eq!(res_created.len(), lazy_created.len());

        let res_hashes: std::collections::BTreeSet<StructuralHash> =
            res_created.iter().map(|(h, _)| *h).collect();
        let lazy_hashes: std::collections::BTreeSet<StructuralHash> =
            lazy_created.iter().map(|(h, _)| *h).collect();
        assert_eq!(
            res_hashes, lazy_hashes,
            "created node sets must be identical"
        );

        // Resolver invocations must be bounded by trie depth (proves zero double resolution)
        assert!(
            store.resolutions.get() <= HAMT_MAX_DEPTH,
            "resolutions ({}) must be bounded by HAMT_MAX_DEPTH ({})",
            store.resolutions.get(),
            HAMT_MAX_DEPTH
        );
        exercised_lazy_child |= store.resolutions.get() > 0;
    }
    assert!(
        exercised_lazy_child,
        "fixture must exercise at least one lazy child resolution"
    );
}

#[test]
fn test_persist_chain_coverage() {
    let key = b"prop_chain_coverage_key";
    let prev_root = build_hamt(key, (0_u32..20_u32).map(|i| (i, u64::from(i) * 100)));

    let mut no_resolver = unreachable_resolver::<u32, u64>();

    let prev_reachable: std::collections::BTreeSet<StructuralHash> =
        reachable_node_hashes(&prev_root, &mut no_resolver)
            .expect("reachable prev")
            .into_iter()
            .collect();

    let mutations = vec![
        (5_u32, Some(555_u64)),
        (100_u32, Some(1000_u64)),
        (2_u32, None),
        (101_u32, Some(1010_u64)),
        (102_u32, Some(1020_u64)),
        (100_u32, None),
        (5_u32, Some(500_u64)), // revert to original value
    ];

    let steps = persist_chain(&prev_root, key, mutations, &mut no_resolver)
        .expect("persist_chain must succeed");

    assert_eq!(steps.len(), 7);

    let mut cumulative_created = prev_reachable;
    for (i, step) in steps.iter().enumerate() {
        for (hash, bytes) in &step.created {
            PersistedInternalNode::<u32, u64>::decode_v1_verified(bytes, key, *hash)
                .expect("created node must verify against its storage key");
            cumulative_created.insert(*hash);
        }

        // Chain coverage invariant: every node reachable from root_i must be present
        // in cumulative_created (union of created_j for j<=i and reachable(prev_root))
        let root_i_reachable =
            reachable_node_hashes(&step.root, &mut no_resolver).expect("reachable step");
        for hash in &root_i_reachable {
            assert!(
                cumulative_created.contains(hash),
                "step {i}: node {hash:?} reachable from root_{i} was not created in any prior step"
            );
        }
    }
}

#[test]
fn test_persist_chain_refcount_closure_with_retirement() {
    use crate::hamt::gc::RefcountTable;

    let key = b"prop_refcount_closure_key";
    let prev_root = build_hamt(key, (0_u32..10_u32).map(|i| (i, u64::from(i))));

    let mut no_resolver = unreachable_resolver::<u32, u64>();

    let mutations = vec![
        (1_u32, Some(100_u64)),
        (2_u32, Some(200_u64)),
        (3_u32, Some(300_u64)),
        (1_u32, Some(1_u64)), // revert
        (4_u32, None),
    ];

    let steps = persist_chain(&prev_root, key, mutations, &mut no_resolver).expect("persist_chain");

    let mut table = RefcountTable::new();

    // Initial root refcounts
    table.bootstrap(reachable_node_hashes(&prev_root, &mut no_resolver).expect("reachable"));

    // Apply per-step increments
    let mut all_created_hashes = Vec::new();
    for step in &steps {
        let step_hashes: Vec<StructuralHash> = step.created.iter().map(|(h, _)| *h).collect();
        table.apply_new(&step_hashes);
        all_created_hashes.extend(step_hashes);
    }

    let all_roots: Vec<Arc<HamtNode<u32, u64>>> = std::iter::once(prev_root.clone())
        .chain(steps.iter().map(|s| s.root.clone()))
        .collect();

    // Linearly retire root 0 (superseded by 1) and root 1 (superseded by 2)
    let delta_1 = diff_node_hashes(&all_roots[0], &all_roots[1], &mut no_resolver).expect("diff 1");
    let mut zeroed = table
        .apply_superseded(&delta_1.superseded_node_hashes)
        .expect("apply superseded 1");

    let delta_2 = diff_node_hashes(&all_roots[1], &all_roots[2], &mut no_resolver).expect("diff 2");
    zeroed.extend(
        table
            .apply_superseded(&delta_2.superseded_node_hashes)
            .expect("apply superseded 2"),
    );

    // Surviving roots: [2, 3, 4, 5]
    let surviving_roots = vec![
        all_roots[2].clone(),
        all_roots[3].clone(),
        all_roots[4].clone(),
        all_roots[5].clone(),
    ];

    let universe: Vec<StructuralHash> = reachable_node_hashes(&prev_root, &mut no_resolver)
        .expect("reachable")
        .into_iter()
        .chain(all_created_hashes)
        .collect();

    let audit =
        crate::hamt::audit::node_reachability_audit(surviving_roots, universe, &mut no_resolver)
            .expect("audit");

    // Invariant 1: Every node reachable from surviving roots MUST have positive count
    for hash in &audit.reachable {
        assert!(
            table.count(hash) > 0,
            "node {hash:?} reachable from surviving roots must have positive count"
        );
    }

    // Invariant 2: Every hash reported as a deletion candidate MUST be absent
    // from the full mark of all retained roots.
    assert!(
        !zeroed.is_empty(),
        "fixture must actually retire some nodes"
    );
    for hash in zeroed {
        assert!(
            audit.unreachable.contains(&hash),
            "zeroed node {hash:?} must be unreachable from every retained root"
        );
    }
}

#[test]
fn test_persist_chain_overwrite_then_revert() {
    let key = b"overwrite_revert_key";
    let root_0 = build_hamt(key, vec![(1_u32, 100_u64)]);

    let mut no_resolver = unreachable_resolver::<u32, u64>();

    let mutations = vec![
        (1_u32, Some(200_u64)), // Step 1: overwrite
        (1_u32, Some(100_u64)), // Step 2: revert to original
    ];

    let steps = persist_chain(&root_0, key, mutations, &mut no_resolver).expect("chain");
    assert_eq!(steps.len(), 2);

    assert_eq!(steps[0].displaced, Some(100_u64));
    assert_ne!(steps[0].root_hash, root_0.structural_hash);
    assert_ne!(steps[0].created.len(), 0);

    assert_eq!(steps[1].displaced, Some(200_u64));
    // Step 2 restored state to exact root_0
    assert_eq!(steps[1].root_hash, root_0.structural_hash);
    assert_eq!(
        steps[1].root.structural_hash, root_0.structural_hash,
        "reverting value must produce identical structural hash"
    );
}

#[test]
fn test_hamt_order_independence() {
    let key = b"order_independence_key";
    let entries_a: Vec<(u32, u64)> = (0_u32..40_u32).map(|i| (i, u64::from(i) * 3)).collect();

    // Deterministically permute entries
    let mut entries_b = entries_a.clone();
    entries_b.reverse();
    entries_b.swap(5, 20);
    entries_b.swap(10, 35);

    let root_a = build_hamt(key, entries_a);
    let root_b = build_hamt(key, entries_b);

    assert_eq!(
        root_a.structural_hash, root_b.structural_hash,
        "HAMT structural hash must be strictly independent of insertion order"
    );
}

#[test]
fn test_hamt_deep_split_mutation() {
    let key = b"deep_split_key";
    let mut root = build_hamt(key, vec![(1_u32, 100_u64)]);

    let mut no_resolver = unreachable_resolver::<u32, u64>();

    // Insert 100 entries to force multi-level trie branching at depth >= 2
    for i in 2..=100_u32 {
        let (new_root, _, created) =
            persist_mutation(&root, key, i, Some(u64::from(i) * 10), &mut no_resolver)
                .expect("persist mutation");
        assert_ne!(created.len(), 0);
        root = new_root;
    }

    assert!(
        root.nodemap.count_ones() > 0,
        "root must have child branches"
    );
}

#[test]
fn test_descend_level_batched_exact_lookup() {
    fn store_nodes(
        node: &Arc<HamtNode<u32, u64>>,
        storage: &mut std::collections::HashMap<StructuralHash, Vec<u8>>,
    ) {
        let bytes = PersistedInternalNode::from(node.as_ref()).encode_v1();
        storage.insert(node.structural_hash, bytes);
        for child in &node.children {
            if let NodeRef::Resolved(child_node) = child {
                store_nodes(child_node, storage);
            }
        }
    }

    let key = b"descend_level_key";
    let entries: Vec<(u32, u64)> = (0_u32..50_u32).map(|i| (i, u64::from(i) * 7)).collect();
    let root = build_hamt(key, entries.clone());

    let mut no_resolver = unreachable_resolver::<u32, u64>();

    // Collect all internal nodes encoded
    let _all_hashes = reachable_node_hashes(&root, &mut no_resolver).expect("reachable");
    let mut storage: std::collections::HashMap<StructuralHash, Vec<u8>> =
        std::collections::HashMap::new();

    store_nodes(&root, &mut storage);

    // Prepare requested keys: 50 present keys + 20 absent keys
    let mut requested_hashes = Vec::new();
    for i in 0_u32..70_u32 {
        requested_hashes.push(crate::hamt::key_path_hash(key, &i));
    }

    let mut found_map: std::collections::HashMap<KeyPathHash, u64> =
        std::collections::HashMap::new();
    let mut absent_set: std::collections::HashSet<KeyPathHash> = std::collections::HashSet::new();

    // Start level-synchronous descent from root
    let mut frontier: Vec<(StructuralHash, usize, Vec<KeyPathHash>)> =
        vec![(root.structural_hash, 0, requested_hashes)];

    while !frontier.is_empty() {
        let mut nodes_batch: Vec<(StructuralHash, &[u8], usize, &[KeyPathHash])> = Vec::new();
        let mut borrowed_node_bytes: Vec<&[u8]> = Vec::new();

        for (node_hash, _, _) in &frontier {
            let node_bytes = storage.get(node_hash).expect("node exists in storage");
            borrowed_node_bytes.push(node_bytes.as_slice());
        }

        for (i, (node_hash, depth, keys)) in frontier.iter().enumerate() {
            nodes_batch.push((*node_hash, borrowed_node_bytes[i], *depth, keys.as_slice()));
        }

        let result: DescendResult<u32, u64> =
            descend_level::<u32, u64>(key, &nodes_batch).expect("descend_level succeeds");

        for (h, _decoded_key, v) in result.found {
            assert!(
                found_map.insert(h, v).is_none(),
                "a path hash must not resolve to two values"
            );
        }
        for h in result.absent {
            absent_set.insert(h);
        }

        frontier = result
            .pending
            .into_iter()
            .map(|(child_hash, keys)| (child_hash, frontier[0].1 + 1, keys))
            .collect();
    }

    // Verify results
    assert_eq!(found_map.len(), 50, "all 50 present keys must be found");
    for (k, v) in &entries {
        let h = crate::hamt::key_path_hash(key, k);
        assert_eq!(found_map.get(&h), Some(v));
    }

    assert_eq!(
        absent_set.len(),
        20,
        "all 20 absent keys must be proven absent"
    );
    for k in 50_u32..70_u32 {
        let h = crate::hamt::key_path_hash(key, &k);
        assert!(absent_set.contains(&h));
    }
}

#[test]
fn test_descend_level_rejects_corruption() {
    let key = b"corrupt_test_key";
    let req_hash = crate::hamt::key_path_hash(key, &42_u32);

    // 1. Truncated buffer: returns Decode error
    let mut truncated_buf = v1_header_prefix();
    truncated_buf.push(0x00);
    let res = descend_level::<u32, u64>(key, &[([0; 32], &truncated_buf, 0, &[req_hash])]);
    assert!(matches!(res, Err(DescendError::Decode(_))));
    let decode_error = res.expect_err("truncated node must fail to decode");
    assert_eq!(
        format!("{decode_error}"),
        "hamt descend decode error: Buffer too short for v1 header"
    );

    // 2. Overlapping datamap & nodemap: returns Decode error
    let mut corrupt_header = v1_header_prefix(); // current node kind and version
    corrupt_header.extend_from_slice(&1_u32.to_le_bytes()); // datamap bit 0
    corrupt_header.extend_from_slice(&1_u32.to_le_bytes()); // nodemap bit 0 (overlap!)
    corrupt_header.extend_from_slice(&1_u32.to_le_bytes()); // leaves count 1
    corrupt_header.extend_from_slice(&1_u32.to_le_bytes()); // child count 1
    corrupt_header.extend_from_slice(&42_u32.to_le_bytes()); // leaf key
    corrupt_header.extend_from_slice(&100_u64.to_le_bytes()); // leaf val
    corrupt_header.extend_from_slice(&[0u8; 32]); // child hash
    let res2 = descend_level::<u32, u64>(key, &[([0; 32], &corrupt_header, 0, &[req_hash])]);
    assert!(matches!(res2, Err(DescendError::Decode(_))));

    // 3. A valid node returned for the wrong requested hash is corruption.
    let root = build_hamt(key, vec![(42_u32, 100_u64)]);
    let node_bytes = PersistedInternalNode::from(root.as_ref()).encode_v1();
    let wrong_hash = [0xff; 32];
    let res3 = descend_level::<u32, u64>(key, &[(wrong_hash, &node_bytes, 0, &[req_hash])]);
    assert!(matches!(res3, Err(DescendError::CorruptNode(_))));
    let corrupt_error = res3.expect_err("wrong node hash must be corruption");
    assert_eq!(
        format!("{corrupt_error}"),
        "hamt descend corrupt node: decoded node contents do not match requested node hash"
    );

    // 4. The persisted hash matches the requested hash, but the decoded
    // contents were altered after hashing.
    let mut corrupt_node = PersistedInternalNode::<u32, u64>::from(root.as_ref());
    corrupt_node.leaves[0].1 = 101;
    let corrupt_bytes = corrupt_node.encode_v1();
    let res4 = descend_level::<u32, u64>(
        key,
        &[(root.structural_hash, &corrupt_bytes, 0, &[req_hash])],
    );
    assert_eq!(
        res4,
        Err(DescendError::CorruptNode(
            "decoded node contents do not match requested node hash"
        ))
    );

    // 5. A valid node queried at the routing depth must be a collision bucket.
    let res5 = descend_level::<u32, u64>(
        key,
        &[(
            root.structural_hash,
            &node_bytes,
            HAMT_MAX_DEPTH,
            &[req_hash],
        )],
    );
    assert_eq!(
        res5,
        Err(DescendError::CorruptNode(
            "HAMT node shape is invalid at this depth"
        ))
    );
}

/// `descend_level` requires every entry in a single `nodes_and_keys` call to
/// share the same `depth` — mixing depths would merge requests from
/// different levels into one frontier and misroute subsequent lookups.
#[test]
fn test_descend_level_rejects_mixed_depth_batch() {
    let key = b"mixed_depth_key";
    let root = build_hamt(key, vec![(42_u32, 100_u64)]);
    let node_bytes = PersistedInternalNode::from(root.as_ref()).encode_v1();
    let req_hash = crate::hamt::key_path_hash(key, &42_u32);

    let res = descend_level::<u32, u64>(
        key,
        &[
            (root.structural_hash, &node_bytes, 0, &[req_hash]),
            (root.structural_hash, &node_bytes, 1, &[req_hash]),
        ],
    );
    assert_eq!(
        res,
        Err(DescendError::CorruptNode(
            "mixed-depth entries in a single descend_level call"
        ))
    );
}

/// `descend_level` validates that the decoded leaf key at a slot actually
/// routes to that slot under the caller's `key_hash_fn`. A node stored under
/// its own recomputed hash can still be malformed if its leaf key no longer
/// agrees with its bitmap slot; it must be rejected rather than silently
/// returning the wrong leaf or treating the requested key as absent.
#[test]
fn test_descend_level_rejects_leaf_routed_to_wrong_slot() {
    let key = b"wrong_slot_key";
    let root = build_hamt(key, vec![(42_u32, 100_u64)]);
    let original_slot = bucket_index(&crate::hamt::key_path_hash(key, &42_u32), 0);

    // Find a replacement leaf key that hashes to a *different* slot at depth 0.
    let mut wrong_key = 42_u32;
    loop {
        wrong_key += 1;
        if bucket_index(&crate::hamt::key_path_hash(key, &wrong_key), 0) != original_slot {
            break;
        }
    }

    // Swap the leaf key in place while retaining 42's original bitmap slot,
    // then use the tampered node's own recomputed storage hash. Verification
    // must pass so this exercises routing validation rather than a hash
    // mismatch.
    let mut corrupt_node = PersistedInternalNode::<u32, u64>::from(root.as_ref());
    corrupt_node.leaves[0].0 = wrong_key;
    let decoded_children: Vec<NodeRef<u32, u64>> = corrupt_node
        .child_hashes
        .iter()
        .copied()
        .map(NodeRef::Lazy)
        .collect();
    let recomputed_hash = HamtNode::compute_structural_hash(
        key,
        corrupt_node.datamap,
        corrupt_node.nodemap,
        &corrupt_node.leaves,
        &decoded_children,
    );
    let corrupt_bytes = corrupt_node.encode_v1();

    let req_hash = crate::hamt::key_path_hash(key, &42_u32);
    let res = descend_level::<u32, u64>(key, &[(recomputed_hash, &corrupt_bytes, 0, &[req_hash])]);
    assert_eq!(
        res,
        Err(DescendError::CorruptNode("leaf routed to wrong slot"))
    );
}

// ---------------------------------------------------------------------------
// Colliding-pair fixture
// ---------------------------------------------------------------------------

/// Structural key for the colliding-pair fixture. Routing is keyed by the
/// structural key, so the pinned pair only has this shape under this one.
const COLLISION_FIXTURE_KEY: &[u8] = b"colliding-pair-fixture";

/// Pinned `u64` keys whose routing hashes share their first
/// [`COLLISION_FIXTURE_SHARED_DEPTH`] 5-bit levels: slots 19, 31, 8, 12, then
/// diverge at depth 4 (slots 6 and 2).
///
/// The pair was mined with [`collision_fixture_generator`]; it is committed so
/// the shape assertions below do not depend on hashing at test time.
const COLLISION_FIXTURE_PAIR: (u64, u64) = (0, 462_225);
const COLLISION_FIXTURE_SHARED_DEPTH: usize = 4;

/// The number of leading 5-bit routing levels `a` and `b` have in common.
fn routing_shared_depth(a: &StructuralHash, b: &StructuralHash) -> usize {
    (0..HAMT_MAX_DEPTH)
        .take_while(|depth| bucket_index(a, *depth) == bucket_index(b, *depth))
        .count()
}

/// Regenerates [`COLLISION_FIXTURE_PAIR`] if the routing codec changes.
///
/// Ignored by design: mining is cheap (about 2^20 keyed hashes for four
/// levels) but pointless on every test run. Run explicitly with:
///
/// ```text
/// cargo test --release --lib collision_fixture_generator -- --ignored --nocapture
/// ```
#[test]
#[ignore = "generator: mines a routing-colliding pair; the result is pinned in COLLISION_FIXTURE_PAIR"]
fn collision_fixture_generator() {
    let first = COLLISION_FIXTURE_PAIR.0;
    let first_hash = leaf_hash_for_key(COLLISION_FIXTURE_KEY, first);
    for candidate in first.saturating_add(1)..50_000_000 {
        let hash = leaf_hash_for_key(COLLISION_FIXTURE_KEY, candidate);
        if routing_shared_depth(&first_hash, &hash) == COLLISION_FIXTURE_SHARED_DEPTH {
            assert_eq!(
                (first, candidate),
                COLLISION_FIXTURE_PAIR,
                "routing changed: update COLLISION_FIXTURE_PAIR to ({first}, {candidate})"
            );
            return;
        }
    }
    panic!("no colliding pair found within the search budget");
}

/// Asserts a node and its whole subtree re-encode byte-for-byte after a decode,
/// and that every node verifies against its own structural hash.
fn assert_reencodes_stably<K, V>(node: &Arc<HamtNode<K, V>>, structural_key: &[u8])
where
    K: HamtCodec + PartialEq + Clone + core::fmt::Debug,
    V: HamtCodec + PartialEq + Clone + core::fmt::Debug,
{
    let persisted = PersistedInternalNode::from(node.as_ref());
    let bytes = persisted.encode_v1();
    let decoded = PersistedInternalNode::<K, V>::decode_v1_unverified(&bytes)
        .expect("persisted node must decode");
    assert_eq!(decoded, persisted, "decoded node must equal its source");
    assert_eq!(decoded.encode_v1(), bytes, "re-encoding must be stable");

    let verified = PersistedInternalNode::<K, V>::decode_v1_verified(
        &bytes,
        structural_key,
        node.structural_hash,
    )
    .expect("node must verify under its own structural hash");
    assert_eq!(verified.structural_hash, node.structural_hash);
    assert_eq!(verified.datamap, node.datamap);
    assert_eq!(verified.nodemap, node.nodemap);
    assert_eq!(verified.leaves, node.leaves);

    for child in &node.children {
        if let NodeRef::Resolved(child_node) = child {
            assert_reencodes_stably(child_node, structural_key);
        }
    }
}

#[test]
fn test_colliding_pair_fixture_shape_routing_and_reencoding() {
    let (first, second) = COLLISION_FIXTURE_PAIR;
    let first_hash = leaf_hash_for_key(COLLISION_FIXTURE_KEY, first);
    let second_hash = leaf_hash_for_key(COLLISION_FIXTURE_KEY, second);

    // The committed pair really collides through real, default routing.
    assert_eq!(
        routing_shared_depth(&first_hash, &second_hash),
        COLLISION_FIXTURE_SHARED_DEPTH
    );
    assert_ne!(
        bucket_index(&first_hash, COLLISION_FIXTURE_SHARED_DEPTH),
        bucket_index(&second_hash, COLLISION_FIXTURE_SHARED_DEPTH)
    );

    let root = build_hamt(COLLISION_FIXTURE_KEY, [(first, 10_u64), (second, 20_u64)]);

    // A shared path of d levels is d internal nodes with one child each plus
    // the node where the keys diverge, which holds both leaves: d + 1 nodes.
    assert_eq!(root.leaves.len(), 0, "root must not hold leaves");
    assert_eq!(root.datamap, 0);
    assert_eq!(root.nodemap.count_ones(), 1);
    assert_eq!(manual_node_count(&root), COLLISION_FIXTURE_SHARED_DEPTH + 1);

    // Walk the chain explicitly, checking the observed shape at each level
    // rather than trusting a formula.
    let mut node = root.clone();
    for depth in 0..COLLISION_FIXTURE_SHARED_DEPTH {
        assert_eq!(node.datamap, 0, "depth {depth} must not hold leaves");
        assert_eq!(
            node.nodemap.count_ones(),
            1,
            "depth {depth} must have exactly one child"
        );
        assert_eq!(node.children.len(), 1);
        match &node.children[0] {
            NodeRef::Resolved(child) => node = child.clone(),
            NodeRef::Lazy(_) => panic!("freshly built trees are fully resolved"),
        }
    }
    assert_eq!(node.leaves.len(), 2, "both leaves share the final node");
    assert_eq!(node.datamap.count_ones(), 2);
    assert_eq!(node.nodemap, 0);
    assert_eq!(
        node.leaves,
        vec![(second, 20), (first, 10)],
        "leaves are stored in ascending slot order"
    );

    assert_eq!(root.get(COLLISION_FIXTURE_KEY, &first), Some(&10));
    assert_eq!(root.get(COLLISION_FIXTURE_KEY, &second), Some(&20));
    assert_eq!(root.get(COLLISION_FIXTURE_KEY, &1), None);

    assert_reencodes_stably(&root, COLLISION_FIXTURE_KEY);
}

#[test]
fn test_colliding_pair_fixture_delete_and_rebuild() {
    let (first, second) = COLLISION_FIXTURE_PAIR;
    let root = build_hamt(COLLISION_FIXTURE_KEY, [(first, 10_u64), (second, 20_u64)]);

    let mut resolver = unreachable_resolver();
    let (after_remove, displaced, _created) = persist_mutations(
        &root,
        COLLISION_FIXTURE_KEY,
        vec![(second, None)],
        &mut resolver,
    )
    .expect("removing one colliding key must succeed");

    assert_eq!(displaced, vec![Some(20)]);
    assert_eq!(after_remove.get(COLLISION_FIXTURE_KEY, &second), None);
    assert_eq!(after_remove.get(COLLISION_FIXTURE_KEY, &first), Some(&10));

    // Removing one half of the pair collapses the shared chain back to a
    // single leaf root, identical to building that state from scratch.
    assert_eq!(manual_node_count(&after_remove), 1);
    let rebuilt_single = build_hamt(COLLISION_FIXTURE_KEY, [(first, 10_u64)]);
    assert_eq!(after_remove.structural_hash, rebuilt_single.structural_hash);
    assert_reencodes_stably(&after_remove, COLLISION_FIXTURE_KEY);

    // Rebuilding the pair is order-independent and matches the original root.
    let rebuilt_pair = build_hamt(COLLISION_FIXTURE_KEY, [(second, 20_u64), (first, 10_u64)]);
    assert_eq!(rebuilt_pair.structural_hash, root.structural_hash);
    assert_eq!(
        manual_node_count(&rebuilt_pair),
        COLLISION_FIXTURE_SHARED_DEPTH + 1
    );
    assert_reencodes_stably(&rebuilt_pair, COLLISION_FIXTURE_KEY);
}
