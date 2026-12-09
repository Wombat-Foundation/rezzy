use rezzy::unstable::msc4511::merkle::causal::{
    verify_causal_inclusion, verify_causal_non_inclusion, verify_multiproof_for_keys, CausalProof,
    CausalQueryKind, CausalSet, MultiproofQuery, ProofError,
};
use rezzy::unstable::msc4511::merkle::Hash;

fn key(byte: u8) -> Hash {
    [byte; 32]
}

/// Asserts that `proof` verifies as inclusion of `key` against `root`/`count`,
/// and that the same proof is rejected when checked as non-inclusion.
pub(crate) fn assert_inclusion_claim(proof: &CausalProof, key: &Hash, root: Hash, count: u64) {
    assert!(verify_causal_inclusion(key, proof, root, count).unwrap());
    assert_eq!(
        verify_causal_non_inclusion(key, proof, root, count).unwrap_err(),
        ProofError::ClaimMismatch
    );
}

/// Asserts that `proof` verifies as non-inclusion of `key` against
/// `root`/`count`, and that the same proof is rejected when checked as
/// inclusion.
pub(crate) fn assert_non_inclusion_claim(proof: &CausalProof, key: &Hash, root: Hash, count: u64) {
    assert!(verify_causal_non_inclusion(key, proof, root, count).unwrap());
    assert_eq!(
        verify_causal_inclusion(key, proof, root, count).unwrap_err(),
        ProofError::ClaimMismatch
    );
}

fn set(keys: &[Hash]) -> CausalSet {
    keys.iter()
        .fold(CausalSet::empty(), |acc, k| acc.insert(*k))
}

#[test]
fn empty_causal_set_root_and_count() {
    let empty = CausalSet::empty();
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(
        empty.root(),
        [
            0x16, 0xb6, 0x38, 0x38, 0xcc, 0xdc, 0x48, 0xd3, 0x48, 0x06, 0xe8, 0xa4, 0xee, 0xca,
            0xa8, 0x73, 0x63, 0x4e, 0xa6, 0xee, 0x43, 0xd0, 0x16, 0xb3, 0x4b, 0x28, 0xaa, 0x68,
            0x12, 0x79, 0xbc, 0xa6,
        ]
    );
    assert_eq!(
        empty.root(),
        rezzy::unstable::msc4511::merkle::causal::empty_root()
    );
}

#[test]
fn roots_are_order_independent_and_union_matches_rebuild() {
    let a = key(0xa1);
    let b = key(0xb2);
    let c = key(0xc3);

    let forward = set(&[a, b, c]);
    let backward = set(&[c, b, a]);
    assert_eq!(forward.root(), backward.root());
    assert_eq!(forward.count(), 3);

    let union = set(&[a]).union(&set(&[b])).union(&set(&[c]));
    assert_eq!(union.root(), forward.root());
    assert_eq!(union.count(), 3);

    let multiway = CausalSet::union_all(&[set(&[a]), set(&[b]), set(&[c])]);
    assert_eq!(multiway.root(), forward.root());
    assert_eq!(multiway.count(), 3);
}

#[test]
fn inclusion_and_non_inclusion_proofs_round_trip() {
    let member = key(0x11);
    let other = key(0x22);
    let absent = key(0x33);
    let causal = set(&[member, other]);
    let (root, count) = (causal.root(), causal.count());

    let proof = causal.prove(&member);
    assert_inclusion_claim(&proof, &member, root, count);

    let proof = causal.prove(&absent);
    assert_non_inclusion_claim(&proof, &absent, root, count);
    assert_eq!(
        verify_causal_non_inclusion(&absent, &proof, root, count + 1),
        Ok(false)
    );
}

#[test]
fn tampered_inclusion_proof_does_not_verify() {
    let member = key(0x44);
    let causal = set(&[member, key(0x55)]);
    let mut proof = causal.prove(&member);
    proof.steps[0].sibling_hash[0] ^= 1;
    assert_eq!(
        verify_causal_inclusion(&member, &proof, causal.root(), causal.count()),
        Ok(false)
    );
}

#[test]
fn multiproof_binds_keys_and_claims() {
    let members = [key(0x61), key(0x62)];
    let absent = [key(0x71), key(0x72)];
    let causal = set(&members);
    let keys: Vec<Hash> = members.iter().chain(absent.iter()).copied().collect();

    let proof = causal.multiproof_for_keys(&keys).unwrap();
    assert!(verify_multiproof_for_keys(&proof, &keys, causal.root(), causal.count()).unwrap());

    let queries: Vec<MultiproofQuery> = proof.queries.clone();
    assert_eq!(queries.len(), 4);
    assert_eq!(
        queries[0].kind,
        CausalQueryKind::Inclusion,
        "sorted members come first"
    );

    let mut wrong = keys.clone();
    wrong.push(key(0x73));
    assert!(verify_multiproof_for_keys(&proof, &wrong, causal.root(), causal.count()).is_err());
}

#[test]
fn from_predecessors_includes_parents_and_ids() {
    let parent = set(&[key(0x81), key(0x82)]);
    let id = key(0x83);
    let actual = CausalSet::from_predecessors(core::slice::from_ref(&parent), &[id]);
    let expected = parent.insert(id);
    assert_eq!(actual.root(), expected.root());
    assert_eq!(actual.count(), 3);
}
