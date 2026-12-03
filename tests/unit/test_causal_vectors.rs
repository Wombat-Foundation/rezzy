//! Cross-implementation MSC4511 causal-multiproof vectors.
//!
//! The committed JSON file is generated deterministically here. Set
//! `UPDATE_CAUSAL_VECTORS=1` to rewrite it. `gomatrixcrypto` consumes the
//! same file in its own test suite.

use rezzy::merkle::causal::{
    apply_insert, verify_multiproof_for_keys, verify_multiproof_queries, verify_proof,
    CausalMultiproof, CausalProof, CausalQueryKind, CausalSet, MultiproofQuery, ProofStep,
    ProofTerminal,
};
use rezzy::merkle::Hash;
use rezzy::{JsonObject, JsonValue};
use std::{env, fmt::Write as _, fs, path::PathBuf};

const UPDATE_ENV: &str = "UPDATE_CAUSAL_VECTORS";

fn key(byte: u8) -> Hash {
    [byte; 32]
}

const CAUSAL_LEAF_TAG: &[u8] = b"msc4511:causal-leaf:blake3:v1";
const CAUSAL_BRANCH_TAG: &[u8] = b"msc4511:causal-branch:blake3:v1";

/// Mirrors `merkle::hash_parts` for synthetic commitments that no real set
/// can produce (a count at `u64::MAX`).
fn hash_segments(parts: &[&[u8]]) -> Hash {
    let total: usize = parts.iter().map(|part| part.len()).sum();
    assert!(total <= 256, "synthetic hash stays on the one-shot path");
    let mut buffer = Vec::with_capacity(total);
    for part in parts {
        buffer.extend_from_slice(part);
    }
    *blake3::hash(&buffer).as_bytes()
}

fn hex(hash: &Hash) -> String {
    let mut out = String::with_capacity(64);
    for byte in hash {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0, "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|index| {
            let end = index.checked_add(2).expect("hex chunk");
            u8::from_str_radix(&text[index..end], 16).unwrap()
        })
        .collect()
}

#[derive(Clone, Copy)]
enum Expect {
    Valid,
    Invalid(&'static str),
}

struct ApplyInsert {
    key: Hash,
    parent_root: Hash,
    parent_count: u64,
    expected: Result<(Hash, u64), &'static str>,
}

struct Case {
    name: &'static str,
    set_keys: Vec<Hash>,
    root: Hash,
    count: u64,
    queries: Vec<MultiproofQuery>,
    proof: Vec<u8>,
    expect: Expect,
    apply_insert: Option<ApplyInsert>,
}

fn query(key: Hash, kind: CausalQueryKind) -> MultiproofQuery {
    MultiproofQuery { key, kind }
}

fn valid_case(name: &'static str, set_keys: Vec<Hash>, queries: Vec<MultiproofQuery>) -> Case {
    let set = CausalSet::from_keys(set_keys.iter().copied());
    let proof = set.multiproof(&queries).unwrap().encode().unwrap();
    Case {
        name,
        set_keys,
        root: set.root(),
        count: set.count(),
        queries,
        proof,
        expect: Expect::Valid,
        apply_insert: None,
    }
}

fn invalid_case(
    name: &'static str,
    queries: &[(Hash, u8)],
    root: &Raw,
    expect: &'static str,
) -> Case {
    Case {
        name,
        set_keys: vec![],
        root: [0_u8; 32],
        count: 0,
        queries: queries
            .iter()
            .filter_map(|(key, kind)| match kind {
                0 => Some(MultiproofQuery {
                    key: *key,
                    kind: CausalQueryKind::Inclusion,
                }),
                1 => Some(MultiproofQuery {
                    key: *key,
                    kind: CausalQueryKind::NonInclusion,
                }),
                _ => None,
            })
            .collect(),
        proof: raw_proof(queries, root),
        expect: Expect::Invalid(expect),
        apply_insert: None,
    }
}

fn build_valid_cases() -> Vec<Case> {
    let zero = [0_u8; 32];
    let mut bit255 = zero;
    bit255[31] = 0x01;
    let mut diverging = zero;
    diverging[0] = 0x40;
    let mut nested_query = zero;
    nested_query[0] = 0x60;
    let mut shallow = zero;
    shallow[0] = 0x80;

    let mut cases = Vec::new();

    // Valid single-key and multi-key shapes.
    let empty_queries = vec![query(key(0xA1), CausalQueryKind::NonInclusion)];
    let mut empty = valid_case("empty-set-non-inclusion", vec![], empty_queries);
    empty.apply_insert = Some(ApplyInsert {
        key: key(0xA1),
        parent_root: [
            0x16, 0xb6, 0x38, 0x38, 0xcc, 0xdc, 0x48, 0xd3, 0x48, 0x06, 0xe8, 0xa4, 0xee, 0xca,
            0xa8, 0x73, 0x63, 0x4e, 0xa6, 0xee, 0x43, 0xd0, 0x16, 0xb3, 0x4b, 0x28, 0xaa, 0x68,
            0x12, 0x79, 0xbc, 0xa6,
        ],
        parent_count: 0,
        expected: Ok((CausalSet::empty().insert(key(0xA1)).root(), 1)),
    });
    cases.push(empty);

    cases.push(valid_case(
        "single-key-inclusion",
        vec![zero],
        vec![query(zero, CausalQueryKind::Inclusion)],
    ));

    let mut foreign = valid_case(
        "single-key-foreign-leaf-bit255",
        vec![zero],
        vec![query(bit255, CausalQueryKind::NonInclusion)],
    );
    foreign.apply_insert = Some(ApplyInsert {
        key: bit255,
        parent_root: CausalSet::from_keys([zero]).root(),
        parent_count: 1,
        expected: Ok((CausalSet::from_keys([zero]).insert(bit255).root(), 2)),
    });
    cases.push(foreign);

    cases.push(valid_case(
        "shared-leaf-two-queries",
        vec![zero],
        vec![
            query(zero, CausalQueryKind::Inclusion),
            query(bit255, CausalQueryKind::NonInclusion),
        ],
    ));

    cases.push(valid_case(
        "two-keys-bit255",
        vec![zero, bit255],
        vec![
            query(zero, CausalQueryKind::Inclusion),
            query(bit255, CausalQueryKind::Inclusion),
        ],
    ));

    let mut root_diverged = valid_case(
        "root-diverged-branch",
        vec![zero, bit255],
        vec![query(diverging, CausalQueryKind::NonInclusion)],
    );
    root_diverged.apply_insert = Some(ApplyInsert {
        key: diverging,
        parent_root: CausalSet::from_keys([zero, bit255]).root(),
        parent_count: 2,
        expected: Ok((
            CausalSet::from_keys([zero, bit255])
                .insert(diverging)
                .root(),
            3,
        )),
    });
    cases.push(root_diverged);

    cases.push(valid_case(
        "nested-diverged-branch",
        vec![zero, diverging, shallow],
        vec![query(nested_query, CausalQueryKind::NonInclusion)],
    ));

    let mixed_keys = vec![zero, diverging, shallow, key(0xC0)];
    cases.push(valid_case(
        "mixed-q5",
        mixed_keys.clone(),
        vec![
            query(zero, CausalQueryKind::Inclusion),
            query(key(0x20), CausalQueryKind::NonInclusion),
            query(nested_query, CausalQueryKind::NonInclusion),
            query(key(0xA0), CausalQueryKind::NonInclusion),
            query(key(0xC0), CausalQueryKind::Inclusion),
        ],
    ));

    cases.push(valid_case(
        "shared-empty-terminal",
        vec![],
        vec![
            query(key(0x11), CausalQueryKind::NonInclusion),
            query(key(0x22), CausalQueryKind::NonInclusion),
            query(key(0x33), CausalQueryKind::NonInclusion),
        ],
    ));

    cases
}

fn build_invalid_cases() -> Vec<Case> {
    let mut cases = build_header_cases();
    cases.extend(build_structure_cases());
    cases.extend(build_limit_cases());
    cases.extend(build_size_cases());
    cases.extend(build_mutation_cases());
    cases.extend(build_apply_insert_cases());
    cases
}

fn build_header_cases() -> Vec<Case> {
    // Single-fault decode rejections.
    let mut cases = vec![invalid_case("no-queries", &[], &Raw::Empty, "NoQueries")];
    cases.push(Case {
        name: "too-many-queries",
        set_keys: vec![],
        root: [0_u8; 32],
        count: 0,
        queries: vec![],
        proof: vec![0x04, 0x01],
        expect: Expect::Invalid("TooManyQueries"),
        apply_insert: None,
    });
    cases.push(invalid_case(
        "unsorted-queries",
        &[(key(0xB2), 1), (key(0xA1), 1)],
        &Raw::Empty,
        "UnsortedQueries",
    ));
    cases.push(invalid_case(
        "duplicate-query",
        &[(key(0xA1), 1), (key(0xA1), 1)],
        &Raw::Empty,
        "DuplicateQuery",
    ));
    cases.push(invalid_case(
        "invalid-query-tag",
        &[(key(0xA1), 2)],
        &Raw::Empty,
        "InvalidTag",
    ));
    cases.push(invalid_case(
        "invalid-node-tag",
        &[(key(0xA1), 0)],
        &Raw::Opaque(0x05),
        "InvalidTag",
    ));
    cases.push(Case {
        name: "truncated-header",
        set_keys: vec![],
        root: [0_u8; 32],
        count: 0,
        queries: vec![],
        proof: vec![0x00, 0x01],
        expect: Expect::Invalid("Truncated"),
        apply_insert: None,
    });
    cases
}

fn build_structure_cases() -> Vec<Case> {
    let zero = [0_u8; 32];
    let mut diverging = zero;
    diverging[0] = 0x40;
    let mut shallow = zero;
    shallow[0] = 0x80;
    let mut cases = vec![invalid_case(
        "nested-empty",
        &[(key(0xA1), 0)],
        &Raw::Internal {
            depth: 0,
            left: Box::new(Raw::Empty),
            right: Box::new(Raw::Leaf(key(0xA1))),
        },
        "NestedEmpty",
    )];
    cases.push(invalid_case(
        "zero-count",
        &[(key(0xA1), 0)],
        &Raw::Internal {
            depth: 0,
            left: Box::new(Raw::Witness(key(0x55), 0)),
            right: Box::new(Raw::Leaf(key(0xA1))),
        },
        "ZeroCount",
    ));
    cases.push(invalid_case(
        "count-overflow",
        &[(diverging, 1)],
        &Raw::Internal {
            depth: 0,
            left: Box::new(Raw::Diverged {
                depth: 2,
                prefix: zero,
                left: key(0x55),
                left_count: u64::MAX,
                right: key(0x66),
                right_count: 1,
            }),
            right: Box::new(Raw::Witness(key(0x77), 1)),
        },
        "CountOverflow",
    ));
    // A nested branch that no query enters is non-minimal even though every
    // node is well formed.
    cases.push(invalid_case(
        "non-minimal-empty-branch",
        &[(key(0x80), 0), (key(0xC0), 0)],
        &Raw::Internal {
            depth: 0,
            left: Box::new(Raw::Internal {
                depth: 1,
                left: Box::new(Raw::Leaf(zero)),
                right: Box::new(Raw::Witness(key(0x55), 1)),
            }),
            right: Box::new(Raw::Internal {
                depth: 1,
                left: Box::new(Raw::Leaf(key(0x80))),
                right: Box::new(Raw::Witness(key(0x66), 1)),
            }),
        },
        "NonMinimal",
    ));
    // A Witness is opaque, so a query routed to it cannot be proved.
    cases.push(invalid_case(
        "non-minimal-witness-with-queries",
        &[(zero, 0)],
        &Raw::Internal {
            depth: 0,
            left: Box::new(Raw::Witness(key(0x55), 1)),
            right: Box::new(Raw::Leaf(key(0x80))),
        },
        "NonMinimal",
    ));
    // Two non-Witness children whose known prefixes disagree above the split.
    cases.push(invalid_case(
        "prefix-mismatch-children-disagree",
        &[(key(0x01), 0), (key(0xC0), 0)],
        &Raw::Internal {
            depth: 1,
            left: Box::new(Raw::Leaf(key(0x01))),
            right: Box::new(Raw::Leaf(key(0xC0))),
        },
        "PrefixMismatch",
    ));
    // A nested branch must be strictly deeper than its parent.
    cases.push(invalid_case(
        "internal-depth-not-increasing",
        &[(key(0x01), 0)],
        &Raw::Internal {
            depth: 0,
            left: Box::new(Raw::Internal {
                depth: 0,
                left: Box::new(Raw::Leaf(key(0x01))),
                right: Box::new(Raw::Leaf(key(0x02))),
            }),
            right: Box::new(Raw::Witness(key(0x77), 1)),
        },
        "InvalidDepth",
    ));
    cases
}

fn size_keys() -> (Hash, Hash) {
    let zero = [0_u8; 32];
    let mut shallow = zero;
    shallow[0] = 0x80;
    (zero, shallow)
}

fn build_limit_cases() -> Vec<Case> {
    let (zero, shallow) = size_keys();
    let mut cases = Vec::new();
    cases.push(invalid_case(
        "invalid-depth",
        &[(key(0xA1), 0)],
        &raw_internal(256, Raw::Leaf(key(0xA1)), Raw::Witness(key(0x55), 1)),
        "InvalidDepth",
    ));
    cases.push(invalid_case(
        "invalid-divergence-adjacent",
        &[(key(0x20), 1)],
        &Raw::Internal {
            depth: 0,
            left: Box::new(Raw::Diverged {
                depth: 1,
                prefix: zero,
                left: key(0x55),
                left_count: 1,
                right: key(0x66),
                right_count: 1,
            }),
            right: Box::new(Raw::Witness(key(0x77), 1)),
        },
        "InvalidDivergence",
    ));
    cases.push(invalid_case(
        "invalid-divergence-query",
        &[(zero, 1)],
        &Raw::Diverged {
            depth: 8,
            prefix: zero,
            left: key(0x55),
            left_count: 1,
            right: key(0x66),
            right_count: 1,
        },
        "InvalidDivergence",
    ));
    cases.push(invalid_case(
        "unmasked-prefix",
        &[(key(0xA1), 1)],
        &Raw::Diverged {
            depth: 1,
            prefix: {
                let mut prefix = zero;
                prefix[0] = 0x40;
                prefix
            },
            left: key(0x55),
            left_count: 1,
            right: key(0x66),
            right_count: 1,
        },
        "UnmaskedPrefix",
    ));
    cases.push(invalid_case(
        "prefix-mismatch-wrong-side",
        &[(shallow, 0)],
        &Raw::Internal {
            depth: 0,
            left: Box::new(Raw::Leaf(shallow)),
            right: Box::new(Raw::Witness(key(0x55), 1)),
        },
        "PrefixMismatch",
    ));
    cases.push(invalid_case(
        "non-minimal-two-witnesses",
        &[(key(0xA1), 1)],
        &Raw::Internal {
            depth: 0,
            left: Box::new(Raw::Witness(key(0x55), 1)),
            right: Box::new(Raw::Witness(key(0x66), 1)),
        },
        "NonMinimal",
    ));
    cases.push(invalid_case(
        "claim-mismatch-inclusion-on-foreign-leaf",
        &[(zero, 0)],
        &Raw::Leaf(key(0x01)),
        "ClaimMismatch",
    ));
    cases
}

fn build_size_cases() -> Vec<Case> {
    let (zero, shallow) = size_keys();
    let mut cases = Vec::new();
    cases.push(invalid_case(
        "too-large-terminals",
        &[(zero, 0)],
        &raw_internal(0, Raw::Leaf(zero), Raw::Leaf(shallow)),
        "TooLarge",
    ));
    cases.push(Case {
        name: "too-large-body",
        set_keys: vec![],
        root: [0_u8; 32],
        count: 0,
        queries: vec![],
        proof: {
            let mut bytes = vec![0_u8; 11_419];
            bytes[..2].copy_from_slice(&1_u16.to_be_bytes());
            bytes
        },
        expect: Expect::Invalid("TooLarge"),
        apply_insert: None,
    });
    cases
}

fn build_mutation_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    // Mutations of a valid encoding.
    {
        let base = valid_case(
            "trailing-bytes-base",
            vec![key(0xA1)],
            vec![query(key(0xA1), CausalQueryKind::Inclusion)],
        );
        let mut trailing = base.proof.clone();
        trailing.push(0);
        cases.push(Case {
            name: "trailing-bytes",
            set_keys: base.set_keys.clone(),
            root: base.root,
            count: base.count,
            queries: base.queries.clone(),
            proof: trailing,
            expect: Expect::Invalid("TrailingBytes"),
            apply_insert: None,
        });
        let mut mismatch = base.proof.clone();
        let offset = 2_usize
            .checked_add(base.queries.len().saturating_mul(33))
            .expect("query header offset");
        let declared = u32::from_be_bytes([
            mismatch[offset],
            mismatch[offset.checked_add(1).expect("offset")],
            mismatch[offset.checked_add(2).expect("offset")],
            mismatch[offset.checked_add(3).expect("offset")],
        ]);
        mismatch[offset..offset.checked_add(4).expect("offset")]
            .copy_from_slice(&declared.saturating_add(1).to_be_bytes());
        cases.push(Case {
            name: "node-count-mismatch",
            set_keys: base.set_keys,
            root: base.root,
            count: base.count,
            queries: base.queries,
            proof: mismatch,
            expect: Expect::Invalid("NodeCountMismatch"),
            apply_insert: None,
        });

        let encoded_key = key(0xA1);
        let substituted_key = key(0xB2);
        let encoded = valid_case(
            "query-mismatch-base",
            vec![encoded_key],
            vec![query(encoded_key, CausalQueryKind::Inclusion)],
        );
        cases.push(Case {
            name: "query-mismatch",
            set_keys: encoded.set_keys,
            root: encoded.root,
            count: encoded.count,
            queries: vec![query(substituted_key, CausalQueryKind::Inclusion)],
            proof: encoded.proof,
            expect: Expect::Invalid("QueryMismatch"),
            apply_insert: None,
        });
    }

    cases
}

fn build_apply_insert_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    // `apply_insert` parent mismatch.
    {
        let case = valid_case(
            "apply-insert-parent-mismatch",
            vec![key(0xA1)],
            vec![query(key(0xB2), CausalQueryKind::NonInclusion)],
        );
        let mut case = case;
        case.apply_insert = Some(ApplyInsert {
            key: key(0xB2),
            parent_root: [0_u8; 32],
            parent_count: case.count,
            expected: Err("ParentMismatch"),
        });
        cases.push(case);
    }

    // `apply_insert` rejects an inclusion proof for the inserted key.
    {
        let present = key(0xA1);
        let mut case = valid_case(
            "apply-insert-claim-mismatch",
            vec![present],
            vec![query(present, CausalQueryKind::Inclusion)],
        );
        case.apply_insert = Some(ApplyInsert {
            key: present,
            parent_root: case.root,
            parent_count: case.count,
            expected: Err("ClaimMismatch"),
        });
        cases.push(case);
    }

    // A single-key decode rejects a multiproof with more than one query.
    {
        let first = key(0xA1);
        let second = key(0xB2);
        let mut case = valid_case(
            "apply-insert-query-mismatch",
            vec![first, second],
            vec![
                query(first, CausalQueryKind::Inclusion),
                query(second, CausalQueryKind::Inclusion),
            ],
        );
        case.apply_insert = Some(ApplyInsert {
            key: first,
            parent_root: case.root,
            parent_count: case.count,
            expected: Err("QueryMismatch"),
        });
        cases.push(case);
    }

    // A verified parent at the count ceiling overflows when the inserted key
    // adds one more member. No real set can reach this count, so build the
    // commitment directly; the proof is still a canonical q = 1 multiproof.
    {
        let absent = [0_u8; 32];
        let mut foreign = absent;
        foreign[31] = 0x01;
        let sibling_count = u64::MAX - 1;
        let sibling_hash = [0xA5_u8; 32];
        let terminal_hash = hash_segments(&[CAUSAL_LEAF_TAG, &foreign]);
        let parent_root = hash_segments(&[
            CAUSAL_BRANCH_TAG,
            &0_u16.to_be_bytes(),
            &[],
            &terminal_hash,
            &1_u64.to_be_bytes(),
            &sibling_hash,
            &sibling_count.to_be_bytes(),
        ]);
        let proof = CausalProof {
            steps: vec![ProofStep {
                depth: 0,
                sibling_hash,
                sibling_count,
            }],
            terminal: ProofTerminal::ForeignLeaf { key: foreign },
        };
        let encoded = proof
            .encode(&absent, CausalQueryKind::NonInclusion)
            .unwrap();
        cases.push(Case {
            name: "apply-insert-count-overflow",
            set_keys: vec![],
            root: parent_root,
            count: u64::MAX,
            queries: vec![query(absent, CausalQueryKind::NonInclusion)],
            proof: encoded,
            expect: Expect::Valid,
            apply_insert: Some(ApplyInsert {
                key: absent,
                parent_root,
                parent_count: u64::MAX,
                expected: Err("CountOverflow"),
            }),
        });
    }

    cases
}

fn verify_case(
    decoded: &CausalMultiproof,
    queries: &[MultiproofQuery],
    root: Hash,
    count: u64,
) -> Result<bool, rezzy::merkle::causal::MultiproofError> {
    let verdict = verify_multiproof_queries(decoded, queries, root, count)?;
    let keys: Vec<Hash> = queries.iter().map(|query| query.key).collect();
    let by_keys = verify_multiproof_for_keys(decoded, &keys, root, count)?;
    assert_eq!(verdict, by_keys, "query and key-only verifiers disagree");
    Ok(verdict)
}

fn build_cases() -> Vec<Case> {
    let mut cases = build_valid_cases();
    cases.extend(build_invalid_cases());
    cases
}

fn run_case(case: &Case) {
    match case.expect {
        Expect::Valid => {
            let decoded = CausalMultiproof::decode(&case.proof).unwrap();
            assert_eq!(decoded.queries, case.queries, "{} queries", case.name);
            assert!(
                verify_case(&decoded, &case.queries, case.root, case.count).unwrap(),
                "{} did not verify",
                case.name
            );
            assert!(!verify_case(&decoded, &case.queries, [0_u8; 32], case.count).unwrap());
            if case.count < u64::MAX {
                assert!(!verify_case(
                    &decoded,
                    &case.queries,
                    case.root,
                    case.count.saturating_add(1)
                )
                .unwrap());
            }

            if case.queries.len() == 1 {
                let query = case.queries[0];
                let proof = CausalProof::decode(&case.proof, &query.key, query.kind).unwrap();
                assert!(
                    verify_proof(&query.key, query.kind, &proof, case.root, case.count).unwrap()
                );
            }
        }
        Expect::Invalid(expected) => {
            let actual = match CausalMultiproof::decode(&case.proof) {
                Err(error) => format!("{error:?}"),
                Ok(decoded) => match verify_case(&decoded, &case.queries, case.root, case.count) {
                    Err(error) => format!("{error:?}"),
                    Ok(verdict) => panic!("{} unexpectedly returned {verdict:?}", case.name),
                },
            };
            assert_eq!(actual, expected, "{}", case.name);
        }
    }

    if let Some(insert) = &case.apply_insert {
        let query = case.queries[0];
        let actual = match CausalProof::decode(&case.proof, &query.key, query.kind) {
            Ok(proof) => apply_insert(&insert.key, &proof, insert.parent_root, insert.parent_count)
                .map_err(|error| format!("{error:?}")),
            Err(error) => Err(format!("{error:?}")),
        };
        match &insert.expected {
            Ok(expected) => assert_eq!(actual.unwrap(), *expected, "{}", case.name),
            Err(expected) => assert_eq!(actual.unwrap_err(), *expected, "{}", case.name),
        }
    }
}

fn fixture_json(cases: &[Case]) -> String {
    let mut root = JsonObject::new();
    root.insert(
        "format".to_string(),
        JsonValue::from("msc4511-causal-multiproof-vectors"),
    );
    root.insert("version".to_string(), JsonValue::from(1_u64));
    // The expected-error strings in `cases` are the errors returned by this
    // entry point, not by the key-only verifier.
    root.insert(
        "error_source".to_string(),
        JsonValue::from("verify_multiproof_queries"),
    );
    let mut json_cases = Vec::with_capacity(cases.len());
    for case in cases {
        let mut object = JsonObject::new();
        object.insert("name".to_string(), JsonValue::from(case.name));
        let keys: Vec<JsonValue> = case
            .set_keys
            .iter()
            .map(|key| JsonValue::from(hex(key)))
            .collect();
        object.insert("set_keys_hex".to_string(), JsonValue::Array(keys));
        object.insert("root_hex".to_string(), JsonValue::from(hex(&case.root)));
        object.insert("count".to_string(), JsonValue::from(case.count));
        let queries: Vec<JsonValue> = case
            .queries
            .iter()
            .map(|query| {
                let mut item = JsonObject::new();
                item.insert("key_hex".to_string(), JsonValue::from(hex(&query.key)));
                item.insert(
                    "kind".to_string(),
                    JsonValue::from(match query.kind {
                        CausalQueryKind::Inclusion => "inclusion",
                        CausalQueryKind::NonInclusion => "non_inclusion",
                    }),
                );
                JsonValue::Object(item)
            })
            .collect();
        object.insert("queries".to_string(), JsonValue::Array(queries));
        object.insert(
            "proof_hex".to_string(),
            JsonValue::from(hex_bytes(&case.proof)),
        );
        object.insert(
            "expect".to_string(),
            JsonValue::from(match case.expect {
                Expect::Valid => "valid".to_string(),
                Expect::Invalid(error) => format!("invalid:{error}"),
            }),
        );
        if let Some(insert) = &case.apply_insert {
            let mut apply = JsonObject::new();
            apply.insert("key_hex".to_string(), JsonValue::from(hex(&insert.key)));
            apply.insert(
                "parent_root_hex".to_string(),
                JsonValue::from(hex(&insert.parent_root)),
            );
            apply.insert(
                "parent_count".to_string(),
                JsonValue::from(insert.parent_count),
            );
            match &insert.expected {
                Ok((root, count)) => {
                    apply.insert("expected_root_hex".to_string(), JsonValue::from(hex(root)));
                    apply.insert("expected_count".to_string(), JsonValue::from(*count));
                }
                Err(error) => {
                    apply.insert("expect_error".to_string(), JsonValue::from(*error));
                }
            }
            object.insert("apply_insert".to_string(), JsonValue::Object(apply));
        }
        json_cases.push(JsonValue::Object(object));
    }
    root.insert("cases".to_string(), JsonValue::Array(json_cases));
    let mut text = rezzy::json::write_string_pretty(&JsonValue::Object(root)).unwrap();
    text.push('\n');
    text
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

fn vector_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/msc4511-causal-multiproof.json")
}

#[test]
fn causal_multiproof_vectors_match_the_fixture() {
    let cases = build_cases();
    for case in &cases {
        run_case(case);
    }

    let generated = fixture_json(&cases);
    let path = vector_path();
    if env::var_os(UPDATE_ENV).is_some() {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, &generated).unwrap();
    }
    let committed = fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "read {}: {error}; run with {UPDATE_ENV}=1 to generate",
            path.display()
        )
    });
    assert_eq!(committed, generated, "regenerate with {UPDATE_ENV}=1");
}

#[test]
fn causal_multiproof_fixture_round_trips() {
    let text = fs::read_to_string(vector_path()).unwrap();
    let parsed = JsonValue::parse(&text).unwrap();
    let JsonValue::Object(object) = parsed else {
        panic!("fixture is not an object");
    };
    assert_eq!(
        object.get("format").and_then(JsonValue::as_str),
        Some("msc4511-causal-multiproof-vectors")
    );
    let Some(JsonValue::Array(cases)) = object.get("cases") else {
        panic!("fixture has no cases");
    };
    assert!(!cases.is_empty());
    for case in cases {
        run_json_case(case);
    }
}

fn json_array<'a>(value: &'a JsonValue, field: &str) -> &'a [JsonValue] {
    let JsonValue::Array(items) = value
        .get(field)
        .unwrap_or_else(|| panic!("missing {field}"))
    else {
        panic!("{field} is not an array");
    };
    items
}

fn json_u64(value: &JsonValue, field: &str) -> u64 {
    value
        .get(field)
        .and_then(JsonValue::as_u64)
        .unwrap_or_else(|| panic!("missing {field}"))
}

fn json_str<'a>(value: &'a JsonValue, field: &str) -> &'a str {
    value
        .get(field)
        .and_then(JsonValue::as_str)
        .unwrap_or_else(|| panic!("missing {field}"))
}

fn json_hash(value: &JsonValue, field: &str) -> Hash {
    let bytes = unhex(json_str(value, field));
    assert_eq!(bytes.len(), 32, "{field}");
    let mut hash = [0_u8; 32];
    hash.copy_from_slice(&bytes);
    hash
}

fn run_json_case(value: &JsonValue) {
    let name = json_str(value, "name");
    let proof_bytes = unhex(json_str(value, "proof_hex"));
    let root = json_hash(value, "root_hex");
    let count = json_u64(value, "count");
    let expect = json_str(value, "expect");
    let queries: Vec<MultiproofQuery> = json_array(value, "queries")
        .iter()
        .map(|query| {
            let kind = match json_str(query, "kind") {
                "inclusion" => CausalQueryKind::Inclusion,
                "non_inclusion" => CausalQueryKind::NonInclusion,
                other => panic!("{name}: unknown kind {other}"),
            };
            MultiproofQuery {
                key: json_hash(query, "key_hex"),
                kind,
            }
        })
        .collect();

    if let Some(expected) = expect.strip_prefix("invalid:") {
        let actual = match CausalMultiproof::decode(&proof_bytes) {
            Err(error) => format!("{error:?}"),
            Ok(decoded) => match verify_case(&decoded, &queries, root, count) {
                Err(error) => format!("{error:?}"),
                Ok(verdict) => panic!("{name} unexpectedly returned {verdict:?}"),
            },
        };
        assert_eq!(actual, expected, "{name}");
    } else {
        assert_eq!(expect, "valid", "{name}");
        let decoded = CausalMultiproof::decode(&proof_bytes).unwrap();
        assert_eq!(decoded.queries, queries, "{name}");
        assert!(
            verify_case(&decoded, &queries, root, count).unwrap(),
            "{name}"
        );
        assert!(!verify_case(&decoded, &queries, [0_u8; 32], count).unwrap());
        if count < u64::MAX {
            assert!(!verify_case(&decoded, &queries, root, count.saturating_add(1)).unwrap());
        }
        if queries.len() == 1 {
            let query = queries[0];
            let proof = CausalProof::decode(&proof_bytes, &query.key, query.kind).unwrap();
            assert!(verify_proof(&query.key, query.kind, &proof, root, count).unwrap());
        }
    }

    let Some(apply) = value.get("apply_insert") else {
        return;
    };
    let query = queries[0];
    let actual = match CausalProof::decode(&proof_bytes, &query.key, query.kind) {
        Ok(proof) => apply_insert(
            &json_hash(apply, "key_hex"),
            &proof,
            json_hash(apply, "parent_root_hex"),
            json_u64(apply, "parent_count"),
        )
        .map_err(|error| format!("{error:?}")),
        Err(error) => Err(format!("{error:?}")),
    };
    if let Some(expected) = apply.get("expect_error").and_then(JsonValue::as_str) {
        assert_eq!(actual.unwrap_err(), expected, "{name}");
    } else {
        assert_eq!(
            actual.unwrap(),
            (
                json_hash(apply, "expected_root_hex"),
                json_u64(apply, "expected_count")
            ),
            "{name}"
        );
    }
}

#[derive(Clone)]
enum Raw {
    Empty,
    Leaf(Hash),
    Witness(Hash, u64),
    Diverged {
        depth: u16,
        prefix: Hash,
        left: Hash,
        left_count: u64,
        right: Hash,
        right_count: u64,
    },
    Internal {
        depth: u16,
        left: Box<Raw>,
        right: Box<Raw>,
    },
    Opaque(u8),
}

fn raw_internal(depth: u16, left: Raw, right: Raw) -> Raw {
    Raw::Internal {
        depth,
        left: Box::new(left),
        right: Box::new(right),
    }
}

impl Raw {
    fn node_count(&self) -> u32 {
        match self {
            Self::Internal { left, right, .. } => 1_u32
                .saturating_add(left.node_count())
                .saturating_add(right.node_count()),
            _ => 1,
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Empty => out.push(0x00),
            Self::Leaf(key) => {
                out.push(0x01);
                out.extend_from_slice(key);
            }
            Self::Witness(hash, count) => {
                out.push(0x02);
                out.extend_from_slice(hash);
                out.extend_from_slice(&count.to_be_bytes());
            }
            Self::Diverged {
                depth,
                prefix,
                left,
                left_count,
                right,
                right_count,
            } => {
                out.push(0x03);
                out.extend_from_slice(&depth.to_be_bytes());
                out.extend_from_slice(&prefix[..usize::from(*depth).div_ceil(8)]);
                out.extend_from_slice(left);
                out.extend_from_slice(&left_count.to_be_bytes());
                out.extend_from_slice(right);
                out.extend_from_slice(&right_count.to_be_bytes());
            }
            Self::Internal { depth, left, right } => {
                out.push(0x04);
                out.extend_from_slice(&depth.to_be_bytes());
                left.write(out);
                right.write(out);
            }
            Self::Opaque(tag) => out.push(*tag),
        }
    }
}

fn raw_proof(queries: &[(Hash, u8)], root: &Raw) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&u16::try_from(queries.len()).unwrap().to_be_bytes());
    for (key, kind) in queries {
        out.extend_from_slice(key);
        out.push(*kind);
    }
    out.extend_from_slice(&root.node_count().to_be_bytes());
    root.write(&mut out);
    out
}
