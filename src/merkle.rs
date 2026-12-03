//! MSC4511 Merkleized event-metadata primitives.

use alloc::{format, string::String, vec::Vec};
use core::fmt;

use crate::json::Value;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

#[cfg(test)]
#[path = "../support/merkle_keys.rs"]
mod merkle_keys;

/// BLAKE3 digest size (32 bytes) used by MSC4511.
pub const HASH_SIZE: usize = 32;

const LEAF_DST: &[u8] = b"msc4511:leaf:blake3:v1";
const NODE_DST: &[u8] = b"msc4511:node:blake3:v1";
const ROOT_DST: &[u8] = b"msc4511:root:blake3:v1";

/// A 32-byte BLAKE3 digest.
pub type Hash = [u8; HASH_SIZE];

/// A Merkle root that nobody has signed.
///
/// Some root-computing functions in this crate return this wrapper
/// ([`header_root`], [`causal::CausalSet::unsigned_root`],
/// [`crate::state::merkle::StateMap::unsigned_root`]); others return a bare
/// [`type@Hash`] ([`root`], [`causal::CausalSet::root`],
/// [`crate::state::merkle::StateMap::root`]). The wrapper exists so a caller at a return site that
/// produces `UnsignedRoot` is reminded that the value is only a *proof* of
/// anything when it is either (a) folded into an `event_root` an event's
/// sender actually signed (a true MSC4511C Part C proof), or (b) signed
/// after the fact by whoever computed it, standing behind it as a responder
/// (a Part B attestation -- see `crate::signing::attest` when the
/// `signing-consensus` feature is enabled). Neither case is automatic: this type
/// exists so a caller cannot accidentally hand a bare computed root to code
/// that presents it as authoritative without having gone through one of
/// those two steps.
///
/// A root computed over event IDs from a room that never adopted MSC4511C
/// (any room in existence today) can *never* reach case (a) -- nothing signs
/// a `causal_set`/`state_root` field on those events. It can still reach
/// case (b): sign this value yourself via `crate::signing::attest::sign_attestation`
/// and the result is a real, checkable claim -- just a Part B one, only as
/// trustworthy as that one signer, not a room-participant-committed
/// guarantee.
///
/// Callers who receive a root over federation should prefer
/// [`causal::verify_causal_inclusion`] /
/// [`crate::state::merkle::verify_inclusion`] only after confirming
/// the root's provenance (e.g. extracted from a signature-checked event).
/// A bare `Hash` passed to a verifier proves nothing about who stands
/// behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnsignedRoot(pub Hash);

impl UnsignedRoot {
    /// Unwraps the raw digest.
    #[must_use]
    pub const fn into_inner(self) -> Hash {
        self.0
    }
}

impl From<Hash> for UnsignedRoot {
    fn from(hash: Hash) -> Self {
        Self(hash)
    }
}

/// Errors returned by MSC4511 Merkle and canonical JSON operations.
#[derive(Debug, PartialEq, Eq)]
pub enum MerkleError {
    EmptyFieldName,
    InvalidFieldName,
    DuplicateField(String),
    FieldNotFound(String),
    NoLeaves,
    IntegerRange,
    UnsupportedNumber,
}

impl fmt::Display for MerkleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyFieldName => f.write_str("merkle: empty field name"),
            Self::InvalidFieldName => f.write_str("merkle: invalid field name"),
            Self::DuplicateField(name) => write!(f, "merkle: duplicate field: {name}"),
            Self::FieldNotFound(name) => write!(f, "merkle: field not found: {name}"),
            Self::NoLeaves => f.write_str("merkle: no leaves"),
            Self::IntegerRange => f.write_str("canonical json integer out of range"),
            Self::UnsupportedNumber => f.write_str("unsupported canonical json number"),
        }
    }
}

impl core::error::Error for MerkleError {}

/// One named metadata value. The value is Matrix Canonical JSON encoded before hashing.
pub struct Field {
    pub name: String,
    pub value: Value,
}

impl Field {
    /// Creates a named field from its name and JSON value.
    #[must_use]
    pub fn new(name: impl Into<String>, value: Value) -> Self {
        Self {
            name: name.into(),
            value,
        }
    }
}

/// Fields committed by [`header_root`].
///
/// `sender_localpart` and `sender_domain` are committed as independent leaves
/// (rather than a single combined `sender` leaf) so that a proof can disclose
/// and verify the sending server's identity without disclosing the sender's
/// localpart.
pub struct Header {
    pub room_id: String,
    pub sender_localpart: String,
    pub sender_domain: String,
    pub event_type: String,
    pub state_key: Option<String>,
    pub redacts: Option<String>,
    pub depth: i64,
    pub origin_server_ts: i64,
}

/// Typed wrapper for the `prev_events` component hash in [`event_root`].
#[derive(Clone, Copy)]
pub struct PrevEventsHash(pub Hash);

/// Typed wrapper for the `auth_events` component hash in [`event_root`].
#[derive(Clone, Copy)]
pub struct AuthEventsHash(pub Hash);

/// Typed wrapper for the `state_predecessors_hash` component in [`event_root`].
///
/// MSC4511C computes this over `prev_state_events` when the room version
/// defines State DAGs, and over `prev_events` otherwise.
#[derive(Clone, Copy)]
pub struct StatePredecessorsHash(pub Hash);

/// Typed wrapper for the event header root component in [`event_root`].
#[derive(Clone, Copy)]
pub struct EventHeaderRoot(pub Hash);

/// Typed wrapper for the `content` component hash in [`event_root`].
#[derive(Clone, Copy)]
pub struct ContentHash(pub Hash);

/// Typed wrapper for the `other_signed_fields` component hash in [`event_root`].
#[derive(Clone, Copy)]
pub struct OtherSignedFieldsHash(pub Hash);

struct Leaf {
    name: String,
    hash: Hash,
}

/// Matrix Canonical JSON encoding used for MSC4511 leaf values.
///
/// # Errors
///
/// Returns [`MerkleError::IntegerRange`] when an integer is outside Matrix's
/// exactly representable range, or [`MerkleError::UnsupportedNumber`] for
/// non-integer JSON numbers.
pub fn canonical_json(value: &Value) -> Result<Vec<u8>, MerkleError> {
    crate::json::to_canonical_bytes(value).map_err(|error| match error {
        crate::json::CanonicalError::IntegerOutOfRange => MerkleError::IntegerRange,
        crate::json::CanonicalError::NonIntegerNumber => MerkleError::UnsupportedNumber,
    })
}

/// Computes BLAKE3("msc4511:leaf:blake3:v1" || `field_name` || "\x00" ||
/// `canonical_value`).
///
/// # Errors
///
/// Returns [`MerkleError::EmptyFieldName`] if `field_name` is empty, or
/// [`MerkleError::InvalidFieldName`] if it contains invalid bytes (for example a NUL byte).
pub fn leaf_hash(field_name: &str, canonical_value: &[u8]) -> Result<Hash, MerkleError> {
    validate_field_name(field_name)?;
    Ok(leaf_hash_unchecked(field_name.as_bytes(), canonical_value))
}

/// Computes the MSC4511 leaf hash for a field name supplied as raw UTF-8 bytes.
///
/// This is the validation boundary for callers that receive field names before
/// converting them to [`str`] or [`String`].
///
/// # Errors
///
/// Returns [`MerkleError::EmptyFieldName`] when `field_name` is empty, or
/// [`MerkleError::InvalidFieldName`] when it is not valid UTF-8.
pub fn leaf_hash_bytes(field_name: &[u8], canonical_value: &[u8]) -> Result<Hash, MerkleError> {
    validate_field_name_bytes(field_name)?;
    Ok(leaf_hash_unchecked(field_name, canonical_value))
}

/// Computes one top-level event-root component with the standard leaf construction.
///
/// # Errors
///
/// Returns a [`MerkleError`] if the field name is invalid or `value` cannot be
/// encoded as Matrix Canonical JSON.
pub fn component_hash(field_name: &str, value: &Value) -> Result<Hash, MerkleError> {
    validate_field_name(field_name)?;
    let canonical = canonical_json(value)?;
    Ok(leaf_hash_unchecked(field_name.as_bytes(), &canonical))
}

/// Computes the `redacted_content_hash` leaf for MSC4511's `content_hash`
/// split: the leaf hash of the event body fields that survive redaction.
///
/// # Errors
///
/// Returns a [`MerkleError`] if `value` cannot be canonically encoded.
pub fn redacted_content_hash(value: &Value) -> Result<Hash, MerkleError> {
    component_hash("redacted_content", value)
}

/// Computes the `redactable_content_hash` leaf for MSC4511's `content_hash`
/// split: the leaf hash of the event body fields that redaction strips.
///
/// # Errors
///
/// Returns a [`MerkleError`] if `value` cannot be canonically encoded.
pub fn redactable_content_hash(value: &Value) -> Result<Hash, MerkleError> {
    component_hash("redactable_content", value)
}

/// Splits event content using the room-version redaction rules and hashes both
/// halves required by MSC4511's content-hash construction.
///
/// The split itself remains in [`crate::basespec::rezzy_types::split_redaction_content`],
/// where the Matrix redaction tables live; this helper keeps merkle callers
/// from accidentally hashing the unsplit content.  The returned pair is
/// `(redacted_content_hash, redactable_content_hash)`.
///
/// # Errors
///
/// Returns [`MerkleError`] if either split content value cannot be encoded as
/// Matrix Canonical JSON.
pub fn split_content_hashes(
    content: &Value,
    event_type: &str,
    room_version: &str,
) -> Result<(Hash, Hash), MerkleError> {
    let (redacted, redactable) =
        crate::basespec::rezzy_types::split_redaction_content(content, event_type, room_version);
    Ok((
        redacted_content_hash(&redacted)?,
        redactable_content_hash(&redactable)?,
    ))
}

/// Combines `redacted_content_hash` and `redactable_content_hash` into the
/// top-level `content_hash` component, per MSC4511's split-canonicalization
/// redaction fix.
#[must_use]
pub fn content_hash(redacted_content_hash: Hash, redactable_content_hash: Hash) -> ContentHash {
    ContentHash(inner_hash(redacted_content_hash, redactable_content_hash))
}

/// Computes the RFC6962-shaped Merkle root over sorted MSC4511 field leaves.
///
/// # Errors
///
/// Returns a [`MerkleError`] when there are no fields, duplicate field names, an
/// empty field name, or a field value that cannot be canonically encoded.
pub fn root(fields: &[Field]) -> Result<Hash, MerkleError> {
    let leaves = leaves(fields)?;
    root_from_leaves(&leaves)
}

/// Computes `header_root` over `room_id`, `sender_localpart`,
/// `sender_domain`, `type`, `state_key`, `redacts`, `depth`, and
/// `origin_server_ts`. Missing optional fields are encoded as `null`.
///
/// Returns the typed [`EventHeaderRoot`] rather than a bare [`type@Hash`] --
/// this root's only legitimate use is as an [`event_root`] component, so
/// requiring the wrapper at the source keeps a caller from being able to
/// treat it as a proof of anything before it is actually folded into a
/// signed event.
///
/// # Errors
///
/// Returns a [`MerkleError`] if one of the header fields cannot be canonically
/// encoded.
pub fn header_root(header: &Header) -> Result<EventHeaderRoot, MerkleError> {
    root(&[
        Field::new("depth", Value::from(header.depth)),
        Field::new("origin_server_ts", Value::from(header.origin_server_ts)),
        Field::new(
            "redacts",
            header.redacts.clone().map_or(Value::Null, Value::from),
        ),
        Field::new("room_id", Value::from(header.room_id.clone())),
        Field::new("sender_domain", Value::from(header.sender_domain.clone())),
        Field::new(
            "sender_localpart",
            Value::from(header.sender_localpart.clone()),
        ),
        Field::new(
            "state_key",
            header.state_key.clone().map_or(Value::Null, Value::from),
        ),
        Field::new("type", Value::from(header.event_type.clone())),
    ])
    .map(EventHeaderRoot)
}

/// Computes BLAKE3("msc4511:root:blake3:v1" || `prev_events_hash` ||
/// `auth_events_hash` || `state_predecessors_hash` || `event_header_root` ||
/// `content_hash` || `other_signed_fields_hash`).
#[must_use]
pub fn event_root(
    prev_events_hash: PrevEventsHash,
    auth_events_hash: AuthEventsHash,
    state_predecessors_hash: StatePredecessorsHash,
    event_header_root: EventHeaderRoot,
    content_hash: ContentHash,
    other_signed_fields_hash: OtherSignedFieldsHash,
) -> Hash {
    hash_parts(&[
        ROOT_DST,
        &prev_events_hash.0,
        &auth_events_hash.0,
        &state_predecessors_hash.0,
        &event_header_root.0,
        &content_hash.0,
        &other_signed_fields_hash.0,
    ])
}

/// Derives "$" || unpadded base64url(`event_root`).
#[must_use]
pub fn event_id(event_root: Hash) -> String {
    format!(
        "${}",
        crate::base64_utils::encode(&URL_SAFE_NO_PAD, &event_root)
    )
}

/// Which side a sibling hash sits on relative to the running hash in a
/// [`ProofStep`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Left,
    Right,
}

/// One sibling hash in a header-tree Merkle path, ordered leaf-to-root:
/// applying each step in order (combining the running hash with `hash` on
/// the named `side`) reconstructs the tree root.
#[derive(Debug, Clone, Copy)]
pub struct ProofStep {
    pub side: Side,
    pub hash: Hash,
}

/// Computes the ordered (leaf-to-root) sibling path proving `field_name`'s
/// leaf is included in the RFC 6962-shaped root over `fields`, along with
/// that root. This is the `leaf_paths` construction MSC4511's "Cryptographic
/// proof responses" section describes.
///
/// # Errors
///
/// Returns a [`MerkleError`] if `fields` cannot be canonicalized or contains
/// a duplicate field name, or [`MerkleError::FieldNotFound`] if no field
/// named `field_name` is present.
pub fn leaf_path(
    fields: &[Field],
    field_name: &str,
) -> Result<(Vec<ProofStep>, Hash), MerkleError> {
    let ls = leaves(fields)?;
    let idx = ls
        .iter()
        .position(|l| l.name == field_name)
        .ok_or_else(|| MerkleError::FieldNotFound(field_name.into()))?;
    let hashes = ls.iter().map(|l| l.hash).collect::<Vec<_>>();
    let (root, path) = merkle_root_and_path(&hashes, idx).ok_or(MerkleError::NoLeaves)?;
    Ok((path, root))
}

/// Recomputes the root from `leaf_hash` and `path` (leaf-to-root ordered
/// siblings) and reports whether it matches `root`.
#[must_use]
pub fn verify_leaf_path(leaf_hash: Hash, path: &[ProofStep], root: Hash) -> bool {
    let mut cur = leaf_hash;
    for step in path {
        cur = match step.side {
            Side::Left => inner_hash(step.hash, cur),
            Side::Right => inner_hash(cur, step.hash),
        };
    }
    cur == root
}

/// Computes the RFC 6962 root over `hashes` and the ordered (leaf-to-root)
/// sibling path for `hashes[target]`, mirroring [`merkle_root`]'s
/// largest-power-of-two split so the two stay consistent.
fn merkle_root_and_path(hashes: &[Hash], target: usize) -> Option<(Hash, Vec<ProofStep>)> {
    match hashes.len() {
        0 => None,
        1 => Some((hashes[0], Vec::new())),
        2 => {
            if target == 0 {
                Some((
                    inner_hash(hashes[0], hashes[1]),
                    alloc::vec![ProofStep {
                        side: Side::Right,
                        hash: hashes[1]
                    }],
                ))
            } else {
                Some((
                    inner_hash(hashes[0], hashes[1]),
                    alloc::vec![ProofStep {
                        side: Side::Left,
                        hash: hashes[0]
                    }],
                ))
            }
        }
        len => {
            let k = largest_power_of_two_less_than(len);
            if target < k {
                let (left_root, mut path) = merkle_root_and_path(&hashes[..k], target)?;
                let right_root = merkle_root(&hashes[k..])?;
                path.push(ProofStep {
                    side: Side::Right,
                    hash: right_root,
                });
                Some((inner_hash(left_root, right_root), path))
            } else {
                // `target >= k` here (the `target < k` branch above already
                // handled the other case), so this never saturates.
                let (right_root, mut path) =
                    merkle_root_and_path(&hashes[k..], target.saturating_sub(k))?;
                let left_root = merkle_root(&hashes[..k])?;
                path.push(ProofStep {
                    side: Side::Left,
                    hash: left_root,
                });
                Some((inner_hash(left_root, right_root), path))
            }
        }
    }
}

fn leaves(fields: &[Field]) -> Result<Vec<Leaf>, MerkleError> {
    let mut leaves = fields
        .iter()
        .map(field_leaf)
        .collect::<Result<Vec<_>, _>>()?;
    leaves.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    for pair in leaves.windows(2) {
        if pair[0].name == pair[1].name {
            return Err(MerkleError::DuplicateField(pair[0].name.clone()));
        }
    }
    Ok(leaves)
}

fn field_leaf(field: &Field) -> Result<Leaf, MerkleError> {
    validate_field_name(&field.name)?;
    let canonical = canonical_json(&field.value)?;
    let hash = leaf_hash(&field.name, &canonical)?;
    Ok(Leaf {
        name: field.name.clone(),
        hash,
    })
}

fn root_from_leaves(leaves: &[Leaf]) -> Result<Hash, MerkleError> {
    let hashes = leaves.iter().map(|leaf| leaf.hash).collect::<Vec<_>>();
    merkle_root(&hashes).ok_or(MerkleError::NoLeaves)
}

fn merkle_root(hashes: &[Hash]) -> Option<Hash> {
    match hashes.len() {
        0 => None,
        1 => Some(hashes[0]),
        2 => Some(inner_hash(hashes[0], hashes[1])),
        len => {
            let k = largest_power_of_two_less_than(len);
            let left = merkle_root(&hashes[..k])?;
            let right = merkle_root(&hashes[k..])?;
            Some(inner_hash(left, right))
        }
    }
}

fn largest_power_of_two_less_than(n: usize) -> usize {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

fn inner_hash(left: Hash, right: Hash) -> Hash {
    hash_parts(&[NODE_DST, &left, &right])
}

fn validate_field_name(field_name: &str) -> Result<(), MerkleError> {
    if field_name.is_empty() {
        return Err(MerkleError::EmptyFieldName);
    }
    if field_name.as_bytes().contains(&0) {
        return Err(MerkleError::InvalidFieldName);
    }
    Ok(())
}

fn validate_field_name_bytes(field_name: &[u8]) -> Result<(), MerkleError> {
    if field_name.is_empty() {
        return Err(MerkleError::EmptyFieldName);
    }
    if field_name.contains(&0) {
        return Err(MerkleError::InvalidFieldName);
    }
    if core::str::from_utf8(field_name).is_err() {
        return Err(MerkleError::InvalidFieldName);
    }
    Ok(())
}

fn leaf_hash_unchecked(field_name: &[u8], canonical_value: &[u8]) -> Hash {
    hash_parts(&[LEAF_DST, field_name, &[0], canonical_value])
}

/// Largest concatenation hashed through the stack fast path.
///
/// Every MSC4511 node is well under one 1,024-byte BLAKE3 chunk, so a
/// single-chunk one-shot hash covers all protocol hashing.
const HASH_STACK_LIMIT: usize = 256;

/// Concatenates `parts` and returns their 32-byte BLAKE3 digest.
///
/// Short inputs (every Merkle node) take the one-shot API through a stack
/// buffer, which skips `Hasher`'s ~1.9 KiB `cv_stack` and is measurably
/// cheaper. Large payloads retain the streaming path.
pub(crate) fn hash_parts(parts: &[&[u8]]) -> Hash {
    let mut total = 0_usize;
    for part in parts {
        let Some(next) = total.checked_add(part.len()) else {
            return hash_parts_streaming(parts);
        };
        if next > HASH_STACK_LIMIT {
            return hash_parts_streaming(parts);
        }
        total = next;
    }

    let mut buf = [0_u8; HASH_STACK_LIMIT];
    let mut pos = 0_usize;
    for part in parts {
        let end = pos.saturating_add(part.len());
        buf[pos..end].copy_from_slice(part);
        pos = end;
    }
    *blake3::hash(&buf[..total]).as_bytes()
}

fn hash_parts_streaming(parts: &[&[u8]]) -> Hash {
    let mut hasher = blake3::Hasher::new();
    for part in parts {
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

/// MSC4511's causal sparse Merkle sum trie: a reference 256-level structure
/// committing the set of event IDs in an event's strict causal past.
///
/// This is a reference implementation of the MSC4511C causal trie, hashed
/// with BLAKE3.
pub mod causal {
    use super::{hash_parts, Hash};
    use alloc::{collections::BTreeMap, collections::BTreeSet, vec::Vec};

    /// The number of bit-levels in the causal sparse Merkle sum trie: one
    /// level per bit of a 32-byte (256-bit) event-ID digest key.
    pub const CAUSAL_DEPTH: usize = 256;

    /// Maximum number of keys accepted in one causal multiproof.
    ///
    /// This bounds verifier work to at most
    /// `CAUSAL_DEPTH * MAX_MULTIPROOF_QUERIES` node hashes (262,144),
    /// independent of how the proof is encoded.
    pub const MAX_MULTIPROOF_QUERIES: usize = 1024;

    const CAUSAL_LEAF_DST: &[u8] = b"msc4511:causal-leaf:blake3:v1";
    const CAUSAL_NODE_DST: &[u8] = b"msc4511:causal-node:blake3:v1";
    const CAUSAL_EMPTY_LEAF_DST: &[u8] = b"msc4511:causal-empty-leaf:blake3:v1";

    /// Computes BLAKE3("msc4511:causal-leaf:blake3:v1" || `key`).
    fn causal_leaf(key: Hash) -> Hash {
        hash_parts(&[CAUSAL_LEAF_DST, &key])
    }

    /// Computes BLAKE3("msc4511:causal-node:blake3:v1" || `u16be(depth)` ||
    /// `left_hash` || `u64be(left_count)` || `right_hash` ||
    /// `u64be(right_count)`).
    fn causal_node(
        depth: u16,
        left_hash: Hash,
        left_count: u64,
        right_hash: Hash,
        right_count: u64,
    ) -> Hash {
        hash_parts(&[
            CAUSAL_NODE_DST,
            &depth.to_be_bytes(),
            &left_hash,
            &left_count.to_be_bytes(),
            &right_hash,
            &right_count.to_be_bytes(),
        ])
    }

    /// Returns the bit of `key` at depth `d` (0 = most significant bit of
    /// byte 0), matching the MSB-to-LSB traversal defined for the causal
    /// trie. `d % 8` is always in `0..=7`, so the subtraction from 7 never
    /// underflows; `saturating_sub` documents that instead of asserting it.
    fn causal_bit(key: &Hash, d: usize) -> u8 {
        let byte_idx = d / 8;
        let bit_idx = 7_usize.saturating_sub(d % 8);
        (key[byte_idx] >> bit_idx) & 1
    }

    /// Converts a trie depth (always `< CAUSAL_DEPTH`, i.e. `<= 255`) to the
    /// `u16` `causal_node` hashes over. `unwrap_or(u16::MAX)` is unreachable
    /// in practice but keeps this a checked, non-panicking conversion rather
    /// than a silent truncating `as` cast.
    fn depth_u16(depth: usize) -> u16 {
        u16::try_from(depth).unwrap_or(u16::MAX)
    }

    /// The canonical empty-subtree hash at every depth in `[0, CAUSAL_DEPTH]`,
    /// indexed by depth. Index `CAUSAL_DEPTH` is the distinguished empty
    /// leaf; every other index is derived from `causal_node` of two empty
    /// children at the next depth.
    ///
    /// Built once per top-level call (see [`empty_table`]) rather than
    /// recomputed recursively per lookup: a naive `empty_hash(depth)` that
    /// recurses to `CAUSAL_DEPTH` on every call is called at nearly every
    /// level of [`subtree_root`]'s own recursion, which blows up
    /// to roughly `CAUSAL_DEPTH^2` hash calls for one root computation.
    /// Building this table bottom-up costs exactly `CAUSAL_DEPTH` hash calls
    /// total.
    type EmptyTable = [Hash; CAUSAL_DEPTH.saturating_add(1)];

    /// Builds [`EmptyTable`] bottom-up: one pass, `CAUSAL_DEPTH` `causal_node`
    /// calls plus one leaf hash.
    fn build_empty_table() -> EmptyTable {
        let mut table = [[0_u8; super::HASH_SIZE]; CAUSAL_DEPTH.saturating_add(1)];
        table[CAUSAL_DEPTH] = hash_parts(&[CAUSAL_EMPTY_LEAF_DST]);
        let mut depth = CAUSAL_DEPTH;
        while depth > 0 {
            depth = depth.saturating_sub(1);
            let child = table[depth.saturating_add(1)];
            table[depth] = causal_node(depth_u16(depth), child, 0, child, 0);
        }
        table
    }

    #[cfg(feature = "std")]
    fn empty_table() -> EmptyTable {
        static EMPTY_TABLE: std::sync::OnceLock<EmptyTable> = std::sync::OnceLock::new();
        *EMPTY_TABLE.get_or_init(build_empty_table)
    }

    #[cfg(not(feature = "std"))]
    fn empty_table() -> EmptyTable {
        build_empty_table()
    }

    /// The canonical empty causal set root hash (`empty_table()[0]`).
    /// Exposed so tests can assert against the known value without relying
    /// on two freshly-built empty sets comparing equal.
    #[must_use]
    pub fn empty_root() -> super::Hash {
        empty_table()[0]
    }

    /// An in-memory population of event-ID keys committed by an MSC4511
    /// 256-level sparse Merkle sum trie.
    ///
    /// The trie is maintained incrementally: `insert_mut` / `extend` update
    /// only the O(256) nodes along each inserted key's path. The immutable
    /// `insert` method clones the cached nodes before applying that update.
    /// `root()` is O(log n) (`BTreeMap` lookup), `inclusion_proof()` and
    /// `non_inclusion_proof()` are O(256 · log n) — 256 cache lookups
    /// rather than O(n·256).
    #[derive(Clone, Default)]
    pub struct CausalSet {
        keys: BTreeSet<Hash>,
        /// `(depth, key_prefix) → (hash, count)`. `key_prefix` at depth `d`
        /// is the first `d` bits of a key, stored in the low `d` bits of a
        /// 32-byte array (MSB-first). This is the full node cache: root is
        /// at depth 0, leaves at depth 256.
        nodes: BTreeMap<(u16, [u8; 32]), (Hash, u64)>,
    }

    /// Which side a sibling subtree sits on relative to the running node in
    /// a [`CausalProofStep`].
    ///
    /// This is derived from the key during verification — it is not part of
    /// the wire format. The type exists only for internal use in
    /// [`verify_causal_path`] and the causal-trie oracle's descent.
    #[derive(Clone, Copy)]
    enum CausalSide {
        Left,
        Right,
    }

    /// One sibling in a causal sparse Merkle sum trie path, ordered
    /// leaf-to-root: applying each step in order (combining the running
    /// hash/count with `hash`/`count` on the named side, via
    /// `causal_node`) reconstructs the trie root and count.
    ///
    /// The side (left/right) is not stored here — it is deterministically
    /// derived from the key bit at each depth during verification
    /// (`verify_causal_path`). Keeping orientation out of untrusted proof
    /// input makes the key the verifier's single source of truth and rules
    /// out contradictory side metadata.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CausalProofStep {
        pub hash: Hash,
        pub count: u64,
    }

    /// Whether a causal multiproof query asks for membership or absence.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum CausalQueryKind {
        Inclusion,
        NonInclusion,
    }

    impl CausalQueryKind {
        /// Wire tag used by both multiproof encodings.
        pub(crate) fn to_byte(self) -> u8 {
            match self {
                Self::Inclusion => 0x00,
                Self::NonInclusion => 0x01,
            }
        }
    }

    /// One sorted key claim in a causal multiproof.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CausalQuery {
        pub key: Hash,
        pub kind: CausalQueryKind,
        pub terminal_depth: u16,
    }

    /// A canonical shared-witness proof for several causal-trie queries.
    ///
    /// `queries` are strictly sorted by key bytes. `witnesses` follow the
    /// root-first depth-first walk described by the MSC4511C multiproof note.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CausalMultiproof {
        pub queries: Vec<CausalQuery>,
        pub witnesses: Vec<CompressedCausalStep>,
    }

    impl CausalSet {
        /// Returns the canonical empty causal set: root `empty_hash(0)`,
        /// count 0.
        #[must_use]
        pub fn empty() -> Self {
            Self {
                keys: BTreeSet::new(),
                nodes: BTreeMap::new(),
            }
        }

        /// Inserts a key into `self` in place without cloning.
        ///
        /// Updates the node cache incrementally: walks the path from root to
        /// leaf, creating any missing nodes, then recomputes hashes bottom-up.
        /// O(256) per insert.
        pub fn insert_mut(&mut self, key: Hash) -> bool {
            if !self.keys.insert(key) {
                return false;
            }
            let empty = empty_table();

            // Phase 1: walk down, creating all nodes along the path.
            let mut prefix = [0u8; 32];
            for d in 0..CAUSAL_DEPTH {
                let depth = depth_u16(d);
                self.nodes.entry((depth, prefix)).or_insert((empty[d], 0));
                if causal_bit(&key, d) == 0 {
                    // go left: clear bit d in prefix
                    prefix[d / 8] &= !(1 << (7_usize.wrapping_sub(d % 8)));
                } else {
                    // go right: set bit d in prefix
                    prefix[d / 8] |= 1 << (7_usize.wrapping_sub(d % 8));
                }
            }
            // Leaf at depth 256
            let leaf_depth = depth_u16(CAUSAL_DEPTH);
            self.nodes
                .insert((leaf_depth, prefix), (causal_leaf(key), 1));

            // Phase 2: walk back up, recomputing hashes from cached children.
            // `child_prefix` is maintained to have bits 0..d set from the
            // key and bits d+1..255 = 0 at each iteration. This matches
            // how Phase 1 stored child nodes at depth d+1.
            let mut child_prefix = prefix;
            for d in (0..CAUSAL_DEPTH).rev() {
                let depth = depth_u16(d);
                let child_depth = depth_u16(d.wrapping_add(1));

                // Strip child_prefix to only have bits 0..d set.
                let byte_idx = d / 8;
                let bit_idx = d % 8;
                child_prefix[byte_idx] &= 0xFF << (7_usize.wrapping_sub(bit_idx));
                for byte in child_prefix.iter_mut().skip(byte_idx.wrapping_add(1)) {
                    *byte = 0;
                }

                // Left child prefix: bit d = 0.
                let mut left_prefix = child_prefix;
                left_prefix[byte_idx] &= !(1 << (7_usize.wrapping_sub(bit_idx)));
                let (left_hash, left_count) = self
                    .nodes
                    .get(&(child_depth, left_prefix))
                    .copied()
                    .unwrap_or((empty[d.wrapping_add(1)], 0));

                // Right child prefix: bit d = 1.
                let mut right_prefix = child_prefix;
                right_prefix[byte_idx] |= 1 << (7_usize.wrapping_sub(bit_idx));
                let (right_hash, right_count) = self
                    .nodes
                    .get(&(child_depth, right_prefix))
                    .copied()
                    .unwrap_or((empty[d.wrapping_add(1)], 0));

                let node = causal_node(depth, left_hash, left_count, right_hash, right_count);
                // Node at depth d is stored with prefix bits 0..d-1 set
                // (= child_prefix with bit d cleared = left_prefix).
                self.nodes.insert(
                    (depth, left_prefix),
                    (node, count_sum(left_count, right_count)),
                );
            }
            true
        }

        /// Extends `self` with keys from an iterator in place.
        pub fn extend<I: IntoIterator<Item = Hash>>(&mut self, iter: I) {
            for key in iter {
                self.insert_mut(key);
            }
        }

        /// Returns a new [`CausalSet`] containing every key in `self` plus
        /// `key`. A no-op (returns an equal set) if `key` is already a
        /// member. Clones the full node cache, then updates incrementally
        /// (O(|nodes| + 256)).
        #[must_use]
        pub fn insert(&self, key: Hash) -> Self {
            let mut next = self.clone();
            next.insert_mut(key);
            next
        }

        /// Returns the set union of `self` and `other`, eliminating
        /// duplicates, as required for a multi-predecessor merge event's
        /// `causal_set` transition. Clones the full node cache
        /// (O(|nodes|)) before processing `other.keys` incrementally.
        #[must_use]
        pub fn union(&self, other: &Self) -> Self {
            let mut next = self.clone();
            for k in &other.keys {
                next.insert_mut(*k);
            }
            next
        }

        /// Reports whether `key` is a member of `self`.
        #[must_use]
        pub fn contains(&self, key: &Hash) -> bool {
            self.keys.contains(key)
        }

        /// Returns the number of distinct keys committed by `self`.
        #[must_use]
        pub fn count(&self) -> u64 {
            self.keys.len() as u64
        }

        /// Computes the canonical sparse Merkle sum trie root for `self`.
        /// O(log n) — reads from the maintained node cache.
        #[must_use]
        pub fn root(&self) -> Hash {
            if self.keys.is_empty() {
                return empty_table()[0];
            }
            let root_depth: u16 = 0;
            let root_prefix = [0u8; 32];
            self.nodes
                .get(&(root_depth, root_prefix))
                .map_or_else(|| empty_table()[0], |(h, _)| *h)
        }

        /// Like [`Self::root`], wrapped as an [`super::UnsignedRoot`] -- see
        /// that type's docs for what a caller needs to do before presenting
        /// this value as a proof of anything to someone else. Prefer this
        /// over `root()` at any call site that hands the root outside the
        /// local process.
        #[must_use]
        pub fn unsigned_root(&self) -> super::UnsignedRoot {
            super::UnsignedRoot(self.root())
        }
    }

    /// A single step in a compressed causal-trie proof path.
    ///
    /// Runs of consecutive canonical-empty siblings are collapsed into a
    /// single `EmptyRun` entry; non-empty steps are emitted individually
    /// as `Step`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum CompressedCausalStep {
        /// A non-empty sibling step (hash and count are explicit).
        Step(CausalProofStep),
        /// A run of `length` consecutive canonical-empty siblings.
        /// `start_depth` is the sibling depth of the first empty step
        /// in the run (the step at path position 0 has sibling depth `T`
        /// where `T = terminal_depth`).  Expansion proceeds in proof
        /// order: `empty[start_depth]`, `empty[start_depth - 1]`, …,
        /// `empty[start_depth - length + 1]`, each with count 0 and side
        /// derived from `causal_bit(key, sibling_depth - 1)`.
        EmptyRun { start_depth: u16, length: u16 },
    }

    /// Error type for compressed causal-trie proof operations.
    #[derive(Debug, PartialEq, Eq)]
    pub enum CausalProofError {
        /// A compressed step references a sibling depth outside
        /// `1..=CAUSAL_DEPTH`, or `terminal_depth` itself exceeds
        /// `CAUSAL_DEPTH`.
        ///
        /// `EmptyRun` carries no hash or count of its own — it is expanded
        /// directly from `empty_table()` with count 0 — so there is no
        /// attacker-supplied empty-step value to validate; this variant is
        /// the only depth-shaped rejection the format has.
        InvalidDepth(u16),
        /// The decompressed path length does not match `terminal_depth`.
        PathLengthMismatch {
            decompressed: usize,
            expected: usize,
        },
        /// The compressed encoding is truncated (fewer steps than
        /// `terminal_depth`).
        Truncated,
        /// The compressed encoding has data after the complete path.
        ExcessData,
        /// An empty run would extend below sibling depth 1.
        RunBelowRoot,
        /// An empty run's start depth does not match the expected sibling
        /// depth for the current path position (non-contiguous).
        NonContiguousRun {
            expected_sibling_depth: usize,
            actual_start: usize,
        },
        /// Two consecutive `EmptyRun` entries: the second is redundant
        /// because the first could have been extended to cover the same
        /// range. This is a canonicity violation — `compress_causal_path`
        /// never emits adjacent runs.
        NonMaximalRun,
        /// A `Step` entry whose `count == 0` and `hash` equals the
        /// canonical empty subtree at the expected sibling depth. This
        /// should have been collapsed into an `EmptyRun` by the
        /// compressor. Rejecting it enforces the same canonicity rule
        /// that adjacent `EmptyRun` rejection does: every step in a
        /// compressed path is either non-empty or part of a maximal run.
        NonCanonicalStep,
        /// A multiproof contains no queries.
        NoQueries,
        /// A multiproof contains more than [`MAX_MULTIPROOF_QUERIES`] queries.
        TooManyQueries,
        /// Query keys are duplicated or not in strictly ascending order.
        UnsortedQueries,
        /// Query terminals conflict within one shared trie prefix.
        TerminalConflict,
        /// A non-inclusion terminal could have stopped at a shallower depth.
        NonMinimalTerminal,
        /// An empty run extends beyond its maximal single-child segment.
        RunCrossesSegment,
        /// The binary encoding contains an unknown query or witness tag.
        UnknownTag,
        /// Untrusted sibling counts overflow while rebuilding a node.
        CountOverflow,
    }

    impl core::fmt::Display for CausalProofError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                Self::InvalidDepth(d) => write!(f, "causal proof: invalid depth {d}"),
                Self::PathLengthMismatch {
                    decompressed,
                    expected,
                } => write!(
                    f,
                    "causal proof: decompressed path length {decompressed} \
                     does not match terminal depth {expected}"
                ),
                Self::Truncated => f.write_str("causal proof: truncated compressed encoding"),
                Self::ExcessData => f.write_str("causal proof: excess data after path"),
                Self::RunBelowRoot => {
                    f.write_str("causal proof: empty run extends below sibling depth 1")
                }
                Self::NonContiguousRun {
                    expected_sibling_depth,
                    actual_start,
                } => write!(
                    f,
                    "causal proof: empty run starts at sibling depth {actual_start}, \
                     expected {expected_sibling_depth}"
                ),
                Self::NonMaximalRun => {
                    f.write_str("causal proof: consecutive empty runs must be merged")
                }
                Self::NonCanonicalStep => f.write_str(
                    "causal proof: step carries canonical-empty value; \
                                 use EmptyRun instead",
                ),
                Self::NoQueries => f.write_str("causal multiproof: no queries"),
                Self::TooManyQueries => write!(
                    f,
                    "causal multiproof: query count exceeds {MAX_MULTIPROOF_QUERIES}"
                ),
                Self::UnsortedQueries => {
                    f.write_str("causal multiproof: query keys are not strictly sorted")
                }
                Self::TerminalConflict => {
                    f.write_str("causal multiproof: conflicting query terminals")
                }
                Self::NonMinimalTerminal => {
                    f.write_str("causal multiproof: non-minimal non-inclusion terminal")
                }
                Self::RunCrossesSegment => {
                    f.write_str("causal multiproof: empty run crosses a proof-tree segment")
                }
                Self::UnknownTag => f.write_str("causal multiproof: unknown encoding tag"),
                Self::CountOverflow => f.write_str("causal multiproof: subtree count overflow"),
            }
        }
    }

    impl core::error::Error for CausalProofError {}

    /// Compresses a causal-trie proof path by collapsing runs of
    /// consecutive canonical-empty siblings into `EmptyRun` entries.
    ///
    /// Each step at position `i` in `path` is combined at parent depth
    /// `T - 1 - i` (where `T = terminal_depth`); the sibling subtree it
    /// carries is therefore rooted at depth `T - i`, and its canonical-empty
    /// value is `empty_table()[T - i]`. A step is canonical-empty when its
    /// hash equals that value and its count is 0. Consecutive canonical-empty
    /// steps are merged into a single `EmptyRun { start_depth, length }`,
    /// where `start_depth` is the *sibling* depth (`T - i`) of the first
    /// empty step in the run.
    #[must_use]
    pub fn compress_causal_path(
        terminal_depth: usize,
        path: &[CausalProofStep],
    ) -> Vec<CompressedCausalStep> {
        let empty = empty_table();
        let mut out: Vec<CompressedCausalStep> = Vec::new();
        let mut run_start: Option<usize> = None;
        let mut run_len: u16 = 0;

        for (i, step) in path.iter().enumerate() {
            // Sibling depth: one above the parent depth `T - 1 - i`.
            let sibling_depth = terminal_depth.saturating_sub(i);
            let is_empty =
                step.count == 0 && sibling_depth < empty.len() && step.hash == empty[sibling_depth];

            if is_empty {
                if run_start.is_none() {
                    run_start = Some(sibling_depth);
                    run_len = 1;
                } else {
                    run_len = run_len.saturating_add(1);
                }
            } else {
                // Flush any active run (sibling depths decrease as `i`
                // increases, so `start_depth` is the deepest/first point
                // of the run and the run expands toward the root).
                if let Some(start) = run_start.take() {
                    out.push(CompressedCausalStep::EmptyRun {
                        start_depth: depth_u16(start),
                        length: run_len,
                    });
                    run_len = 0;
                }
                out.push(CompressedCausalStep::Step(*step));
            }
        }

        // Flush trailing run.
        if let Some(start) = run_start.take() {
            out.push(CompressedCausalStep::EmptyRun {
                start_depth: depth_u16(start),
                length: run_len,
            });
        }

        out
    }

    /// Decompresses a compressed causal-trie proof path, validating that
    /// every `EmptyRun` expands to the correct canonical empty hashes with
    /// count 0.
    ///
    /// Returns the expanded `Vec<CausalProofStep>` on success, or a
    /// [`CausalProofError`] if the compressed encoding is malformed,
    /// non-canonical, or has the wrong total length.
    ///
    /// # Errors
    ///
    /// Returns [`CausalProofError`] on any validation failure.
    pub fn decompress_causal_path(
        terminal_depth: usize,
        compressed: &[CompressedCausalStep],
    ) -> Result<Vec<CausalProofStep>, CausalProofError> {
        if terminal_depth > CAUSAL_DEPTH {
            return Err(CausalProofError::InvalidDepth(depth_u16(terminal_depth)));
        }
        let empty = empty_table();
        let mut out: Vec<CausalProofStep> = Vec::new();
        let mut prev_was_empty_run = false;

        for step in compressed {
            match step {
                CompressedCausalStep::Step(s) => {
                    if out.len() >= terminal_depth {
                        return Err(CausalProofError::ExcessData);
                    }
                    // Reject a Step that carries a canonical-empty value:
                    // the compressor would have collapsed this into an
                    // EmptyRun, so emitting it as a Step is non-canonical.
                    let sibling_depth = terminal_depth.saturating_sub(out.len());
                    if s.count == 0 && sibling_depth < empty.len() && s.hash == empty[sibling_depth]
                    {
                        return Err(CausalProofError::NonCanonicalStep);
                    }
                    prev_was_empty_run = false;
                    out.push(*s);
                }
                CompressedCausalStep::EmptyRun {
                    start_depth,
                    length,
                } => {
                    // Reject consecutive EmptyRuns: the second should
                    // have been merged into the first by the compressor.
                    if prev_was_empty_run {
                        return Err(CausalProofError::NonMaximalRun);
                    }
                    prev_was_empty_run = true;
                    let start = *start_depth as usize;
                    let len = *length as usize;

                    if len == 0 {
                        return Err(CausalProofError::Truncated);
                    }
                    // Sibling depths only exist in `1..=CAUSAL_DEPTH` (depth
                    // 0 is the root, which has no parent to be a sibling
                    // of), so `start` outside that range is structurally
                    // invalid regardless of where it sits in the path.
                    if start == 0 || start > CAUSAL_DEPTH {
                        return Err(CausalProofError::InvalidDepth(*start_depth));
                    }
                    // The run expands toward the root: sibling depths
                    // `start, start - 1, ..., start - len + 1`, which must
                    // not go below depth 1. Checked before contiguity so a
                    // self-evidently out-of-bounds run is reported as such
                    // even when it's also misaligned with the current
                    // position.
                    if len > start {
                        return Err(CausalProofError::RunBelowRoot);
                    }
                    // `start` is the sibling depth of the first expanded
                    // step, i.e. `terminal_depth - out.len()`. A mismatch
                    // means the encoding's run boundaries don't line up
                    // with its actual position in the path.
                    let expected_start = terminal_depth.saturating_sub(out.len());
                    if start != expected_start {
                        return Err(CausalProofError::NonContiguousRun {
                            expected_sibling_depth: expected_start,
                            actual_start: start,
                        });
                    }
                    for j in 0..len {
                        // `j < len <= start` (checked above) and
                        // `sibling_depth >= 1` (since `len <= start`
                        // guarantees `start - len + 1 >= 1`), so both
                        // subtractions stay in range; `saturating_sub`
                        // avoids the raw `-` clippy flags regardless.
                        let sibling_depth = start.saturating_sub(j);
                        out.push(CausalProofStep {
                            hash: empty[sibling_depth],
                            count: 0,
                        });
                    }
                }
            }
        }

        if out.len() != terminal_depth {
            return Err(CausalProofError::PathLengthMismatch {
                decompressed: out.len(),
                expected: terminal_depth,
            });
        }

        Ok(out)
    }

    /// Verifies an inclusion proof encoded with empty-run compression.
    ///
    /// Decompresses `compressed` and delegates to [`verify_causal_inclusion`].
    ///
    /// # Errors
    ///
    /// Returns [`CausalProofError`] if decompression or validation fails.
    pub fn verify_causal_inclusion_compressed(
        key: &Hash,
        compressed: &[CompressedCausalStep],
        root: Hash,
        count: u64,
    ) -> Result<bool, CausalProofError> {
        let path = decompress_causal_path(CAUSAL_DEPTH, compressed)?;
        Ok(verify_causal_inclusion(key, &path, root, count))
    }

    /// Verifies a non-inclusion proof encoded with empty-run compression.
    ///
    /// Decompresses `compressed` and delegates to
    /// [`verify_causal_non_inclusion`].
    ///
    /// # Errors
    ///
    /// Returns [`CausalProofError`] if decompression or validation fails.
    pub fn verify_causal_non_inclusion_compressed(
        key: &Hash,
        terminal_depth: usize,
        compressed: &[CompressedCausalStep],
        root: Hash,
        count: u64,
    ) -> Result<bool, CausalProofError> {
        let path = decompress_causal_path(terminal_depth, compressed)?;
        Ok(verify_causal_non_inclusion(
            key,
            terminal_depth,
            &path,
            root,
            count,
        ))
    }

    /// One witness slot in the multiproof walk, in the order the verifier
    /// consumes it.
    ///
    /// `depth` is the sibling depth (the depth of the off-tree subtree).
    /// `segment` identifies the maximal single-witness chain the slot
    /// belongs to, so an `EmptyRun` cannot cross a branch or a terminal.
    #[cfg(all(test, feature = "std"))]
    #[derive(Clone, Copy)]
    struct MultiproofPlanSlot {
        depth: u16,
        segment: u32,
    }

    /// Validates the query set independent of any witness data.
    fn validate_multiproof_queries(queries: &[CausalQuery]) -> Result<(), CausalProofError> {
        if queries.is_empty() {
            return Err(CausalProofError::NoQueries);
        }
        if queries.len() > MAX_MULTIPROOF_QUERIES {
            return Err(CausalProofError::TooManyQueries);
        }
        for (index, query) in queries.iter().enumerate() {
            if query.terminal_depth as usize > CAUSAL_DEPTH {
                return Err(CausalProofError::InvalidDepth(query.terminal_depth));
            }
            if query.kind == CausalQueryKind::Inclusion
                && query.terminal_depth as usize != CAUSAL_DEPTH
            {
                return Err(CausalProofError::InvalidDepth(query.terminal_depth));
            }
            if index > 0 && queries[index.saturating_sub(1)].key >= query.key {
                return Err(CausalProofError::UnsortedQueries);
            }
        }
        Ok(())
    }

    /// Outcome of classifying a query slice at `depth`.
    enum QueryWalk<'q> {
        /// Every query terminates here.
        Terminal,
        /// Queries split into the zero-bit and one-bit children.
        Split(&'q [CausalQuery], &'q [CausalQuery]),
    }

    /// Classifies `queries` at `depth`, rejecting an over-deep walk.
    fn classify_queries(
        depth: usize,
        queries: &[CausalQuery],
    ) -> Result<QueryWalk<'_>, CausalProofError> {
        if terminal_status(queries, depth)? {
            return Ok(QueryWalk::Terminal);
        }
        if depth >= CAUSAL_DEPTH {
            return Err(CausalProofError::TerminalConflict);
        }
        let cut = queries.partition_point(|query| causal_bit(&query.key, depth) == 0);
        let (left, right) = queries.split_at(cut);
        Ok(QueryWalk::Split(left, right))
    }

    /// Value contributed by a terminal query slice.
    fn terminal_multiproof_value(
        queries: &[CausalQuery],
        depth: usize,
        empty: &EmptyTable,
    ) -> (Hash, u64) {
        if depth == CAUSAL_DEPTH {
            match queries[0].kind {
                CausalQueryKind::Inclusion => (causal_leaf(queries[0].key), 1),
                CausalQueryKind::NonInclusion => (empty[depth], 0),
            }
        } else {
            (empty[depth], 0)
        }
    }

    /// Returns whether `depth` is a terminal for every query in `queries`, or
    /// an error when only some queries terminate there.
    fn terminal_status(queries: &[CausalQuery], depth: usize) -> Result<bool, CausalProofError> {
        if !queries
            .iter()
            .any(|query| query.terminal_depth as usize == depth)
        {
            return Ok(false);
        }
        if queries
            .iter()
            .any(|query| query.terminal_depth as usize != depth)
        {
            return Err(CausalProofError::TerminalConflict);
        }
        Ok(true)
    }

    /// Validates an empty run's depth bounds against the expected sibling
    /// depth, returning its length.
    fn empty_run_len(
        start_depth: u16,
        length: u16,
        expected_depth: usize,
    ) -> Result<usize, CausalProofError> {
        let start = start_depth as usize;
        let len = length as usize;
        if len == 0 {
            return Err(CausalProofError::Truncated);
        }
        if start == 0 || start > CAUSAL_DEPTH {
            return Err(CausalProofError::InvalidDepth(start_depth));
        }
        if start.saturating_add(len).saturating_sub(1) > CAUSAL_DEPTH {
            return Err(CausalProofError::InvalidDepth(start_depth));
        }
        if start != expected_depth {
            return Err(CausalProofError::NonContiguousRun {
                expected_sibling_depth: expected_depth,
                actual_start: start,
            });
        }
        Ok(len)
    }

    /// Combines sibling hashes/counts into the parent node, rejecting a
    /// non-minimal empty terminal.
    fn combine_multiproof_node(
        depth: usize,
        left: (Hash, u64),
        right: (Hash, u64),
        empty: &EmptyTable,
    ) -> Result<(Hash, u64), CausalProofError> {
        let (left_hash, left_count) = left;
        let (right_hash, right_count) = right;
        let count = left_count
            .checked_add(right_count)
            .ok_or(CausalProofError::CountOverflow)?;
        let hash = causal_node(
            depth_u16(depth),
            left_hash,
            left_count,
            right_hash,
            right_count,
        );
        if count == 0 && hash == empty[depth] {
            return Err(CausalProofError::NonMinimalTerminal);
        }
        Ok((hash, count))
    }

    /// Builds the ordered witness-slot plan from the queries alone.
    ///
    /// This mirrors the verifier's walk, so a run in the witness stream can
    /// be checked against the exact segment it is allowed to cover. Segment
    /// ids are allocated in depth-first order and must match the builder's
    /// allocation; `next_segment` starts at 1 because 0 is the root chain.
    #[cfg(all(test, feature = "std"))]
    fn plan_multiproof(
        depth: usize,
        queries: &[CausalQuery],
        segment: u32,
        next_segment: &mut u32,
        slots: &mut Vec<MultiproofPlanSlot>,
    ) -> Result<(), CausalProofError> {
        debug_assert_ne!(queries.len(), 0);
        let QueryWalk::Split(left, right) = classify_queries(depth, queries)? else {
            return Ok(());
        };
        if left.is_empty() || right.is_empty() {
            slots.push(MultiproofPlanSlot {
                depth: depth_u16(depth.wrapping_add(1)),
                segment,
            });
            let child = if left.is_empty() { right } else { left };
            plan_multiproof(depth.saturating_add(1), child, segment, next_segment, slots)?;
        } else {
            let left_segment = *next_segment;
            *next_segment = next_segment.wrapping_add(1);
            let right_segment = *next_segment;
            *next_segment = next_segment.wrapping_add(1);
            plan_multiproof(
                depth.saturating_add(1),
                left,
                left_segment,
                next_segment,
                slots,
            )?;
            plan_multiproof(
                depth.saturating_add(1),
                right,
                right_segment,
                next_segment,
                slots,
            )?;
        }
        Ok(())
    }

    /// Expands compressed witnesses into one value per plan slot.
    #[cfg(all(test, feature = "std"))]
    fn expand_multiproof_witnesses(
        witnesses: &[CompressedCausalStep],
        plan: &[MultiproofPlanSlot],
    ) -> Result<Vec<CausalProofStep>, CausalProofError> {
        let empty = empty_table();
        let mut values: Vec<CausalProofStep> = Vec::with_capacity(plan.len());
        let mut last_run_segment: Option<u32> = None;

        for witness in witnesses {
            if values.len() >= plan.len() {
                return Err(CausalProofError::ExcessData);
            }
            let slot = plan[values.len()];
            match *witness {
                CompressedCausalStep::Step(step) => {
                    let depth = slot.depth as usize;
                    if step.count == 0 && step.hash == empty[depth] {
                        return Err(CausalProofError::NonCanonicalStep);
                    }
                    values.push(step);
                    last_run_segment = None;
                }
                CompressedCausalStep::EmptyRun {
                    start_depth,
                    length,
                } => {
                    let len = empty_run_len(start_depth, length, slot.depth as usize)?;
                    let start = start_depth as usize;
                    let segment = slot.segment;
                    let remaining = plan[values.len()..]
                        .iter()
                        .take_while(|candidate| candidate.segment == segment)
                        .count();
                    if len > remaining {
                        return Err(CausalProofError::RunCrossesSegment);
                    }
                    if last_run_segment == Some(segment) {
                        return Err(CausalProofError::NonMaximalRun);
                    }
                    for offset in 0..len {
                        values.push(CausalProofStep {
                            hash: empty[start.saturating_add(offset)],
                            count: 0,
                        });
                    }
                    last_run_segment = Some(segment);
                }
            }
        }

        if values.len() != plan.len() {
            return Err(CausalProofError::Truncated);
        }
        Ok(values)
    }

    /// Rebuilds a proof-tree node from the query slice and expanded witness
    /// values, validating terminal consistency and non-minimality.
    #[cfg(all(test, feature = "std"))]
    fn rebuild_multiproof_node(
        depth: usize,
        queries: &[CausalQuery],
        values: &mut core::slice::Iter<'_, CausalProofStep>,
        empty: &EmptyTable,
    ) -> Result<(Hash, u64), CausalProofError> {
        let (left_queries, right_queries) = match classify_queries(depth, queries)? {
            QueryWalk::Terminal => {
                return Ok(terminal_multiproof_value(queries, depth, empty));
            }
            QueryWalk::Split(left, right) => (left, right),
        };

        let mut left: Option<(Hash, u64)> = None;
        let mut right: Option<(Hash, u64)> = None;
        if left_queries.is_empty() {
            let step = values.next().ok_or(CausalProofError::Truncated)?;
            left = Some((step.hash, step.count));
        }
        if right_queries.is_empty() {
            let step = values.next().ok_or(CausalProofError::Truncated)?;
            right = Some((step.hash, step.count));
        }
        if !left_queries.is_empty() {
            left = Some(rebuild_multiproof_node(
                depth.saturating_add(1),
                left_queries,
                values,
                empty,
            )?);
        }
        if !right_queries.is_empty() {
            right = Some(rebuild_multiproof_node(
                depth.saturating_add(1),
                right_queries,
                values,
                empty,
            )?);
        }

        let (left_hash, left_count) = left.ok_or(CausalProofError::Truncated)?;
        let (right_hash, right_count) = right.ok_or(CausalProofError::Truncated)?;
        let count = left_count
            .checked_add(right_count)
            .ok_or(CausalProofError::CountOverflow)?;
        let hash = causal_node(
            depth_u16(depth),
            left_hash,
            left_count,
            right_hash,
            right_count,
        );
        // A proof-tree node must not reconstruct to a canonical empty
        // subtree: the walk should have terminated at its parent.
        if count == 0 && hash == empty[depth] {
            return Err(CausalProofError::NonMinimalTerminal);
        }
        Ok((hash, count))
    }

    /// Streams witnesses into the proof-tree walk without materializing the
    /// slot plan or an expanded witness vector.
    ///
    /// A run is held as a count of pending empty slots; the recursive walk
    /// consumes them at the depths it is already visiting. This keeps peak
    /// verifier memory at `O(CAUSAL_DEPTH)` instead of `O(proof-tree nodes)`.
    struct MultiproofWitnessCursor<'a> {
        witnesses: &'a [CompressedCausalStep],
        next: usize,
        pending_empty: u16,
        pending_depth: usize,
        previous_was_run: bool,
    }

    impl<'a> MultiproofWitnessCursor<'a> {
        fn new(witnesses: &'a [CompressedCausalStep]) -> Self {
            Self {
                witnesses,
                next: 0,
                pending_empty: 0,
                pending_depth: 0,
                previous_was_run: false,
            }
        }

        /// Ends the current single-witness segment. A run may not cross it,
        /// and a run in the next segment is not "back to back" with one in
        /// this segment even though the two are adjacent in the stream.
        fn end_segment(&mut self) -> Result<(), CausalProofError> {
            if self.pending_empty > 0 {
                return Err(CausalProofError::RunCrossesSegment);
            }
            self.previous_was_run = false;
            Ok(())
        }

        fn take(
            &mut self,
            depth: usize,
            segment_remaining: usize,
            empty: &EmptyTable,
        ) -> Result<CausalProofStep, CausalProofError> {
            debug_assert!(segment_remaining > 0);

            if self.pending_empty > 0 {
                if self.pending_depth != depth {
                    return Err(CausalProofError::NonContiguousRun {
                        expected_sibling_depth: depth,
                        actual_start: self.pending_depth,
                    });
                }
                self.pending_empty = self.pending_empty.saturating_sub(1);
                self.pending_depth = self.pending_depth.saturating_add(1);
                return Ok(CausalProofStep {
                    hash: empty[depth],
                    count: 0,
                });
            }

            let witness = *self
                .witnesses
                .get(self.next)
                .ok_or(CausalProofError::Truncated)?;
            self.next = self.next.saturating_add(1);

            match witness {
                CompressedCausalStep::Step(step) => {
                    if step.count == 0 && step.hash == empty[depth] {
                        return Err(CausalProofError::NonCanonicalStep);
                    }
                    self.previous_was_run = false;
                    Ok(step)
                }
                CompressedCausalStep::EmptyRun {
                    start_depth,
                    length,
                } => {
                    let len = empty_run_len(start_depth, length, depth)?;
                    if len > segment_remaining {
                        return Err(CausalProofError::RunCrossesSegment);
                    }
                    if self.previous_was_run {
                        return Err(CausalProofError::NonMaximalRun);
                    }
                    self.previous_was_run = true;
                    self.pending_empty = u16::try_from(len.saturating_sub(1)).unwrap_or(u16::MAX);
                    self.pending_depth = depth.saturating_add(1);
                    Ok(CausalProofStep {
                        hash: empty[depth],
                        count: 0,
                    })
                }
            }
        }
    }

    /// Checks terminal consistency across the whole query tree before the
    /// witness walk starts, so a proof with a terminal conflict reports that
    /// error rather than a witness-stream error caused by consuming fewer
    /// witnesses than the plan expects.
    fn validate_multiproof_terminals(
        depth: usize,
        queries: &[CausalQuery],
    ) -> Result<(), CausalProofError> {
        let QueryWalk::Split(left, right) = classify_queries(depth, queries)? else {
            return Ok(());
        };
        if !left.is_empty() {
            validate_multiproof_terminals(depth.saturating_add(1), left)?;
        }
        if !right.is_empty() {
            validate_multiproof_terminals(depth.saturating_add(1), right)?;
        }
        Ok(())
    }

    /// Counts the single-witness chain nodes from `depth` until a branch or
    /// terminal. The result is the maximum run length plus explicit steps a
    /// segment starting here can hold, computed once per segment.
    fn multiproof_chain_len(mut depth: usize, mut queries: &[CausalQuery]) -> usize {
        let mut len = 0usize;
        loop {
            if queries
                .iter()
                .any(|query| query.terminal_depth as usize == depth)
                || depth >= CAUSAL_DEPTH
            {
                break;
            }
            let cut = queries.partition_point(|query| causal_bit(&query.key, depth) == 0);
            let (left, right) = queries.split_at(cut);
            if !left.is_empty() && !right.is_empty() {
                break;
            }
            let child = if left.is_empty() { right } else { left };
            if child.is_empty() {
                break;
            }
            len = len.saturating_add(1);
            depth = depth.saturating_add(1);
            queries = child;
        }
        len
    }

    /// Streaming counterpart of [`rebuild_multiproof_node`]. `segment_remaining`
    /// is the number of single-witness chain nodes left in the current
    /// segment, including this one.
    fn rebuild_multiproof_stream(
        depth: usize,
        queries: &[CausalQuery],
        segment_remaining: usize,
        cursor: &mut MultiproofWitnessCursor<'_>,
        empty: &EmptyTable,
    ) -> Result<(Hash, u64), CausalProofError> {
        let (left_queries, right_queries) = match classify_queries(depth, queries)? {
            QueryWalk::Terminal => {
                cursor.end_segment()?;
                return Ok(terminal_multiproof_value(queries, depth, empty));
            }
            QueryWalk::Split(left, right) => (left, right),
        };

        if left_queries.is_empty() || right_queries.is_empty() {
            let step = cursor.take(depth.saturating_add(1), segment_remaining, empty)?;
            let child_queries = if left_queries.is_empty() {
                right_queries
            } else {
                left_queries
            };
            let (child_hash, child_count) = rebuild_multiproof_stream(
                depth.saturating_add(1),
                child_queries,
                segment_remaining.saturating_sub(1),
                cursor,
                empty,
            )?;
            let (left, right) = if left_queries.is_empty() {
                ((step.hash, step.count), (child_hash, child_count))
            } else {
                ((child_hash, child_count), (step.hash, step.count))
            };
            return combine_multiproof_node(depth, left, right, empty);
        }

        // A branch ends the parent segment; each child starts a new one.
        cursor.end_segment()?;
        let left_remaining = multiproof_chain_len(depth.saturating_add(1), left_queries);
        let (left_hash, left_count) = rebuild_multiproof_stream(
            depth.saturating_add(1),
            left_queries,
            left_remaining,
            cursor,
            empty,
        )?;
        let right_remaining = multiproof_chain_len(depth.saturating_add(1), right_queries);
        let (right_hash, right_count) = rebuild_multiproof_stream(
            depth.saturating_add(1),
            right_queries,
            right_remaining,
            cursor,
            empty,
        )?;
        combine_multiproof_node(
            depth,
            (left_hash, left_count),
            (right_hash, right_count),
            empty,
        )
    }

    /// Reference batch verifier retained for differential tests. It is not on
    /// the public path; [`verify_causal_multiproof`] streams instead.
    #[cfg(all(test, feature = "std"))]
    fn verify_causal_multiproof_batch(
        proof: &CausalMultiproof,
        root: Hash,
        count: u64,
    ) -> Result<bool, CausalProofError> {
        validate_multiproof_queries(&proof.queries)?;
        let mut slots = Vec::new();
        let mut next_segment = 1u32;
        plan_multiproof(0, &proof.queries, 0, &mut next_segment, &mut slots)?;
        let values = expand_multiproof_witnesses(&proof.witnesses, &slots)?;
        let empty = empty_table();
        let mut iter = values.iter();
        let (hash, rebuilt_count) = rebuild_multiproof_node(0, &proof.queries, &mut iter, &empty)?;
        if iter.next().is_some() {
            return Err(CausalProofError::ExcessData);
        }
        Ok(hash == root && rebuilt_count == count)
    }

    /// Verifies a canonical causal multiproof against a trusted root/count.
    ///
    /// Structural failures return [`Err`]; a well-formed proof that rebuilds
    /// a different root or count returns `Ok(false)`, matching the
    /// single-key compressed verifiers.
    ///
    /// The walk is streaming: it holds only the witness cursor and one stack
    /// frame per depth, not a materialized slot plan or expanded witness
    /// vector.
    ///
    /// # Errors
    ///
    /// Returns [`CausalProofError`] for a malformed or non-canonical proof.
    pub fn verify_causal_multiproof(
        proof: &CausalMultiproof,
        root: Hash,
        count: u64,
    ) -> Result<bool, CausalProofError> {
        validate_multiproof_queries(&proof.queries)?;
        validate_multiproof_terminals(0, &proof.queries)?;
        let empty = empty_table();
        let remaining = multiproof_chain_len(0, &proof.queries);
        let mut cursor = MultiproofWitnessCursor::new(&proof.witnesses);
        let (hash, rebuilt_count) =
            rebuild_multiproof_stream(0, &proof.queries, remaining, &mut cursor, &empty)?;
        if cursor.pending_empty > 0 {
            return Err(CausalProofError::RunCrossesSegment);
        }
        if cursor.next != proof.witnesses.len() {
            return Err(CausalProofError::ExcessData);
        }
        Ok(hash == root && rebuilt_count == count)
    }

    fn flush_multiproof_run(
        witnesses: &mut Vec<CompressedCausalStep>,
        run: &mut Option<(u16, u16, u32)>,
    ) {
        if let Some((start_depth, length, _segment)) = run.take() {
            witnesses.push(CompressedCausalStep::EmptyRun {
                start_depth,
                length,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_multiproof_witness(
        witnesses: &mut Vec<CompressedCausalStep>,
        run: &mut Option<(u16, u16, u32)>,
        hash: Hash,
        count: u64,
        depth: u16,
        segment: u32,
        empty: &EmptyTable,
    ) {
        let is_empty = count == 0 && hash == empty[depth as usize];
        if is_empty {
            match run {
                Some((start, length, run_segment))
                    if *run_segment == segment && start.saturating_add(*length) == depth =>
                {
                    *length = length.saturating_add(1);
                }
                _ => {
                    flush_multiproof_run(witnesses, run);
                    *run = Some((depth, 1, segment));
                }
            }
        } else {
            flush_multiproof_run(witnesses, run);
            witnesses.push(CompressedCausalStep::Step(CausalProofStep { hash, count }));
        }
    }

    fn read_multiproof_u8(bytes: &[u8], cursor: &mut usize) -> Result<u8, CausalProofError> {
        let byte = *bytes.get(*cursor).ok_or(CausalProofError::Truncated)?;
        *cursor = cursor.wrapping_add(1);
        Ok(byte)
    }

    fn read_multiproof_u16(bytes: &[u8], cursor: &mut usize) -> Result<u16, CausalProofError> {
        let slice = bytes
            .get(*cursor..cursor.saturating_add(2))
            .ok_or(CausalProofError::Truncated)?;
        *cursor = cursor.wrapping_add(2);
        Ok(u16::from_be_bytes([slice[0], slice[1]]))
    }

    fn read_multiproof_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32, CausalProofError> {
        let slice = bytes
            .get(*cursor..cursor.saturating_add(4))
            .ok_or(CausalProofError::Truncated)?;
        *cursor = cursor.wrapping_add(4);
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn read_multiproof_u64(bytes: &[u8], cursor: &mut usize) -> Result<u64, CausalProofError> {
        let slice = bytes
            .get(*cursor..cursor.saturating_add(8))
            .ok_or(CausalProofError::Truncated)?;
        *cursor = cursor.wrapping_add(8);
        Ok(u64::from_be_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    fn read_multiproof_hash(bytes: &[u8], cursor: &mut usize) -> Result<Hash, CausalProofError> {
        let slice = bytes
            .get(*cursor..cursor.saturating_add(32))
            .ok_or(CausalProofError::Truncated)?;
        let mut hash = [0u8; 32];
        hash.copy_from_slice(slice);
        *cursor = cursor.wrapping_add(32);
        Ok(hash)
    }

    impl CausalMultiproof {
        /// Encodes the proof in the fixed big-endian layout from the design
        /// note: `u16(q)`, queries, `u32(w)`, witnesses.
        #[must_use]
        pub fn encode(&self) -> Vec<u8> {
            let capacity = 6_usize
                .saturating_add(self.queries.len().saturating_mul(35))
                .saturating_add(self.witnesses.len().saturating_mul(41));
            let mut out = Vec::with_capacity(capacity);
            let query_count = u16::try_from(self.queries.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&query_count.to_be_bytes());
            for query in &self.queries {
                out.extend_from_slice(&query.key);
                out.push(query.kind.to_byte());
                out.extend_from_slice(&query.terminal_depth.to_be_bytes());
            }
            let witness_count = u32::try_from(self.witnesses.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&witness_count.to_be_bytes());
            for witness in &self.witnesses {
                match *witness {
                    CompressedCausalStep::Step(step) => {
                        out.push(0x00);
                        out.extend_from_slice(&step.hash);
                        out.extend_from_slice(&step.count.to_be_bytes());
                    }
                    CompressedCausalStep::EmptyRun {
                        start_depth,
                        length,
                    } => {
                        out.push(0x01);
                        out.extend_from_slice(&start_depth.to_be_bytes());
                        out.extend_from_slice(&length.to_be_bytes());
                    }
                }
            }
            out
        }

        /// Decodes and structurally validates a proof from [`Self::encode`]
        /// output. Trailing bytes and truncated input are rejected.
        ///
        /// # Errors
        ///
        /// Returns [`CausalProofError`] for malformed, non-canonical, or
        /// incomplete input.
        pub fn decode(bytes: &[u8]) -> Result<Self, CausalProofError> {
            let mut cursor = 0usize;
            let query_count = read_multiproof_u16(bytes, &mut cursor)? as usize;
            if query_count == 0 {
                return Err(CausalProofError::NoQueries);
            }
            if query_count > MAX_MULTIPROOF_QUERIES {
                return Err(CausalProofError::TooManyQueries);
            }
            let max_encoded_size = 1_usize.saturating_add(11_821_usize.saturating_mul(query_count));
            if bytes.len() > max_encoded_size {
                return Err(CausalProofError::ExcessData);
            }

            let mut queries = Vec::with_capacity(query_count);
            for _ in 0..query_count {
                let key = read_multiproof_hash(bytes, &mut cursor)?;
                let kind = match read_multiproof_u8(bytes, &mut cursor)? {
                    0x00 => CausalQueryKind::Inclusion,
                    0x01 => CausalQueryKind::NonInclusion,
                    _ => return Err(CausalProofError::UnknownTag),
                };
                let terminal_depth = read_multiproof_u16(bytes, &mut cursor)?;
                queries.push(CausalQuery {
                    key,
                    kind,
                    terminal_depth,
                });
            }
            validate_multiproof_queries(&queries)?;

            let witness_count = read_multiproof_u32(bytes, &mut cursor)? as usize;
            // The hard size bound is derived from the query count: at most
            // 256q Step entries and at most 256q + 2q - 1 EmptyRun entries.
            // Check it before consuming attacker-controlled witness data.
            let max_witnesses = query_count.saturating_mul(514).saturating_sub(1);
            if witness_count > max_witnesses {
                return Err(CausalProofError::ExcessData);
            }
            let mut witnesses = Vec::new();
            for _ in 0..witness_count {
                match read_multiproof_u8(bytes, &mut cursor)? {
                    0x00 => {
                        let hash = read_multiproof_hash(bytes, &mut cursor)?;
                        let count = read_multiproof_u64(bytes, &mut cursor)?;
                        witnesses.push(CompressedCausalStep::Step(CausalProofStep { hash, count }));
                    }
                    0x01 => {
                        let start_depth = read_multiproof_u16(bytes, &mut cursor)?;
                        let length = read_multiproof_u16(bytes, &mut cursor)?;
                        if length == 0 {
                            return Err(CausalProofError::Truncated);
                        }
                        if start_depth == 0 || start_depth as usize > CAUSAL_DEPTH {
                            return Err(CausalProofError::InvalidDepth(start_depth));
                        }
                        if (start_depth as usize)
                            .saturating_add(length as usize)
                            .saturating_sub(1)
                            > CAUSAL_DEPTH
                        {
                            return Err(CausalProofError::InvalidDepth(start_depth));
                        }
                        witnesses.push(CompressedCausalStep::EmptyRun {
                            start_depth,
                            length,
                        });
                    }
                    _ => return Err(CausalProofError::UnknownTag),
                }
            }

            if cursor != bytes.len() {
                return Err(CausalProofError::ExcessData);
            }
            Ok(Self { queries, witnesses })
        }
    }

    impl CausalSet {
        /// Returns the minimal canonical-empty terminal depth for an absent
        /// key: the first depth on its path whose subtree is empty.
        fn non_inclusion_terminal_depth(&self, key: &Hash) -> usize {
            if self.keys.is_empty() {
                return 0;
            }
            let mut prefix = [0u8; 32];
            for depth in 0..CAUSAL_DEPTH {
                let child_depth = depth_u16(depth.wrapping_add(1));
                let (_, child_prefix) = Self::step_prefixes(prefix, key, depth);
                let is_empty = self
                    .nodes
                    .get(&(child_depth, child_prefix))
                    .is_none_or(|(_, count)| *count == 0);
                if is_empty {
                    return depth.wrapping_add(1);
                }
                prefix = child_prefix;
            }
            CAUSAL_DEPTH
        }

        /// Builds the ascending query list for `keys`, choosing inclusion or
        /// minimal non-inclusion from membership.
        fn queries_for_multiproof(
            &self,
            keys: &[Hash],
        ) -> Result<Vec<CausalQuery>, CausalProofError> {
            if keys.is_empty() {
                return Err(CausalProofError::NoQueries);
            }
            if keys.len() > MAX_MULTIPROOF_QUERIES {
                return Err(CausalProofError::TooManyQueries);
            }
            for pair in keys.windows(2) {
                if pair[0] >= pair[1] {
                    return Err(CausalProofError::UnsortedQueries);
                }
            }

            let mut queries = Vec::with_capacity(keys.len());
            for key in keys {
                if self.keys.contains(key) {
                    queries.push(CausalQuery {
                        key: *key,
                        kind: CausalQueryKind::Inclusion,
                        terminal_depth: depth_u16(CAUSAL_DEPTH),
                    });
                } else {
                    queries.push(CausalQuery {
                        key: *key,
                        kind: CausalQueryKind::NonInclusion,
                        terminal_depth: depth_u16(self.non_inclusion_terminal_depth(key)),
                    });
                }
            }
            Ok(queries)
        }

        /// Walks the trie alongside the query set, emitting off-tree
        /// witnesses in witness-first depth-first order.
        #[allow(clippy::too_many_arguments)]
        fn emit_multiproof(
            &self,
            depth: usize,
            prefix: [u8; 32],
            queries: &[CausalQuery],
            segment: u32,
            next_segment: &mut u32,
            empty: &EmptyTable,
            witnesses: &mut Vec<CompressedCausalStep>,
            run: &mut Option<(u16, u16, u32)>,
        ) -> Result<(), CausalProofError> {
            let terminates = queries
                .iter()
                .any(|query| query.terminal_depth as usize == depth);
            if terminates {
                flush_multiproof_run(witnesses, run);
                return Ok(());
            }
            if depth >= CAUSAL_DEPTH {
                return Err(CausalProofError::TerminalConflict);
            }

            let cut = queries.partition_point(|query| causal_bit(&query.key, depth) == 0);
            let (left_queries, right_queries) = queries.split_at(cut);
            let byte_idx = depth / 8;
            let bit = 1_u8 << 7_usize.wrapping_sub(depth % 8);

            if left_queries.is_empty() || right_queries.is_empty() {
                let (sibling_prefix, child_prefix, child_queries) = if left_queries.is_empty() {
                    let mut sibling_prefix = prefix;
                    sibling_prefix[byte_idx] &= !bit;
                    let mut child_prefix = prefix;
                    child_prefix[byte_idx] |= bit;
                    (sibling_prefix, child_prefix, right_queries)
                } else {
                    let mut sibling_prefix = prefix;
                    sibling_prefix[byte_idx] |= bit;
                    let mut child_prefix = prefix;
                    child_prefix[byte_idx] &= !bit;
                    (sibling_prefix, child_prefix, left_queries)
                };
                let child_depth = depth_u16(depth.wrapping_add(1));
                let (hash, count) = self
                    .nodes
                    .get(&(child_depth, sibling_prefix))
                    .copied()
                    .unwrap_or((empty[depth.wrapping_add(1)], 0));
                push_multiproof_witness(witnesses, run, hash, count, child_depth, segment, empty);
                self.emit_multiproof(
                    depth.saturating_add(1),
                    child_prefix,
                    child_queries,
                    segment,
                    next_segment,
                    empty,
                    witnesses,
                    run,
                )?;
            } else {
                flush_multiproof_run(witnesses, run);
                let left_segment = *next_segment;
                *next_segment = next_segment.wrapping_add(1);
                let right_segment = *next_segment;
                *next_segment = next_segment.wrapping_add(1);
                let mut left_prefix = prefix;
                left_prefix[byte_idx] &= !bit;
                let mut right_prefix = prefix;
                right_prefix[byte_idx] |= bit;
                self.emit_multiproof(
                    depth.saturating_add(1),
                    left_prefix,
                    left_queries,
                    left_segment,
                    next_segment,
                    empty,
                    witnesses,
                    run,
                )?;
                self.emit_multiproof(
                    depth.saturating_add(1),
                    right_prefix,
                    right_queries,
                    right_segment,
                    next_segment,
                    empty,
                    witnesses,
                    run,
                )?;
            }
            Ok(())
        }

        /// Builds a canonical multiproof for `keys`.
        ///
        /// `keys` must be strictly ascending; membership decides the query
        /// kind and non-inclusion terminal depth. The returned proof is not
        /// self-describing: supply `self.root()` and `self.count()` to
        /// [`verify_causal_multiproof`].
        ///
        /// # Errors
        ///
        /// Returns [`CausalProofError`] if `keys` is empty, too long, or
        /// not strictly ascending.
        pub fn multiproof(&self, keys: &[Hash]) -> Result<CausalMultiproof, CausalProofError> {
            let queries = self.queries_for_multiproof(keys)?;
            let empty = empty_table();
            let mut witnesses = Vec::new();
            let mut next_segment = 1u32;
            let mut run: Option<(u16, u16, u32)> = None;
            self.emit_multiproof(
                0,
                [0u8; 32],
                &queries,
                0,
                &mut next_segment,
                &empty,
                &mut witnesses,
                &mut run,
            )?;
            flush_multiproof_run(&mut witnesses, &mut run);
            Ok(CausalMultiproof { queries, witnesses })
        }
    }

    impl CausalSet {
        /// Splits `prefix` (bits `0..d` already set to `key`'s path, the
        /// rest zero) into `key`'s two depth-`d+1` children: `(sibling,
        /// own)`. `sibling` is the subtree `key` does *not* descend into;
        /// `own` is the one it does. Shared by [`Self::inclusion_proof`]
        /// and [`Self::non_inclusion_proof`], whose only difference is what
        /// they do with `own` (walk it unconditionally vs. stop at the
        /// first empty one).
        fn step_prefixes(mut prefix: [u8; 32], key: &Hash, d: usize) -> ([u8; 32], [u8; 32]) {
            let mut sibling = prefix;
            let byte_idx = d / 8;
            let bit = 1_u8 << 7_usize.wrapping_sub(d % 8);
            if causal_bit(key, d) == 0 {
                // key goes left; sibling is right.
                sibling[byte_idx] |= bit;
                prefix[byte_idx] &= !bit;
            } else {
                // key goes right; sibling is left.
                sibling[byte_idx] &= !bit;
                prefix[byte_idx] |= bit;
            }
            (sibling, prefix)
        }

        /// Looks up the sibling at `(child_depth, sibling_prefix)`, falling
        /// back to the canonical empty node for that depth, and packages it
        /// as a proof step.
        fn sibling_step(
            &self,
            empty: &EmptyTable,
            child_depth: u16,
            sibling_prefix: [u8; 32],
            d: usize,
        ) -> CausalProofStep {
            let (sib_hash, sib_count) = self
                .nodes
                .get(&(child_depth, sibling_prefix))
                .copied()
                .unwrap_or((empty[d.wrapping_add(1)], 0));
            CausalProofStep {
                hash: sib_hash,
                count: sib_count,
            }
        }

        /// Returns the ordered (leaf-to-root) sibling path proving `key` is a
        /// member of `self`, along with `self`'s root and count. Returns
        /// [`None`] if `key` is not a member; there is no inclusion proof for
        /// a non-member. O(256 · log n) — walks the node cache.
        #[must_use]
        pub fn inclusion_proof(&self, key: &Hash) -> Option<(Vec<CausalProofStep>, Hash, u64)> {
            if self.keys.is_empty() || !self.keys.contains(key) {
                return None;
            }
            let empty = empty_table();
            let mut path = Vec::with_capacity(CAUSAL_DEPTH);
            let mut prefix = [0u8; 32];
            for d in 0..CAUSAL_DEPTH {
                let child_depth = depth_u16(d.wrapping_add(1));
                let (sibling_prefix, own_prefix) = Self::step_prefixes(prefix, key, d);
                path.push(self.sibling_step(&empty, child_depth, sibling_prefix, d));
                prefix = own_prefix;
            }
            let root_hash = self.root();
            let root_count = self.count();
            path.reverse();
            Some((path, root_hash, root_count))
        }

        /// Returns the ordered (leaf-to-root) sibling path proving `key` is
        /// NOT a member of `self` (the key-directed path terminates in a
        /// canonical empty subtree at the returned depth), along with
        /// `self`'s root and count. Returns [`None`] if `key` IS a member; no
        /// non-inclusion proof exists for a member. O(256 · log n) — walks the
        /// node cache.
        #[must_use]
        pub fn non_inclusion_proof(
            &self,
            key: &Hash,
        ) -> Option<(Vec<CausalProofStep>, usize, Hash, u64)> {
            let empty = empty_table();
            if self.keys.is_empty() {
                return Some((Vec::new(), 0, empty[0], 0));
            }
            // Walk down the key-directed path, collecting siblings, until we
            // hit an empty node (the key is not in the set).
            let mut path = Vec::new();
            let mut prefix = [0u8; 32];
            for d in 0..CAUSAL_DEPTH {
                let child_depth = depth_u16(d.wrapping_add(1));
                let (sibling_prefix, child_prefix) = Self::step_prefixes(prefix, key, d);
                path.push(self.sibling_step(&empty, child_depth, sibling_prefix, d));
                // Check if the child node on the key-directed path exists
                // and is non-empty.
                let child = self.nodes.get(&(child_depth, child_prefix));
                let child_is_empty = child.is_none_or(|(_, c)| *c == 0);
                if child_is_empty {
                    // Found the terminal: an empty subtree at depth d+1.
                    let root_hash = self.root();
                    let root_count = self.count();
                    path.reverse();
                    return Some((path, d.wrapping_add(1), root_hash, root_count));
                }
                prefix = child_prefix;
            }
            // All 256 levels are non-empty and key was found — this is
            // actually an inclusion case, but the caller asked for
            // non_inclusion_proof which returns None for members.
            None
        }
    }

    /// Recomputes `s`'s root from `key`'s `causal_leaf` and `path`
    /// (leaf-to-root ordered siblings) and reports whether it matches `root`
    /// and `count`.
    #[must_use]
    pub fn verify_causal_inclusion(
        key: &Hash,
        path: &[CausalProofStep],
        root: Hash,
        count: u64,
    ) -> bool {
        verify_causal_path(causal_leaf(*key), 1, CAUSAL_DEPTH, key, path, root, count)
    }

    /// Recomputes a root from the canonical empty hash at `terminal_depth`
    /// and `path` (leaf-to-root ordered siblings) and reports whether it
    /// matches `root` and `count`.
    #[must_use]
    pub fn verify_causal_non_inclusion(
        key: &Hash,
        terminal_depth: usize,
        path: &[CausalProofStep],
        root: Hash,
        count: u64,
    ) -> bool {
        if terminal_depth > CAUSAL_DEPTH {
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
        if let Some(s0) = path.first() {
            if s0.count == 0 && s0.hash == empty_table()[terminal_depth] {
                return false;
            }
        }
        // Under `std`, `empty_table` is built once and reused by root, proof,
        // and verification operations. The no_std fallback retains allocation-
        // free portability without requiring a synchronization primitive.
        verify_causal_path(
            empty_table()[terminal_depth],
            0,
            terminal_depth,
            key,
            path,
            root,
            count,
        )
    }

    /// Sums two subtree/sibling counts. A locally built causal set's
    /// population is bounded by the number of distinct 32-byte keys held in
    /// memory, so this sum cannot reach `u64::MAX`; `saturating_add` avoids a
    /// panic path without changing any reachable result. Verification of an
    /// untrusted path uses `checked_add` in `verify_causal_path` and rejects
    /// overflow, as the draft's "Room-version validity" section requires.
    fn count_sum(a: u64, b: u64) -> u64 {
        a.saturating_add(b)
    }

    /// Recomputes a causal trie root from a terminal node (either a
    /// `causal_leaf` and count 1, or a canonical empty hash and count 0) by
    /// applying `path`'s siblings from the level just above the terminal
    /// depth up to the root. `path` is ordered leaf-to-root (deepest sibling
    /// first), so `depth` walks downward from `terminal_depth - 1` to 0;
    /// `path.len() == terminal_depth` is checked first, so the decrement
    /// below never underflows past 0.
    ///
    /// The side (left/right) at each level is derived from `causal_bit(key,
    /// depth)`, not stored in the path — this removes a redundant wire field
    /// and eliminates an entire class of forgery.
    fn verify_causal_path(
        terminal_hash: Hash,
        terminal_count: u64,
        terminal_depth: usize,
        key: &Hash,
        path: &[CausalProofStep],
        root: Hash,
        count: u64,
    ) -> bool {
        if path.len() != terminal_depth {
            return false;
        }
        let mut cur_hash = terminal_hash;
        let mut cur_count = terminal_count;
        let mut depth = terminal_depth;
        for step in path {
            depth = depth.saturating_sub(1);
            let side = if causal_bit(key, depth) == 0 {
                CausalSide::Right
            } else {
                CausalSide::Left
            };
            cur_hash = match side {
                CausalSide::Left => {
                    causal_node(depth_u16(depth), step.hash, step.count, cur_hash, cur_count)
                }
                CausalSide::Right => {
                    causal_node(depth_u16(depth), cur_hash, cur_count, step.hash, step.count)
                }
            };
            cur_count = match cur_count.checked_add(step.count) {
                Some(sum) => sum,
                None => return false,
            };
        }
        cur_hash == root && cur_count == count
    }

    #[cfg(all(test, feature = "std"))]
    mod test_oracle {
        use super::*;

        #[derive(Debug, PartialEq, Eq)]
        pub(crate) enum TerminalKind {
            Leaf,
            Empty,
        }

        /// `subtree_root`, generalized to accept an empty key set.
        pub(crate) fn subtree_root_or_empty(keys: &[Hash], depth: usize) -> (Hash, u64) {
            if keys.is_empty() {
                (empty_table()[depth], 0)
            } else {
                subtree_root(keys, depth)
            }
        }

        /// Splits `keys` into (left, right) by their bit at `depth`, matching
        /// [`causal_bit`]'s MSB-first convention.
        fn partition_by_bit(keys: &[Hash], depth: usize) -> (Vec<Hash>, Vec<Hash>) {
            let mut left = Vec::new();
            let mut right = Vec::new();
            for k in keys {
                if causal_bit(k, depth) == 0 {
                    left.push(*k);
                } else {
                    right.push(*k);
                }
            }
            (left, right)
        }

        /// Independent recursive computation of the causal trie root for a
        /// given key set. Used as a differential oracle against the
        /// incremental node-cache implementation.
        pub(crate) fn subtree_root(keys: &[Hash], depth: usize) -> (Hash, u64) {
            if depth == CAUSAL_DEPTH {
                return (causal_leaf(keys[0]), 1);
            }
            let (left, right) = partition_by_bit(keys, depth);
            let next_depth = depth.saturating_add(1);
            let (left_hash, left_count) = subtree_root_or_empty(&left, next_depth);
            let (right_hash, right_count) = subtree_root_or_empty(&right, next_depth);
            (
                causal_node(
                    depth_u16(depth),
                    left_hash,
                    left_count,
                    right_hash,
                    right_count,
                ),
                count_sum(left_count, right_count),
            )
        }

        /// Sets bit `bit` (MSB-first, matching [`causal_bit`]) in `prefix`.
        fn set_bit(prefix: &mut [u8; 32], bit: usize) {
            prefix[bit / 8] |= 1 << (7_usize.wrapping_sub(bit % 8));
        }

        /// Clears bit `bit` (MSB-first, matching [`causal_bit`]) in `prefix`.
        fn clear_bit(prefix: &mut [u8; 32], bit: usize) {
            prefix[bit / 8] &= !(1 << (7_usize.wrapping_sub(bit % 8)));
        }

        /// Memoized causal-trie oracle.
        ///
        /// Builds every non-empty subtree of the trie over `keys` exactly
        /// once, keyed by `(depth, prefix)` the same way the production node
        /// cache is — `O(n·depth)` nodes total. A proof for any key is then
        /// just `O(depth)` memo lookups, instead of the from-scratch
        /// `O(n·depth²)` recompute the old `descend` paid per key (and
        /// `O(n²·depth²)` across the set). This is what lets the dense tests
        /// run `n` up to 64 at negligible cost.
        pub(crate) struct CausalOracle {
            nodes: std::collections::HashMap<(u16, [u8; 32]), (Hash, u64)>,
        }

        impl CausalOracle {
            /// Builds the memoized subtree table for `keys`.
            pub(crate) fn new(keys: &[Hash]) -> Self {
                let mut nodes = std::collections::HashMap::new();
                let empty = empty_table();
                Self::build(&mut nodes, keys, 0, [0u8; 32], &empty);
                Self { nodes }
            }

            fn build(
                nodes: &mut std::collections::HashMap<(u16, [u8; 32]), (Hash, u64)>,
                keys: &[Hash],
                depth: usize,
                prefix: [u8; 32],
                empty: &EmptyTable,
            ) {
                let Some(first) = keys.first() else {
                    return;
                };
                if depth == CAUSAL_DEPTH {
                    nodes.insert((depth_u16(depth), prefix), (causal_leaf(*first), 1));
                    return;
                }
                let (left, right) = partition_by_bit(keys, depth);
                let next_depth = depth.saturating_add(1);
                let mut left_prefix = prefix;
                let mut right_prefix = prefix;
                clear_bit(&mut left_prefix, depth);
                set_bit(&mut right_prefix, depth);
                Self::build(nodes, &left, next_depth, left_prefix, empty);
                Self::build(nodes, &right, next_depth, right_prefix, empty);
                let (left_hash, left_count) = nodes
                    .get(&(depth_u16(next_depth), left_prefix))
                    .copied()
                    .unwrap_or((empty[next_depth], 0));
                let (right_hash, right_count) = nodes
                    .get(&(depth_u16(next_depth), right_prefix))
                    .copied()
                    .unwrap_or((empty[next_depth], 0));
                nodes.insert(
                    (depth_u16(depth), prefix),
                    (
                        causal_node(
                            depth_u16(depth),
                            left_hash,
                            left_count,
                            right_hash,
                            right_count,
                        ),
                        count_sum(left_count, right_count),
                    ),
                );
            }

            /// Root (`hash`, `count`) of the whole key set — the node at
            /// depth 0, or the canonical empty root.
            pub(crate) fn root(&self) -> (Hash, u64) {
                self.nodes
                    .get(&(depth_u16(0), [0u8; 32]))
                    .copied()
                    .unwrap_or((empty_table()[0], 0))
            }

            /// The root (`hash`, `count`) of the whole key set, plus the
            /// leaf-to-root sibling path along `target`'s bit-directed
            /// descent. A member ends in [`TerminalKind::Leaf`] at
            /// [`CAUSAL_DEPTH`]; a non-member ends in [`TerminalKind::Empty`]
            /// at the first depth whose target-directed subtree is empty.
            pub(crate) fn descend(
                &self,
                target: &Hash,
            ) -> (Hash, u64, Vec<CausalProofStep>, TerminalKind, usize) {
                let empty = empty_table();
                let mut path = Vec::with_capacity(CAUSAL_DEPTH);
                let mut prefix = [0u8; 32];
                let mut depth = 0;
                let (kind, term_depth) = loop {
                    if !self.nodes.contains_key(&(depth_u16(depth), prefix)) {
                        break (TerminalKind::Empty, depth);
                    }
                    if depth == CAUSAL_DEPTH {
                        break (TerminalKind::Leaf, depth);
                    }
                    let next_depth = depth.saturating_add(1);
                    let mut sibling_prefix = prefix;
                    if causal_bit(target, depth) == 0 {
                        set_bit(&mut sibling_prefix, depth);
                        clear_bit(&mut prefix, depth);
                    } else {
                        clear_bit(&mut sibling_prefix, depth);
                        set_bit(&mut prefix, depth);
                    }
                    let (sibling_hash, sibling_count) = self
                        .nodes
                        .get(&(depth_u16(next_depth), sibling_prefix))
                        .copied()
                        .unwrap_or((empty[next_depth], 0));
                    path.push(CausalProofStep {
                        hash: sibling_hash,
                        count: sibling_count,
                    });
                    depth = next_depth;
                };
                path.reverse();
                let (root_hash, root_count) = self.root();
                (root_hash, root_count, path, kind, term_depth)
            }
        }
    }

    /// Differential coverage comparing the incremental node-cache
    /// implementation against [`test_oracle`]'s independent recursive
    /// computation.
    ///
    /// This lives here (rather than in `tests/unit/test_causal.rs`) because
    /// `test_oracle` is `pub(crate)` and gated on `#[cfg(test)]`: it is only
    /// compiled in when this crate builds *itself* under test (`cargo test
    /// --lib`), not when an external integration-test binary links this
    /// crate as an ordinary dependency. Only a same-crate `#[cfg(test)]`
    /// module can see it.
    #[cfg(all(test, feature = "std"))]
    mod tests {
        use super::test_oracle::{subtree_root_or_empty, CausalOracle, TerminalKind};
        use super::*;

        /// A key with exactly one bit set, at bit index `bit` (MSB-first,
        /// matching [`causal_bit`]).
        ///
        /// Deliberately not `HASH_SIZE`-uniform: a same-byte key such as
        /// `[0xAA; 32]` can't distinguish a correct `byte_idx`/`bit_idx`
        /// split from an off-by-one at a byte boundary, because every bit in
        /// the key is identical either side of the boundary. A single-bit
        /// key makes the boundary observable.
        fn bit_key(bit: usize) -> Hash {
            let mut k = [0u8; 32];
            k[bit / 8] |= 1 << (7_usize.wrapping_sub(bit % 8));
            k
        }

        /// Deterministic xorshift64 → 256-bit keys. Every byte of each key
        /// is populated, exercising Phase 2's tail-zeroing loop and
        /// intra-byte mask across all 32 bytes.
        fn dense_keys(seed: u64, count: usize) -> Vec<Hash> {
            let mut state = seed;
            let mut keys = Vec::with_capacity(count);
            for _ in 0..count {
                let mut k = [0u8; 32];
                for chunk in k.chunks_mut(8) {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    chunk.copy_from_slice(&state.to_le_bytes());
                }
                keys.push(k);
            }
            keys
        }

        /// Asserts `set` and `oracle` agree with each other and with
        /// `(ref_root, ref_count)`, then cross-checks every inclusion proof
        /// in `keys` between the two. `label` is appended to failure
        /// messages to disambiguate which test/iteration failed.
        fn assert_matches_oracle(
            set: &CausalSet,
            oracle: &CausalOracle,
            ref_root: Hash,
            ref_count: u64,
            keys: &[Hash],
            label: &str,
        ) {
            assert_eq!(set.root(), ref_root, "root diverges{label}");
            assert_eq!(set.count(), ref_count, "count diverges{label}");
            assert_eq!(
                oracle.root(),
                (ref_root, ref_count),
                "oracle root diverges{label}"
            );

            for k in keys {
                let (path, root, count) = set.inclusion_proof(k).expect("key is a member");
                let (oracle_hash, oracle_count, oracle_path, kind, term_depth) = oracle.descend(k);
                assert!(matches!(kind, TerminalKind::Leaf));
                assert_eq!(term_depth, CAUSAL_DEPTH);
                assert_eq!(oracle_hash, root, "inclusion hash diverges{label}");
                assert_eq!(oracle_count, count, "inclusion count diverges{label}");
                assert_eq!(oracle_path, path, "inclusion path diverges{label}");
                assert!(verify_causal_inclusion(k, &path, root, count));
            }
        }

        /// Asserts a non-inclusion proof for `absent` against `set` matches
        /// `oracle`'s descent. `label` is appended to failure messages.
        fn assert_non_inclusion_matches_oracle(
            set: &CausalSet,
            oracle: &CausalOracle,
            absent: &Hash,
            label: &str,
        ) {
            let (oracle_hash, oracle_count, oracle_path, kind, term_depth) = oracle.descend(absent);
            assert!(matches!(kind, TerminalKind::Empty));
            let (path, depth, root, count) = set
                .non_inclusion_proof(absent)
                .expect("key is not a member");
            assert_eq!(depth, term_depth);
            assert_eq!(oracle_hash, root);
            assert_eq!(oracle_count, count);
            assert_eq!(oracle_path, path, "non-inclusion path diverges{label}");
            assert!(verify_causal_non_inclusion(
                absent, depth, &path, root, count
            ));
        }

        /// Cross-checks `CausalSet`'s incremental root/proofs against the
        /// recursive oracle for keys that differ only at the byte-boundary
        /// bits (7/8, 15/16) and the final bit (255) — exactly where a strip
        /// or shift bug in `insert_mut`'s bit arithmetic would show up, and
        /// exactly what an all-identical-byte test key (like `key()` in
        /// `tests/unit/test_causal.rs`) cannot exercise.
        #[test]
        fn differential_root_and_proofs_at_boundary_bits() {
            let bits = [7_usize, 8, 15, 16, 255];
            let keys: Vec<Hash> = bits.iter().copied().map(bit_key).collect();

            // CausalOracle::build recurses 256 levels; subtree_root recurses 256
            // levels for each subtree. Use a larger stack to avoid
            // overflow in the oracle.
            let child = std::thread::Builder::new()
                .stack_size(16 * 1024 * 1024)
                .spawn(move || {
                    let mut set = CausalSet::empty();
                    for &k in &keys {
                        set.insert_mut(k);
                    }
                    let oracle = CausalOracle::new(&keys);

                    let (ref_root, ref_count) = subtree_root_or_empty(&keys, 0);
                    assert_matches_oracle(&set, &oracle, ref_root, ref_count, &keys, "");

                    // Bit 47 is the reviewer-flagged boundary this test exists
                    // to cover: absent from the member set, it must terminate
                    // in an empty subtree whose depth and path match the
                    // oracle exactly (the terminal hash is the hash of the
                    // subtree containing all 5 keys at the terminal depth —
                    // the non-empty sibling — NOT empty[term_depth]).
                    let absent = bit_key(47);
                    assert_non_inclusion_matches_oracle(&set, &oracle, &absent, "");
                })
                .unwrap();
            child.join().unwrap();
        }

        /// Regression test for the oracle's terminal precedence: a
        /// non-member that diverges from every set member *only* in the
        /// final bit (255) must terminate as [`TerminalKind::Empty`] at
        /// [`CAUSAL_DEPTH`], not [`TerminalKind::Leaf`]. The old `descend`
        /// checked empty-subtree before leaf, and [`CausalOracle::descend`]
        /// must keep that precedence — an earlier order declared `Leaf` at
        /// depth 256 without confirming the target-directed leaf node
        /// actually exists.
        #[test]
        fn oracle_non_member_diverging_only_in_final_bit() {
            // Member = bit_key(0); absent = same key with bit 255 flipped,
            // so it shares bits 0..254 with the member and diverges only at
            // the very last bit.
            let member = bit_key(0);
            let mut absent = member;
            absent[31] |= 0x01; // bit 255 (byte 31, MSB-first, LSB).
            assert_ne!(absent, member);

            let child = std::thread::Builder::new()
                .stack_size(16 * 1024 * 1024)
                .spawn(move || {
                    let oracle = CausalOracle::new(&[member]);
                    let (root_hash, root_count, path, kind, term_depth) = oracle.descend(&absent);

                    assert_eq!(kind, TerminalKind::Empty, "must terminate Empty, not Leaf");
                    assert_eq!(term_depth, CAUSAL_DEPTH);
                    assert_eq!((root_hash, root_count), oracle.root());
                    assert_eq!(path.len(), CAUSAL_DEPTH);
                    // Deepest sibling (pushed last, reversed to first) is the
                    // member's leaf at depth 256.
                    let first = path.first().expect("full-depth path");
                    assert_eq!(first.count, 1);
                    assert_eq!(first.hash, causal_leaf(member));

                    // Cross-check the incremental cache reaches the same
                    // terminal depth and path.
                    let mut set = CausalSet::empty();
                    set.insert_mut(member);
                    let (prod_path, prod_depth, prod_root, prod_count) = set
                        .non_inclusion_proof(&absent)
                        .expect("absent key is not a member");
                    assert_eq!(prod_depth, term_depth);
                    assert_eq!((prod_root, prod_count), oracle.root());
                    assert_eq!(prod_path, path);
                })
                .unwrap();
            child.join().unwrap();
        }

        /// Dense pseudorandom keys: exercises the intra-byte mask
        /// (`child_prefix[byte_idx] &= 0xFF << (7 - bit_idx)`) and
        /// tail-zeroing loop (`child_prefix[(byte_idx + 1)..32] = 0`) on
        /// keys where those bytes are non-trivial — the exact gap left by
        /// single-bit keys. Tests n=1, n=2 (trivial degeneracies), and
        /// n=16, n=32 (dense enough that Phase 2 recurses through many
        /// non-trivial prefixes). The memoized [`CausalOracle`] keeps the
        /// per-key proof descent `O(depth)` regardless of `n`.
        ///
        /// The sizes are independent and each pays a 256-deep descent per
        /// key, so they run concurrently and wall time is the slowest case
        /// rather than their sum. Every worker takes its own oversized stack
        /// because `subtree_root` recurses to [`CAUSAL_DEPTH`].
        #[test]
        fn differential_root_and_proofs_dense_random() {
            let workers: Vec<_> = [1, 2, 16, 32]
                .into_iter()
                .map(|n| {
                    std::thread::Builder::new()
                        .stack_size(16 * 1024 * 1024)
                        .spawn(move || {
                            let keys = dense_keys(0xDEAD_BEEF_CAFE_1234, n);
                            let oracle = CausalOracle::new(&keys);

                            let mut set = CausalSet::empty();
                            for &k in &keys {
                                set.insert_mut(k);
                            }

                            let (ref_root, ref_count) = subtree_root_or_empty(&keys, 0);
                            let label = alloc::format!(" at n={n}");
                            // Root/count are checked against the full set; the
                            // per-key proof descents dominate cost, so the
                            // largest case spot-checks a few keys only (n<=16
                            // already covers every key).
                            // Sorted bytewise = tree order (descent is MSB-first), so
                            // striding the sorted keys samples distinct prefixes.
                            let proof_keys: alloc::borrow::Cow<'_, [Hash]> = if n > 16 {
                                let mut sorted = keys.clone();
                                sorted.sort_unstable();
                                alloc::borrow::Cow::Owned(
                                    sorted.into_iter().step_by(n / 4).collect(),
                                )
                            } else {
                                alloc::borrow::Cow::Borrowed(&keys)
                            };
                            assert_matches_oracle(
                                &set,
                                &oracle,
                                ref_root,
                                ref_count,
                                &proof_keys,
                                &label,
                            );

                            // Non-inclusion: pick a key not in the set.
                            let absent = dense_keys(0xBEEF_CAFE_1234_DEAD, 1)[0];
                            assert_non_inclusion_matches_oracle(&set, &oracle, &absent, &label);
                        })
                        .unwrap()
                })
                .collect();
            for worker in workers {
                worker.join().unwrap();
            }
        }

        /// Same cross-check, insertion-order independence: the oracle takes
        /// a flat key slice, so this also confirms the incremental cache
        /// doesn't depend on the order keys were inserted in. Compares both
        /// roots AND inclusion/non-inclusion proofs — an ordering bug that
        /// produced a correct root with a stale sibling would slip through
        /// root-only comparison.
        #[test]
        fn differential_root_is_order_independent() {
            let bits = [7_usize, 8, 15, 16, 255];
            let bit_keys: Vec<Hash> = bits.iter().copied().map(bit_key).collect();
            let dense = dense_keys(0xCAFE_1234_DEAD_BEEF, 16);

            let child = std::thread::Builder::new()
                .stack_size(16 * 1024 * 1024)
                .spawn(move || {
                    for (label, keys) in [("bit", bit_keys.as_slice()), ("dense", dense.as_slice())]
                    {
                        let mut forward = CausalSet::empty();
                        for &k in keys {
                            forward.insert_mut(k);
                        }
                        let mut reverse = CausalSet::empty();
                        for &k in keys.iter().rev() {
                            reverse.insert_mut(k);
                        }

                        let (ref_root, ref_count) = subtree_root_or_empty(keys, 0);
                        assert_eq!(forward.root(), ref_root);
                        assert_eq!(reverse.root(), ref_root);
                        assert_eq!(forward.count(), ref_count);
                        assert_eq!(reverse.count(), ref_count);

                        // Compare inclusion proofs under both orderings.
                        for &k in keys {
                            let (f_path, f_root, f_count) = forward.inclusion_proof(&k).unwrap();
                            let (r_path, r_root, r_count) = reverse.inclusion_proof(&k).unwrap();
                            assert_eq!(f_root, r_root, "{label}: inclusion root diverges");
                            assert_eq!(f_count, r_count, "{label}: inclusion count diverges");
                            assert_eq!(f_path, r_path, "{label}: inclusion path diverges");
                        }

                        // Compare non-inclusion proofs.
                        let absent = dense_keys(0xBEEF_CAFE_1234_DEAD, 1)[0];
                        let (f_path, f_depth, f_root, f_count) =
                            forward.non_inclusion_proof(&absent).unwrap();
                        let (r_path, r_depth, r_root, r_count) =
                            reverse.non_inclusion_proof(&absent).unwrap();
                        assert_eq!(f_root, r_root, "{label}: non-inclusion root diverges");
                        assert_eq!(f_count, r_count, "{label}: non-inclusion count diverges");
                        assert_eq!(f_depth, r_depth, "{label}: non-inclusion depth diverges");
                        assert_eq!(f_path, r_path, "{label}: non-inclusion path diverges");
                    }
                })
                .unwrap();
            child.join().unwrap();
        }

        /// Differential test for `CausalSet::union`: split a dense key set
        /// into halves, build each half with `insert_mut`, then merge with
        /// `union` and verify the result matches the oracle for the full set.
        #[test]
        fn differential_union_matches_oracle() {
            let child = std::thread::Builder::new()
                .stack_size(16 * 1024 * 1024)
                .spawn(move || {
                    let keys = dense_keys(0xFACE_4321_BEEF_0000, 16);
                    let (left, right) = keys.split_at(8);

                    let mut a = CausalSet::empty();
                    for &k in left {
                        a.insert_mut(k);
                    }
                    let mut b = CausalSet::empty();
                    for &k in right {
                        b.insert_mut(k);
                    }

                    let merged = a.union(&b);
                    let (ref_root, ref_count) = subtree_root_or_empty(&keys, 0);
                    assert_eq!(merged.root(), ref_root, "union root diverges");
                    assert_eq!(merged.count(), ref_count, "union count diverges");

                    for &k in &keys {
                        let (path, root, count) =
                            merged.inclusion_proof(&k).expect("key is a member");
                        assert!(verify_causal_inclusion(&k, &path, root, count));
                    }

                    let absent = dense_keys(0x0000_BEEF_4321_FACE, 1)[0];
                    let (path, depth, root, count) =
                        merged.non_inclusion_proof(&absent).expect("key absent");
                    assert!(verify_causal_non_inclusion(
                        &absent, depth, &path, root, count
                    ));
                })
                .unwrap();
            child.join().unwrap();
        }

        /// Differential test for `CausalSet::extend`: build a set from one
        /// half, extend with the other, and verify root/count/proofs against
        /// the oracle for the full key set.
        #[test]
        fn differential_extend_matches_oracle() {
            let child = std::thread::Builder::new()
                .stack_size(16 * 1024 * 1024)
                .spawn(move || {
                    let keys = dense_keys(0x1234_5678_9ABC_DEF0, 16);
                    let (left, right) = keys.split_at(8);

                    let mut set = CausalSet::empty();
                    for &k in left {
                        set.insert_mut(k);
                    }
                    set.extend(right.iter().copied());

                    let (ref_root, ref_count) = subtree_root_or_empty(&keys, 0);
                    assert_eq!(set.root(), ref_root, "extend root diverges");
                    assert_eq!(set.count(), ref_count, "extend count diverges");

                    for &k in &keys {
                        let (path, root, count) = set.inclusion_proof(&k).expect("key is a member");
                        assert!(verify_causal_inclusion(&k, &path, root, count));
                    }

                    let absent = dense_keys(0xFEDC_BA98_7654_3210, 1)[0];
                    let (path, depth, root, count) =
                        set.non_inclusion_proof(&absent).expect("key absent");
                    assert!(verify_causal_non_inclusion(
                        &absent, depth, &path, root, count
                    ));
                })
                .unwrap();
            child.join().unwrap();
        }

        /// Regression test for a non-minimality attack on non-inclusion
        /// proofs: prepend an empty-table step and bump `terminal_depth` by 1.
        /// The prepended fold produces empty[terminal_depth-1] by
        /// construction, so the proof is length-consistent and verifies
        /// against the original root. Run BEFORE applying the minimality
        /// fix to confirm the bug exists.
        #[test]
        fn non_minimal_terminal_depth_is_rejected() {
            let (a, b) = (bit_key(7), bit_key(8));
            let absent = bit_key(47);
            let mut set = CausalSet::empty();
            set.insert_mut(a);
            set.insert_mut(b);

            let (path, t, root, count) = set.non_inclusion_proof(&absent).unwrap();
            assert!(verify_causal_non_inclusion(&absent, t, &path, root, count));

            let mut extended = alloc::vec![CausalProofStep {
                hash: empty_table()[t + 1],
                count: 0,
            }];
            extended.extend_from_slice(&path);
            // Pre-fix: this assertion FAILS — the non-minimal proof
            // passes verification. Post-fix: it must pass (reject).
            assert!(!verify_causal_non_inclusion(
                &absent,
                t + 1,
                &extended,
                root,
                count
            ));
        }

        // ---- Multiproofs ---------------------------------------------------

        fn set_from_keys(keys: &[Hash]) -> CausalSet {
            let mut set = CausalSet::empty();
            for &key in keys {
                set.insert_mut(key);
            }
            set
        }

        /// Builds and verifies a multiproof, then cross-checks every query
        /// result against the independent single-key proof.
        fn assert_multiproof_ok(set: &CausalSet, keys: &[Hash]) {
            let proof = set.multiproof(keys).expect("build multiproof");
            let verdict = verify_causal_multiproof(&proof, set.root(), set.count())
                .expect("structurally valid multiproof");
            assert!(verdict, "multiproof did not verify");

            for query in &proof.queries {
                match query.kind {
                    CausalQueryKind::Inclusion => {
                        let (path, root, count) =
                            set.inclusion_proof(&query.key).expect("query is a member");
                        assert!(verify_causal_inclusion(&query.key, &path, root, count));
                    }
                    CausalQueryKind::NonInclusion => {
                        let (path, depth, root, count) = set
                            .non_inclusion_proof(&query.key)
                            .expect("query is absent");
                        assert_eq!(depth, query.terminal_depth as usize);
                        assert!(verify_causal_non_inclusion(
                            &query.key, depth, &path, root, count
                        ));
                    }
                }
            }
        }

        fn plan_and_expand(proof: &CausalMultiproof) -> Vec<CausalProofStep> {
            let mut slots = Vec::new();
            let mut next_segment = 1u32;
            plan_multiproof(0, &proof.queries, 0, &mut next_segment, &mut slots).expect("plan");
            expand_multiproof_witnesses(&proof.witnesses, &slots).expect("expand")
        }

        /// Cross-checks the planned witness stream against a single-key path
        /// and confirms the proof verifies.
        fn assert_plan_matches_path(
            proof: &CausalMultiproof,
            path: &[CausalProofStep],
            set: &CausalSet,
        ) {
            let reversed: Vec<CausalProofStep> = path.iter().rev().copied().collect();
            assert_eq!(plan_and_expand(proof), reversed);
            assert!(verify_causal_multiproof(proof, set.root(), set.count()).unwrap());
        }

        /// Asserts verification fails with exactly `expected`.
        fn assert_multiproof_error(
            proof: &CausalMultiproof,
            set: &CausalSet,
            expected: CausalProofError,
        ) {
            assert_eq!(
                verify_causal_multiproof(proof, set.root(), set.count()),
                Err(expected)
            );
        }

        /// A non-inclusion claim at `terminal_depth`.
        fn absent_query(key: Hash, terminal_depth: u16) -> CausalQuery {
            CausalQuery {
                key,
                kind: CausalQueryKind::NonInclusion,
                terminal_depth,
            }
        }

        #[test]
        fn multiproof_single_query_matches_single_key_path() {
            let members = [bit_key(7), bit_key(8), bit_key(255)];
            let set = set_from_keys(&members);

            for &key in &members {
                let proof = set.multiproof(&[key]).unwrap();
                assert_eq!(proof.queries.len(), 1);
                assert_eq!(proof.queries[0].kind, CausalQueryKind::Inclusion);
                let (path, _, _) = set.inclusion_proof(&key).unwrap();
                assert_plan_matches_path(&proof, &path, &set);
            }

            let absent = bit_key(47);
            let proof = set.multiproof(&[absent]).unwrap();
            assert_eq!(proof.queries[0].kind, CausalQueryKind::NonInclusion);
            let (path, depth, _, _) = set.non_inclusion_proof(&absent).unwrap();
            assert_eq!(depth, proof.queries[0].terminal_depth as usize);
            assert_plan_matches_path(&proof, &path, &set);
        }

        #[test]
        fn multiproof_streaming_matches_batch() {
            let members = dense_keys(0xA11C_E000_1234_5678, 24);
            let set = set_from_keys(&members);
            let mut queries = members.clone();
            queries.extend(dense_keys(0xA11C_E000_8765_4321, 6));
            queries.sort_unstable();
            queries.dedup();

            let proof = set.multiproof(&queries).unwrap();
            assert_eq!(
                verify_causal_multiproof(&proof, set.root(), set.count()),
                verify_causal_multiproof_batch(&proof, set.root(), set.count())
            );

            // Mutations must fail identically, including the error class.
            let bytes = proof.encode();
            for index in (0..bytes.len()).step_by(7) {
                let mut mutated = bytes.clone();
                mutated[index] ^= 0x01;
                if let Ok(decoded) = CausalMultiproof::decode(&mutated) {
                    assert_eq!(
                        verify_causal_multiproof(&decoded, set.root(), set.count()),
                        verify_causal_multiproof_batch(&decoded, set.root(), set.count()),
                        "streaming/batch mismatch at byte {index}"
                    );
                }
            }
        }

        #[test]
        fn multiproof_exhaustive_small_tries() {
            let pool = [bit_key(0), bit_key(1), bit_key(2), bit_key(255)];
            for membership in 0u8..16 {
                let members: Vec<Hash> = pool
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| membership & (1 << index) != 0)
                    .map(|(_, key)| *key)
                    .collect();
                let set = set_from_keys(&members);
                for query_mask in 1u8..16 {
                    let mut queries: Vec<Hash> = pool
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| query_mask & (1 << index) != 0)
                        .map(|(_, key)| *key)
                        .collect();
                    queries.sort_unstable();
                    assert_multiproof_ok(&set, &queries);
                }
            }
        }

        #[test]
        fn multiproof_mixed_dense_verifies_and_size_bound_holds() {
            let members = dense_keys(0x5EED_1234_ABCD_0001, 32);
            let set = set_from_keys(&members);
            let mut sorted = members.clone();
            sorted.sort_unstable();

            let mut queries: Vec<Hash> = sorted.iter().copied().step_by(3).collect();
            queries.extend(dense_keys(0x5EED_1234_ABCD_0002, 8));
            queries.sort_unstable();
            queries.dedup();
            assert_multiproof_ok(&set, &queries);

            let proof = set.multiproof(&queries).unwrap();
            let steps = proof
                .witnesses
                .iter()
                .filter(|witness| matches!(witness, CompressedCausalStep::Step(_)))
                .count();
            let expanded: usize = proof
                .witnesses
                .iter()
                .map(|witness| match witness {
                    CompressedCausalStep::Step(_) => 1,
                    CompressedCausalStep::EmptyRun { length, .. } => *length as usize,
                })
                .sum();
            assert!(expanded <= CAUSAL_DEPTH * queries.len());
            let encoded = proof.encode();
            assert!(encoded.len() <= 1 + 45 * queries.len() + 46 * steps);

            let decoded = CausalMultiproof::decode(&encoded).unwrap();
            assert_eq!(decoded, proof);
            assert_eq!(decoded.encode(), encoded);
        }

        #[test]
        fn multiproof_mutations_never_verify() {
            let key = bit_key(0);
            let set = set_from_keys(&[key]);
            let proof = set.multiproof(&[key]).unwrap();
            let bytes = proof.encode();
            for index in 0..bytes.len() {
                for bit in 0..8 {
                    let mut mutated = bytes.clone();
                    mutated[index] ^= 1 << bit;
                    if let Ok(decoded) = CausalMultiproof::decode(&mutated) {
                        let verdict = verify_causal_multiproof(&decoded, set.root(), set.count())
                            .unwrap_or(false);
                        assert!(
                            !verdict,
                            "mutation at byte {index} bit {bit} still verified"
                        );
                    }
                }
            }
        }

        #[test]
        fn multiproof_rejects_bad_query_sets() {
            let set = set_from_keys(&[bit_key(7), bit_key(8)]);
            assert!(matches!(
                set.multiproof(&[]),
                Err(CausalProofError::NoQueries)
            ));
            assert!(matches!(
                set.multiproof(&[bit_key(0), [0u8; 32]]),
                Err(CausalProofError::UnsortedQueries)
            ));
            assert!(matches!(
                set.multiproof(&[bit_key(7), bit_key(7)]),
                Err(CausalProofError::UnsortedQueries)
            ));

            let mut too_many = dense_keys(0x1111_2222_3333_4444, MAX_MULTIPROOF_QUERIES + 8);
            too_many.sort_unstable();
            too_many.dedup();
            assert!(too_many.len() > MAX_MULTIPROOF_QUERIES);
            assert!(matches!(
                set.multiproof(&too_many),
                Err(CausalProofError::TooManyQueries)
            ));

            let mut proof = set.multiproof(&[bit_key(7)]).unwrap();
            proof.queries[0].terminal_depth = 100;
            assert_multiproof_error(&proof, &set, CausalProofError::InvalidDepth(100));
        }

        #[test]
        fn multiproof_rejects_non_minimal_terminal() {
            let left = [0u8; 32];
            let right = bit_key(0);
            let proof = CausalMultiproof {
                queries: alloc::vec![absent_query(left, 1), absent_query(right, 1)],
                witnesses: Vec::new(),
            };
            let set = CausalSet::empty();
            assert_multiproof_error(&proof, &set, CausalProofError::NonMinimalTerminal);
        }

        #[test]
        fn multiproof_rejects_terminal_conflict() {
            let shared = [0u8; 32];
            let deeper = bit_key(1);
            let proof = CausalMultiproof {
                queries: alloc::vec![absent_query(shared, 1), absent_query(deeper, 2)],
                witnesses: Vec::new(),
            };
            let set = CausalSet::empty();
            assert_multiproof_error(&proof, &set, CausalProofError::TerminalConflict);
        }

        #[test]
        fn multiproof_rejects_cross_segment_run() {
            // Both keys go left at bit 0, so the root chain has one slot at
            // depth 1; they branch at bit 1, so that segment ends there. A
            // two-slot run starting at depth 1 crosses the branch.
            let set = set_from_keys(&[[0u8; 32], bit_key(1)]);
            let proof = CausalMultiproof {
                queries: alloc::vec![
                    CausalQuery {
                        key: [0u8; 32],
                        kind: CausalQueryKind::Inclusion,
                        terminal_depth: 256,
                    },
                    CausalQuery {
                        key: bit_key(1),
                        kind: CausalQueryKind::Inclusion,
                        terminal_depth: 256,
                    },
                ],
                witnesses: alloc::vec![CompressedCausalStep::EmptyRun {
                    start_depth: 1,
                    length: 2,
                }],
            };
            assert_multiproof_error(&proof, &set, CausalProofError::RunCrossesSegment);
        }

        #[test]
        fn multiproof_rejects_noncanonical_step_and_nonmaximal_run() {
            let key = bit_key(0);
            let set = set_from_keys(&[key]);
            let proof = set.multiproof(&[key]).unwrap();

            let mut noncanonical = proof.clone();
            noncanonical.witnesses[0] = CompressedCausalStep::Step(CausalProofStep {
                hash: empty_table()[1],
                count: 0,
            });
            assert!(matches!(
                verify_causal_multiproof(&noncanonical, set.root(), set.count()),
                Err(CausalProofError::NonCanonicalStep)
            ));

            let position = proof.witnesses.iter().position(|witness| {
                matches!(witness, CompressedCausalStep::EmptyRun { length, .. } if *length >= 2)
            });
            if let Some(position) = position {
                let mut split = proof.clone();
                let CompressedCausalStep::EmptyRun {
                    start_depth,
                    length,
                } = split.witnesses[position]
                else {
                    unreachable!();
                };
                split.witnesses[position] = CompressedCausalStep::EmptyRun {
                    start_depth,
                    length: 1,
                };
                split.witnesses.insert(
                    position + 1,
                    CompressedCausalStep::EmptyRun {
                        start_depth: start_depth + 1,
                        length: length - 1,
                    },
                );
                assert!(matches!(
                    verify_causal_multiproof(&split, set.root(), set.count()),
                    Err(CausalProofError::NonMaximalRun)
                ));
            }
        }

        #[test]
        fn multiproof_rejects_truncated_and_excess_witnesses() {
            let key = bit_key(0);
            let set = set_from_keys(&[key]);
            let proof = set.multiproof(&[key]).unwrap();

            let mut truncated = proof.clone();
            truncated.witnesses.pop();
            assert!(matches!(
                verify_causal_multiproof(&truncated, set.root(), set.count()),
                Err(CausalProofError::Truncated)
            ));

            let mut excess = proof.clone();
            excess
                .witnesses
                .push(CompressedCausalStep::Step(CausalProofStep {
                    hash: [7u8; 32],
                    count: 1,
                }));
            assert!(matches!(
                verify_causal_multiproof(&excess, set.root(), set.count()),
                Err(CausalProofError::ExcessData)
            ));
        }

        #[test]
        fn multiproof_rejects_count_overflow() {
            let key = bit_key(0);
            let set = set_from_keys(&[key]);
            let proof = CausalMultiproof {
                queries: alloc::vec![CausalQuery {
                    key,
                    kind: CausalQueryKind::Inclusion,
                    terminal_depth: 256,
                }],
                witnesses: alloc::vec![
                    CompressedCausalStep::Step(CausalProofStep {
                        hash: [9u8; 32],
                        count: u64::MAX,
                    }),
                    CompressedCausalStep::EmptyRun {
                        start_depth: 2,
                        length: 255,
                    },
                ],
            };
            assert_multiproof_error(&proof, &set, CausalProofError::CountOverflow);
        }

        #[test]
        fn multiproof_decode_rejects_unknown_tags_and_trailing_bytes() {
            let mut unknown_query = Vec::new();
            unknown_query.extend_from_slice(&1u16.to_be_bytes());
            unknown_query.extend_from_slice(&[0u8; 32]);
            unknown_query.push(0x02);
            unknown_query.extend_from_slice(&256u16.to_be_bytes());
            unknown_query.extend_from_slice(&0u32.to_be_bytes());
            assert!(matches!(
                CausalMultiproof::decode(&unknown_query),
                Err(CausalProofError::UnknownTag)
            ));

            let mut unknown_witness = Vec::new();
            unknown_witness.extend_from_slice(&1u16.to_be_bytes());
            unknown_witness.extend_from_slice(&[0u8; 32]);
            unknown_witness.push(0x00);
            unknown_witness.extend_from_slice(&256u16.to_be_bytes());
            unknown_witness.extend_from_slice(&1u32.to_be_bytes());
            unknown_witness.push(0x02);
            assert!(matches!(
                CausalMultiproof::decode(&unknown_witness),
                Err(CausalProofError::UnknownTag)
            ));

            // q=1 admits at most 513 encoded witness entries under the hard
            // size bound, so reject a larger declared count before parsing.
            let mut oversized = Vec::new();
            oversized.extend_from_slice(&1u16.to_be_bytes());
            oversized.extend_from_slice(&[0u8; 32]);
            oversized.push(0x00);
            oversized.extend_from_slice(&256u16.to_be_bytes());
            oversized.extend_from_slice(&514u32.to_be_bytes());
            assert!(matches!(
                CausalMultiproof::decode(&oversized),
                Err(CausalProofError::ExcessData)
            ));

            let set = set_from_keys(&[bit_key(0)]);
            let proof = set.multiproof(&[bit_key(0)]).unwrap();
            let mut trailing = proof.encode();
            trailing.push(0);
            assert!(matches!(
                CausalMultiproof::decode(&trailing),
                Err(CausalProofError::ExcessData)
            ));
        }

        #[test]
        fn multiproof_shared_empty_terminal() {
            let set = CausalSet::empty();
            let mut queries = [bit_key(1), bit_key(2), bit_key(3)];
            queries.sort_unstable();
            let proof = set.multiproof(&queries).unwrap();
            assert_eq!(proof.witnesses.len(), 0);
            assert!(proof.queries.iter().all(|query| query.terminal_depth == 0));
            assert!(verify_causal_multiproof(&proof, set.root(), set.count()).unwrap());
        }

        #[test]
        fn multiproof_non_inclusion_at_depth_256() {
            let member = bit_key(0);
            let mut absent = member;
            absent[31] |= 0x01; // differ only at bit 255
            let set = set_from_keys(&[member]);
            let proof = set.multiproof(&[absent]).unwrap();
            assert_eq!(proof.queries[0].kind, CausalQueryKind::NonInclusion);
            assert_eq!(proof.queries[0].terminal_depth as usize, CAUSAL_DEPTH);
            assert!(verify_causal_multiproof(&proof, set.root(), set.count()).unwrap());
        }
    }
}

/// Persistent, path-compressed causal trie (Patricia) over 256-bit keys.
///
/// This is the v2 logical model from `docs/msc4511_compressed_trie.md`: a
/// canonical `Empty`/`Leaf`/`Branch` tree in final immutable `Arc` form. A
/// branch commits its absolute `[0, d)` prefix, both child hashes and both
/// child counts, so non-inclusion can stop at a diverged branch.
///
/// The type is additive for now; the v1 [`causal::CausalSet`] remains the
/// public reference until the proof and multiproof codecs move over.
pub mod patricia {
    use super::{causal::CausalQueryKind, hash_parts, Hash};
    use alloc::{boxed::Box, sync::Arc, vec::Vec};

    /// The number of key bits in the Patricia keyspace.
    pub const CAUSAL_DEPTH: usize = super::causal::CAUSAL_DEPTH;

    /// The commitment of the empty causal set.
    ///
    /// This is `BLAKE3(b"msc4511:causal-empty:blake3:v1")`, pinned so the
    /// empty set needs no allocation and `root()` is a constant copy. A unit
    /// test recomputes it from the tag.
    pub const EMPTY_HASH: Hash = [
        0x16, 0xb6, 0x38, 0x38, 0xcc, 0xdc, 0x48, 0xd3, 0x48, 0x06, 0xe8, 0xa4, 0xee, 0xca, 0xa8,
        0x73, 0x63, 0x4e, 0xa6, 0xee, 0x43, 0xd0, 0x16, 0xb3, 0x4b, 0x28, 0xaa, 0x68, 0x12, 0x79,
        0xbc, 0xa6,
    ];

    #[cfg(test)]
    const CAUSAL_EMPTY_DST: &[u8] = b"msc4511:causal-empty:blake3:v1";

    /// Minimum batch size that pays for a sorted bulk build plus one union.
    const BULK_INSERT_THRESHOLD: usize = 16;
    const CAUSAL_LEAF_DST: &[u8] = b"msc4511:causal-leaf:blake3:v1";
    const CAUSAL_BRANCH_DST: &[u8] = b"msc4511:causal-branch:blake3:v1";

    type NodePtr = Arc<Node>;

    /// Immutable Patricia node. Hashes and counts are stored so `root()` and
    /// `count()` are O(1) and untouched subtrees are never rehashed.
    ///
    /// There is no `Empty` variant: an empty set is `PatriciaCausalSet {
    /// root: None }`, so a branch can never have an empty child.
    #[derive(Debug)]
    enum Node {
        Leaf {
            key: Hash,
            hash: Hash,
        },
        Branch {
            depth: u8,
            /// Absolute bits `[0, depth)`, with unused low bits masked to zero.
            prefix: [u8; 32],
            left: NodePtr,
            right: NodePtr,
            hash: Hash,
            count: u64,
        },
    }

    impl Node {
        fn hash(&self) -> Hash {
            match self {
                Self::Leaf { hash, .. } | Self::Branch { hash, .. } => *hash,
            }
        }

        fn count(&self) -> u64 {
            match self {
                Self::Leaf { .. } => 1,
                Self::Branch { count, .. } => *count,
            }
        }

        fn split_depth(&self) -> usize {
            match self {
                Self::Leaf { .. } => CAUSAL_DEPTH,
                Self::Branch { depth, .. } => usize::from(*depth),
            }
        }

        fn prefix_bit(&self, bit: usize) -> u8 {
            match self {
                Self::Leaf { key, .. } => key_bit(key, bit),
                Self::Branch { prefix, .. } => key_bit(prefix, bit),
            }
        }

        fn left(&self) -> &NodePtr {
            match self {
                Self::Branch { left, .. } => left,
                Self::Leaf { .. } => unreachable!("left child of a leaf"),
            }
        }

        fn right(&self) -> &NodePtr {
            match self {
                Self::Branch { right, .. } => right,
                Self::Leaf { .. } => unreachable!("right child of a leaf"),
            }
        }
    }

    /// One root-first branch step in a v2 single-key proof.
    ///
    /// `depth` is the branch's absolute split bit, and `sibling` is the child
    /// not on the target's path. The side is derived from the target key, so
    /// it is not transmitted.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ProofStep {
        pub depth: u8,
        pub sibling_hash: Hash,
        pub sibling_count: u64,
    }

    /// The terminal of a v2 single-key proof.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ProofTerminal {
        /// The empty set. Requires an empty step list.
        Empty,
        /// The target itself.
        Leaf { key: Hash },
        /// A different leaf reached by the target's bits.
        ForeignLeaf { key: Hash },
        /// A branch the target diverged from above its split depth.
        DivergedBranch {
            depth: u8,
            prefix: [u8; 32],
            left_hash: Hash,
            left_count: u64,
            right_hash: Hash,
            right_count: u64,
        },
    }

    /// A v2 single-key proof: root-first steps plus one terminal.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CausalProof {
        pub steps: Vec<ProofStep>,
        pub terminal: ProofTerminal,
    }

    /// Why a v2 single-key proof was structurally rejected.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ProofError {
        EmptyWithSteps,
        NonIncreasingDepth,
        ZeroSiblingCount,
        CountOverflow,
        InvalidDivergence,
        UnmaskedPrefix,
        PrefixMismatch,
        ClaimMismatch,
    }

    /// A persistent causal set backed by the Patricia trie.
    #[derive(Clone, Default)]
    pub struct PatriciaCausalSet {
        root: Option<NodePtr>,
    }

    impl PatriciaCausalSet {
        /// Creates the empty set without allocating.
        #[must_use]
        pub const fn empty() -> Self {
            Self { root: None }
        }

        /// Returns the committed root hash.
        #[must_use]
        pub fn root(&self) -> Hash {
            self.root.as_ref().map_or(EMPTY_HASH, |node| node.hash())
        }

        /// Returns the committed key count.
        #[must_use]
        pub fn count(&self) -> u64 {
            self.root.as_ref().map_or(0, |node| node.count())
        }

        /// Returns `true` when the set has no keys.
        #[must_use]
        pub fn is_empty(&self) -> bool {
            self.root.is_none()
        }

        /// Returns whether `key` is a member.
        #[must_use]
        pub fn contains(&self, key: &Hash) -> bool {
            let Some(mut node) = self.root.as_deref() else {
                return false;
            };
            loop {
                match node {
                    Node::Leaf { key: leaf_key, .. } => return leaf_key == key,
                    Node::Branch {
                        depth,
                        prefix,
                        left,
                        right,
                        ..
                    } => {
                        let depth_usize = usize::from(*depth);
                        if first_differing_prefix_bit(key, prefix, depth_usize).is_some() {
                            return false;
                        }
                        node = if key_bit(key, depth_usize) == 0 {
                            left.as_ref()
                        } else {
                            right.as_ref()
                        };
                    }
                }
            }
        }

        /// Returns a new set with `key` inserted, sharing every untouched
        /// subtree with `self`.
        #[must_use]
        pub fn insert(&self, key: Hash) -> Self {
            Self {
                root: Some(insert_node(self.root.clone(), key)),
            }
        }

        /// Inserts `key` in place, returning whether the set changed.
        pub fn insert_mut(&mut self, key: Hash) -> bool {
            let before = self.count();
            self.root = Some(insert_node(self.root.clone(), key));
            self.count() != before
        }

        /// Inserts every key from `keys` in place.
        ///
        /// Batches at or above `BULK_INSERT_THRESHOLD` are built from a
        /// sorted key list and merged once, which allocates exactly
        /// `2k - 1` nodes instead of rehashing the top levels on every
        /// one of `k` inserts.
        pub fn extend<I: IntoIterator<Item = Hash>>(&mut self, keys: I) {
            let mut iter = keys.into_iter();
            let mut buffer: [Option<Hash>; BULK_INSERT_THRESHOLD] = [None; BULK_INSERT_THRESHOLD];
            let mut buffered = 0_usize;
            for key in iter.by_ref() {
                buffer[buffered] = Some(key);
                buffered = buffered.saturating_add(1);
                if buffered == BULK_INSERT_THRESHOLD {
                    break;
                }
            }

            if buffered < BULK_INSERT_THRESHOLD {
                for key in buffer[..buffered].iter().flatten() {
                    self.insert_mut(*key);
                }
                return;
            }

            let mut batch = Vec::with_capacity(buffered.saturating_add(iter.size_hint().0));
            batch.extend(buffer.iter().flatten().copied());
            batch.extend(iter);
            let merged = self.union(&Self::from_keys(batch));
            *self = merged;
        }

        /// Builds the canonical trie for `keys` in one pass.
        ///
        /// Sorts and deduplicates, then splits each range on the first bit
        /// where its first and last keys differ. Duplicate keys match
        /// `insert`'s distinct-key semantics.
        #[must_use]
        pub fn from_keys<I: IntoIterator<Item = Hash>>(keys: I) -> Self {
            let mut keys: Vec<Hash> = keys.into_iter().collect();
            keys.sort_unstable();
            keys.dedup();
            Self {
                root: build_sorted(&keys),
            }
        }

        /// Builds the v2 single-key proof for `key`.
        ///
        /// Steps are collected root-first, so their depths strictly increase
        /// and verification folds them from the terminal upward.
        #[must_use]
        pub fn prove(&self, key: &Hash) -> CausalProof {
            let mut steps = Vec::new();
            let mut node = self.root.as_deref();
            let terminal = loop {
                match node {
                    None => break ProofTerminal::Empty,
                    Some(Node::Leaf { key: leaf_key, .. }) => {
                        break if leaf_key == key {
                            ProofTerminal::Leaf { key: *leaf_key }
                        } else {
                            ProofTerminal::ForeignLeaf { key: *leaf_key }
                        };
                    }
                    Some(Node::Branch {
                        depth,
                        prefix,
                        left,
                        right,
                        ..
                    }) => {
                        let depth_usize = usize::from(*depth);
                        if first_differing_prefix_bit(key, prefix, depth_usize).is_some() {
                            break ProofTerminal::DivergedBranch {
                                depth: *depth,
                                prefix: *prefix,
                                left_hash: left.hash(),
                                left_count: left.count(),
                                right_hash: right.hash(),
                                right_count: right.count(),
                            };
                        }
                        let side = key_bit(key, depth_usize);
                        let sibling = if side == 0 { right } else { left };
                        steps.push(ProofStep {
                            depth: *depth,
                            sibling_hash: sibling.hash(),
                            sibling_count: sibling.count(),
                        });
                        node = Some(if side == 0 {
                            left.as_ref()
                        } else {
                            right.as_ref()
                        });
                    }
                }
            };
            CausalProof { steps, terminal }
        }

        /// Returns the union, skipping equal subtrees by pointer or by
        /// hash/count equality.
        #[must_use]
        pub fn union(&self, other: &Self) -> Self {
            Self {
                root: merge(self.root.clone(), other.root.clone()),
            }
        }

        /// Unions several sets in one depth-partitioned traversal.
        ///
        /// Equal subtrees are reused, and a result equal to one input keeps
        /// that input's root pointer. This avoids repeatedly rebuilding a
        /// growing accumulator when an event has several causal parents.
        #[must_use]
        pub fn union_all(sets: &[Self]) -> Self {
            match sets {
                [] => Self::empty(),
                [only] => Self {
                    root: only.root.clone(),
                },
                [first, second] => Self {
                    root: merge(first.root.clone(), second.root.clone()),
                },
                many => {
                    let roots: Vec<NodePtr> =
                        many.iter().filter_map(|set| set.root.clone()).collect();
                    match roots.as_slice() {
                        [] => Self::empty(),
                        [root] => Self {
                            root: Some(root.clone()),
                        },
                        [first, second] => Self {
                            root: merge(Some(first.clone()), Some(second.clone())),
                        },
                        _ => Self {
                            root: merge_many(&roots),
                        },
                    }
                }
            }
        }

        /// Builds `⋃ (parent causal set ∪ {parent ID})` in one multiway merge.
        #[must_use]
        pub fn from_predecessors(parents: &[Self], predecessor_ids: &[Hash]) -> Self {
            match (parents, predecessor_ids) {
                // The overwhelmingly common event has one parent and one
                // predecessor ID; insert into it directly instead of building
                // a one-key set and allocating a union input vector.
                ([], ids) => Self::from_keys(ids.iter().copied()),
                ([parent], [id]) => parent.insert(*id),
                (parents, []) => Self::union_all(parents),
                (parents, ids) => {
                    let mut sets = Vec::with_capacity(parents.len().saturating_add(1));
                    sets.extend(parents.iter().cloned());
                    sets.push(Self::from_keys(ids.iter().copied()));
                    Self::union_all(&sets)
                }
            }
        }
    }

    /// One key claim in a v2 multiproof.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MultiproofQuery {
        pub key: Hash,
        pub kind: CausalQueryKind,
    }

    /// One node of the pruned v2 multiproof tree, in wire preorder.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum MultiproofNode {
        Empty,
        Leaf {
            key: Hash,
        },
        Witness {
            hash: Hash,
            count: u64,
        },
        DivergedBranch {
            depth: u8,
            prefix: [u8; 32],
            left_hash: Hash,
            left_count: u64,
            right_hash: Hash,
            right_count: u64,
        },
        InternalBranch {
            depth: u8,
            left: Box<Self>,
            right: Box<Self>,
        },
    }

    /// A v2 multiproof: sorted queries plus the pruned proof tree.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PatriciaMultiproof {
        pub queries: Vec<MultiproofQuery>,
        pub root: MultiproofNode,
    }

    /// Why a v2 multiproof was rejected.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MultiproofError {
        NoQueries,
        TooManyQueries,
        DuplicateQuery,
        UnsortedQueries,
        InvalidTag,
        Truncated,
        TrailingBytes,
        NodeCountMismatch,
        NestedEmpty,
        InvalidDepth,
        UnmaskedPrefix,
        ZeroCount,
        CountOverflow,
        InvalidDivergence,
        NonMinimal,
        ClaimMismatch,
        PrefixMismatch,
        QueryMismatch,
        TooLarge,
    }

    impl PatriciaCausalSet {
        /// Builds the v2 multiproof for `queries`.
        ///
        /// The tree is a direct top-down walk over the trie and the sorted
        /// query slice. It is not derived from query LCAs alone: Patricia
        /// branches need not be LCAs, and several queries may share one
        /// terminal.
        ///
        /// # Errors
        ///
        /// Returns [`MultiproofError`] for an empty, oversized, duplicate, or
        /// self-contradictory query set.
        pub fn multiproof(
            &self,
            queries: &[MultiproofQuery],
        ) -> Result<PatriciaMultiproof, MultiproofError> {
            let max = super::causal::MAX_MULTIPROOF_QUERIES;
            if queries.is_empty() {
                return Err(MultiproofError::NoQueries);
            }
            if queries.len() > max {
                return Err(MultiproofError::TooManyQueries);
            }
            let mut sorted = queries.to_vec();
            sorted.sort_unstable_by_key(|a| a.key);
            if sorted.windows(2).any(|pair| pair[0].key == pair[1].key) {
                return Err(MultiproofError::DuplicateQuery);
            }
            let root = build_multiproof_node(self.root.as_deref(), &sorted)?;
            Ok(PatriciaMultiproof {
                queries: sorted,
                root,
            })
        }

        /// Builds a multiproof for keys, determining inclusion claims during
        /// the trie walk.
        ///
        /// # Errors
        ///
        /// Returns [`MultiproofError`] for an empty, oversized, or duplicate
        /// key list.
        pub fn multiproof_for_keys(
            &self,
            keys: &[Hash],
        ) -> Result<PatriciaMultiproof, MultiproofError> {
            let max = super::causal::MAX_MULTIPROOF_QUERIES;
            if keys.is_empty() {
                return Err(MultiproofError::NoQueries);
            }
            if keys.len() > max {
                return Err(MultiproofError::TooManyQueries);
            }
            let mut queries: Vec<_> = keys
                .iter()
                .copied()
                .map(|key| MultiproofQuery {
                    key,
                    kind: CausalQueryKind::NonInclusion,
                })
                .collect();
            queries.sort_unstable_by_key(|query| query.key);
            if queries.windows(2).any(|pair| pair[0].key == pair[1].key) {
                return Err(MultiproofError::DuplicateQuery);
            }
            let root = build_multiproof_node_infer(self.root.as_deref(), &mut queries)?;
            Ok(PatriciaMultiproof { queries, root })
        }
    }

    fn build_multiproof_node(
        node: Option<&Node>,
        queries: &[MultiproofQuery],
    ) -> Result<MultiproofNode, MultiproofError> {
        let mut queries = queries.to_vec();
        build_multiproof_node_inner(node, &mut queries, false)
    }

    fn build_multiproof_node_infer(
        node: Option<&Node>,
        queries: &mut [MultiproofQuery],
    ) -> Result<MultiproofNode, MultiproofError> {
        build_multiproof_node_inner(node, queries, true)
    }

    fn build_multiproof_node_inner(
        node: Option<&Node>,
        queries: &mut [MultiproofQuery],
        infer_claims: bool,
    ) -> Result<MultiproofNode, MultiproofError> {
        if queries.is_empty() {
            return Err(MultiproofError::NonMinimal);
        }
        let Some(node) = node else {
            for query in queries {
                if infer_claims {
                    query.kind = CausalQueryKind::NonInclusion;
                } else if query.kind == CausalQueryKind::Inclusion {
                    return Err(MultiproofError::ClaimMismatch);
                }
            }
            return Ok(MultiproofNode::Empty);
        };

        match node {
            Node::Leaf { key, .. } => {
                for query in queries {
                    let expected = if query.key == *key {
                        CausalQueryKind::Inclusion
                    } else {
                        CausalQueryKind::NonInclusion
                    };
                    if infer_claims {
                        query.kind = expected;
                    } else if query.kind != expected {
                        return Err(MultiproofError::ClaimMismatch);
                    }
                }
                Ok(MultiproofNode::Leaf { key: *key })
            }
            Node::Branch {
                depth,
                prefix,
                left,
                right,
                ..
            } => {
                let (depth_usize, low, high) =
                    branch_query_window(queries, *depth, prefix, |query| &query.key);

                for query in &mut queries[..low] {
                    if infer_claims {
                        query.kind = CausalQueryKind::NonInclusion;
                    } else if query.kind == CausalQueryKind::Inclusion {
                        return Err(MultiproofError::ClaimMismatch);
                    }
                }
                for query in &mut queries[high..] {
                    if infer_claims {
                        query.kind = CausalQueryKind::NonInclusion;
                    } else if query.kind == CausalQueryKind::Inclusion {
                        return Err(MultiproofError::ClaimMismatch);
                    }
                }

                if low == high {
                    return Ok(MultiproofNode::DivergedBranch {
                        depth: *depth,
                        prefix: *prefix,
                        left_hash: left.hash(),
                        left_count: left.count(),
                        right_hash: right.hash(),
                        right_count: right.count(),
                    });
                }

                let entered_len = high.saturating_sub(low);
                let (_, from_low) = queries.split_at_mut(low);
                let (entered, _) = from_low.split_at_mut(entered_len);
                let mid = entered.partition_point(|query| key_bit(&query.key, depth_usize) == 0);
                let (left_queries, right_queries) = entered.split_at_mut(mid);
                let left_node = if mid == 0 {
                    MultiproofNode::Witness {
                        hash: left.hash(),
                        count: left.count(),
                    }
                } else {
                    build_multiproof_node_inner(Some(left), left_queries, infer_claims)?
                };
                let right_node = if mid == entered_len {
                    MultiproofNode::Witness {
                        hash: right.hash(),
                        count: right.count(),
                    }
                } else {
                    build_multiproof_node_inner(Some(right), right_queries, infer_claims)?
                };
                Ok(MultiproofNode::InternalBranch {
                    depth: *depth,
                    left: Box::new(left_node),
                    right: Box::new(right_node),
                })
            }
        }
    }

    enum ValidatedNode {
        Empty,
        Leaf {
            key: Hash,
        },
        Witness {
            hash: Hash,
            count: u64,
        },
        DivergedBranch {
            depth: u8,
            prefix: Hash,
            left_hash: Hash,
            left_count: u64,
            right_hash: Hash,
            right_count: u64,
            count: u64,
        },
        InternalBranch {
            depth: u8,
            prefix: Hash,
            count: u64,
            left: Box<Self>,
            right: Box<Self>,
        },
    }

    impl ValidatedNode {
        fn known_bits(&self) -> usize {
            match self {
                Self::Empty | Self::Witness { .. } => 0,
                Self::Leaf { .. } => CAUSAL_DEPTH,
                Self::DivergedBranch { depth, .. } | Self::InternalBranch { depth, .. } => {
                    usize::from(*depth)
                }
            }
        }

        fn prefix(&self) -> Hash {
            match self {
                Self::Empty | Self::Witness { .. } => [0_u8; 32],
                Self::Leaf { key, .. } => *key,
                Self::DivergedBranch { prefix, .. } | Self::InternalBranch { prefix, .. } => {
                    *prefix
                }
            }
        }

        fn is_witness(&self) -> bool {
            matches!(self, Self::Witness { .. })
        }
    }

    fn validate_multiproof_node(
        node: &MultiproofNode,
        parent_depth: Option<usize>,
    ) -> Result<ValidatedNode, MultiproofError> {
        match node {
            MultiproofNode::Empty => {
                if parent_depth.is_some() {
                    return Err(MultiproofError::NestedEmpty);
                }
                Ok(ValidatedNode::Empty)
            }
            MultiproofNode::Leaf { key } => Ok(ValidatedNode::Leaf { key: *key }),
            MultiproofNode::Witness { hash, count } => {
                if *count == 0 {
                    return Err(MultiproofError::ZeroCount);
                }
                if parent_depth.is_none() {
                    return Err(MultiproofError::NonMinimal);
                }
                Ok(ValidatedNode::Witness {
                    hash: *hash,
                    count: *count,
                })
            }
            MultiproofNode::DivergedBranch {
                depth,
                prefix,
                left_hash,
                left_count,
                right_hash,
                right_count,
            } => validate_diverged(
                *depth,
                *prefix,
                *left_hash,
                *left_count,
                *right_hash,
                *right_count,
                parent_depth,
            ),
            MultiproofNode::InternalBranch { depth, left, right } => {
                validate_internal(*depth, left, right, parent_depth)
            }
        }
    }

    fn validate_diverged(
        depth: u8,
        prefix: Hash,
        left_hash: Hash,
        left_count: u64,
        right_hash: Hash,
        right_count: u64,
        parent_depth: Option<usize>,
    ) -> Result<ValidatedNode, MultiproofError> {
        let depth_usize = usize::from(depth);
        if depth_usize == 0 || depth_usize >= CAUSAL_DEPTH {
            return Err(MultiproofError::InvalidDepth);
        }
        if let Some(parent) = parent_depth {
            if depth_usize <= parent.saturating_add(1) {
                return Err(MultiproofError::InvalidDivergence);
            }
        }
        if mask_prefix(&prefix, depth_usize) != prefix {
            return Err(MultiproofError::UnmaskedPrefix);
        }
        if left_count == 0 || right_count == 0 {
            return Err(MultiproofError::ZeroCount);
        }
        let count = left_count
            .checked_add(right_count)
            .ok_or(MultiproofError::CountOverflow)?;
        Ok(ValidatedNode::DivergedBranch {
            depth,
            prefix,
            left_hash,
            left_count,
            right_hash,
            right_count,
            count,
        })
    }

    fn validate_internal(
        depth: u8,
        left: &MultiproofNode,
        right: &MultiproofNode,
        parent_depth: Option<usize>,
    ) -> Result<ValidatedNode, MultiproofError> {
        let depth_usize = usize::from(depth);
        if depth_usize >= CAUSAL_DEPTH {
            return Err(MultiproofError::InvalidDepth);
        }
        if let Some(parent) = parent_depth {
            if depth_usize <= parent {
                return Err(MultiproofError::InvalidDepth);
            }
        }

        let left_validated = validate_multiproof_node(left, Some(depth_usize))?;
        let right_validated = validate_multiproof_node(right, Some(depth_usize))?;

        let mut prefix = None;
        if !left_validated.is_witness() {
            if left_validated.known_bits() <= depth_usize {
                return Err(MultiproofError::InvalidDepth);
            }
            if key_bit(&left_validated.prefix(), depth_usize) != 0 {
                return Err(MultiproofError::PrefixMismatch);
            }
            prefix = Some(mask_prefix(&left_validated.prefix(), depth_usize));
        }
        if !right_validated.is_witness() {
            if right_validated.known_bits() <= depth_usize {
                return Err(MultiproofError::InvalidDepth);
            }
            if key_bit(&right_validated.prefix(), depth_usize) != 1 {
                return Err(MultiproofError::PrefixMismatch);
            }
            prefix = Some(mask_prefix(&right_validated.prefix(), depth_usize));
        }

        let (Some(prefix), false) = (
            prefix,
            left_validated.is_witness() && right_validated.is_witness(),
        ) else {
            return Err(MultiproofError::NonMinimal);
        };

        if !left_validated.is_witness()
            && !right_validated.is_witness()
            && !prefix_eq(
                &left_validated.prefix(),
                &right_validated.prefix(),
                depth_usize,
            )
        {
            return Err(MultiproofError::PrefixMismatch);
        }

        let left_count = validated_count(&left_validated);
        let right_count = validated_count(&right_validated);
        let count = left_count
            .checked_add(right_count)
            .ok_or(MultiproofError::CountOverflow)?;
        Ok(ValidatedNode::InternalBranch {
            depth,
            prefix,
            count,
            left: Box::new(left_validated),
            right: Box::new(right_validated),
        })
    }

    fn validated_count(node: &ValidatedNode) -> u64 {
        match node {
            ValidatedNode::Empty => 0,
            ValidatedNode::Leaf { .. } => 1,
            ValidatedNode::Witness { count, .. }
            | ValidatedNode::DivergedBranch { count, .. }
            | ValidatedNode::InternalBranch { count, .. } => *count,
        }
    }

    fn hash_validated_node(node: &ValidatedNode) -> Result<(Hash, u64), MultiproofError> {
        match node {
            ValidatedNode::Empty => Ok((EMPTY_HASH, 0)),
            ValidatedNode::Leaf { key } => Ok((hash_parts(&[CAUSAL_LEAF_DST, key]), 1)),
            ValidatedNode::Witness { hash, count } => Ok((*hash, *count)),
            ValidatedNode::DivergedBranch {
                depth,
                prefix,
                left_hash,
                left_count,
                right_hash,
                right_count,
                count,
            } => {
                let hash = branch_hash(
                    usize::from(*depth),
                    *prefix,
                    *left_hash,
                    *left_count,
                    *right_hash,
                    *right_count,
                );
                Ok((hash, *count))
            }
            ValidatedNode::InternalBranch {
                depth,
                prefix,
                count,
                left,
                right,
            } => {
                let (left_hash, _) = hash_validated_node(left)?;
                let (right_hash, _) = hash_validated_node(right)?;
                let left_count = validated_count(left);
                let right_count = validated_count(right);
                let hash = branch_hash(
                    usize::from(*depth),
                    *prefix,
                    left_hash,
                    left_count,
                    right_hash,
                    right_count,
                );
                Ok((hash, *count))
            }
        }
    }

    /// Verifies a v2 multiproof against `root` and `count`.
    ///
    /// This binds the proof to the queries embedded in `proof.queries`, not to
    /// a caller-supplied request. A network caller that asked for a specific
    /// set MUST compare `proof.queries` with its request, or use
    /// [`verify_multiproof_queries`], or a peer can substitute another query
    /// discharged by the same terminal.
    ///
    /// Structural and claim violations return `Err`; a well-formed proof that
    /// reconstructs a different root or count returns `Ok(false)`.
    ///
    /// # Errors
    ///
    /// Returns [`MultiproofError`] when the query list or proof tree violates
    /// the v2 shape, claim, depth, prefix, or count rules.
    pub fn verify_multiproof(
        proof: &PatriciaMultiproof,
        root: Hash,
        count: u64,
    ) -> Result<bool, MultiproofError> {
        validate_multiproof_queries(&proof.queries)?;
        check_multiproof_shape(&proof.root, proof.queries.len())?;
        let validated = validate_multiproof_node(&proof.root, None)?;
        check_multiproof_queries(&validated, &proof.queries, None)?;
        let (hash, multiset_count) = hash_validated_node(&validated)?;
        Ok(hash == root && multiset_count == count)
    }

    /// Verifies a multiproof and binds it to the caller's expected queries.
    ///
    /// # Errors
    ///
    /// Returns [`MultiproofError::QueryMismatch`] when the proof carries a
    /// different query set, plus every error from [`verify_multiproof`].
    pub fn verify_multiproof_queries(
        proof: &PatriciaMultiproof,
        expected: &[MultiproofQuery],
        root: Hash,
        count: u64,
    ) -> Result<bool, MultiproofError> {
        if expected.len() > super::causal::MAX_MULTIPROOF_QUERIES {
            return Err(MultiproofError::TooManyQueries);
        }
        let mut expected = expected.to_vec();
        if expected.is_empty() {
            return Err(MultiproofError::NoQueries);
        }
        expected.sort_unstable_by_key(|query| query.key);
        if expected.windows(2).any(|pair| pair[0].key == pair[1].key) {
            return Err(MultiproofError::DuplicateQuery);
        }
        if proof.queries != expected {
            return Err(MultiproofError::QueryMismatch);
        }
        verify_multiproof(proof, root, count)
    }

    /// Verifies a multiproof against a caller's key list.
    ///
    /// The proof's query kinds may differ, since the verifier does not know
    /// presence in advance; only the sorted keys must match.
    ///
    /// # Errors
    ///
    /// Returns [`MultiproofError::QueryMismatch`] when the key list differs,
    /// plus every error from [`verify_multiproof`].
    pub fn verify_multiproof_for_keys(
        proof: &PatriciaMultiproof,
        keys: &[Hash],
        root: Hash,
        count: u64,
    ) -> Result<bool, MultiproofError> {
        if keys.len() > super::causal::MAX_MULTIPROOF_QUERIES {
            return Err(MultiproofError::TooManyQueries);
        }
        let mut sorted = keys.to_vec();
        if sorted.is_empty() {
            return Err(MultiproofError::NoQueries);
        }
        sorted.sort_unstable();
        if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(MultiproofError::DuplicateQuery);
        }
        if proof.queries.iter().map(|query| query.key).ne(sorted) {
            return Err(MultiproofError::QueryMismatch);
        }
        verify_multiproof(proof, root, count)
    }

    fn validate_multiproof_queries(queries: &[MultiproofQuery]) -> Result<(), MultiproofError> {
        if queries.is_empty() {
            return Err(MultiproofError::NoQueries);
        }
        if queries.len() > super::causal::MAX_MULTIPROOF_QUERIES {
            return Err(MultiproofError::TooManyQueries);
        }
        for pair in queries.windows(2) {
            if pair[0].key >= pair[1].key {
                return Err(if pair[0].key == pair[1].key {
                    MultiproofError::DuplicateQuery
                } else {
                    MultiproofError::UnsortedQueries
                });
            }
        }
        Ok(())
    }

    fn check_multiproof_queries(
        node: &ValidatedNode,
        queries: &[MultiproofQuery],
        parent_depth: Option<usize>,
    ) -> Result<(), MultiproofError> {
        if queries.is_empty() {
            return Err(MultiproofError::NonMinimal);
        }
        match node {
            ValidatedNode::Empty => {
                for query in queries {
                    if query.kind == CausalQueryKind::Inclusion {
                        return Err(MultiproofError::ClaimMismatch);
                    }
                }
                Ok(())
            }
            ValidatedNode::Witness { .. } => Err(MultiproofError::NonMinimal),
            ValidatedNode::Leaf { key, .. } => {
                for query in queries {
                    if query.key == *key {
                        if query.kind != CausalQueryKind::Inclusion {
                            return Err(MultiproofError::ClaimMismatch);
                        }
                    } else {
                        if query.kind != CausalQueryKind::NonInclusion {
                            return Err(MultiproofError::ClaimMismatch);
                        }
                        if let Some(parent) = parent_depth {
                            if !prefix_eq(&query.key, key, parent.saturating_add(1)) {
                                return Err(MultiproofError::PrefixMismatch);
                            }
                        }
                    }
                }
                Ok(())
            }
            ValidatedNode::DivergedBranch { depth, prefix, .. } => {
                let depth_usize = usize::from(*depth);
                let low = parent_depth.map_or(0, |parent| parent.saturating_add(1));
                if depth_usize <= low {
                    return Err(MultiproofError::InvalidDivergence);
                }
                for query in queries {
                    if query.kind != CausalQueryKind::NonInclusion {
                        return Err(MultiproofError::ClaimMismatch);
                    }
                    let divergence = first_differing_bit(prefix, &query.key);
                    if divergence < low || divergence >= depth_usize {
                        return Err(MultiproofError::InvalidDivergence);
                    }
                }
                Ok(())
            }
            ValidatedNode::InternalBranch {
                depth,
                prefix,
                left,
                right,
                ..
            } => {
                let (depth_usize, low, high) =
                    branch_query_window(queries, *depth, prefix, |query| &query.key);
                if low == high {
                    return Err(MultiproofError::NonMinimal);
                }

                let ancestor = parent_depth.map_or(0, |parent| parent.saturating_add(1));
                for query in &queries[..low] {
                    check_absent_above(query, prefix, ancestor, depth_usize)?;
                }
                for query in &queries[high..] {
                    check_absent_above(query, prefix, ancestor, depth_usize)?;
                }

                let entered = &queries[low..high];
                let mid = entered.partition_point(|query| key_bit(&query.key, depth_usize) == 0);
                let left_queries = &entered[..mid];
                let right_queries = &entered[mid..];

                check_multiproof_child(left, left_queries, depth_usize)?;
                check_multiproof_child(right, right_queries, depth_usize)?;
                Ok(())
            }
        }
    }

    fn check_absent_above(
        query: &MultiproofQuery,
        prefix: &Hash,
        low: usize,
        depth: usize,
    ) -> Result<(), MultiproofError> {
        if query.kind != CausalQueryKind::NonInclusion {
            return Err(MultiproofError::ClaimMismatch);
        }
        let divergence = first_differing_bit(prefix, &query.key);
        if divergence < low || divergence >= depth {
            return Err(MultiproofError::InvalidDivergence);
        }
        Ok(())
    }

    fn check_multiproof_child(
        child: &ValidatedNode,
        queries: &[MultiproofQuery],
        parent_depth: usize,
    ) -> Result<(), MultiproofError> {
        match (child, queries.is_empty()) {
            (ValidatedNode::Witness { .. }, true) => Ok(()),
            (ValidatedNode::Witness { .. }, _) | (_, true) => Err(MultiproofError::NonMinimal),
            (_, false) => check_multiproof_queries(child, queries, Some(parent_depth)),
        }
    }

    const MP_TAG_EMPTY: u8 = 0x00;
    const MP_TAG_LEAF: u8 = 0x01;
    const MP_TAG_WITNESS: u8 = 0x02;
    const MP_TAG_DIVERGED: u8 = 0x03;
    const MP_TAG_INTERNAL: u8 = 0x04;

    const MAX_MULTIPROOF_NODES_PER_QUERY: usize = 513;
    const MAX_MULTIPROOF_INTERNALS_PER_QUERY: usize = 256;
    const MAX_MULTIPROOF_BODY_PER_QUERY: usize = 11_379;

    #[derive(Default)]
    struct MultiproofCounts {
        terminals: usize,
        internals: usize,
    }

    fn count_multiproof_shape(node: &MultiproofNode, counts: &mut MultiproofCounts) {
        match node {
            MultiproofNode::Leaf { .. } | MultiproofNode::DivergedBranch { .. } => {
                counts.terminals = counts.terminals.saturating_add(1);
            }
            MultiproofNode::InternalBranch { left, right, .. } => {
                counts.internals = counts.internals.saturating_add(1);
                count_multiproof_shape(left, counts);
                count_multiproof_shape(right, counts);
            }
            MultiproofNode::Empty | MultiproofNode::Witness { .. } => {}
        }
    }

    fn check_multiproof_shape(
        node: &MultiproofNode,
        query_count: usize,
    ) -> Result<(), MultiproofError> {
        let mut counts = MultiproofCounts::default();
        count_multiproof_shape(node, &mut counts);
        let max_internals = MAX_MULTIPROOF_INTERNALS_PER_QUERY.saturating_mul(query_count);
        if counts.terminals > query_count || counts.internals > max_internals {
            return Err(MultiproofError::TooLarge);
        }
        Ok(())
    }

    impl MultiproofNode {
        fn node_count(&self) -> usize {
            match self {
                Self::InternalBranch { left, right, .. } => 1_usize
                    .saturating_add(left.node_count())
                    .saturating_add(right.node_count()),
                _ => 1,
            }
        }

        fn body_len(&self) -> usize {
            match self {
                Self::Empty => 1,
                Self::Leaf { .. } => 33,
                Self::Witness { .. } => 41,
                Self::DivergedBranch { depth, .. } => {
                    83_usize.saturating_add(usize::from(*depth).div_ceil(8))
                }
                Self::InternalBranch { left, right, .. } => 3_usize
                    .saturating_add(left.body_len())
                    .saturating_add(right.body_len()),
            }
        }

        fn write_to(&self, out: &mut Vec<u8>) {
            match self {
                Self::Empty => out.push(MP_TAG_EMPTY),
                Self::Leaf { key } => {
                    out.push(MP_TAG_LEAF);
                    out.extend_from_slice(key);
                }
                Self::Witness { hash, count } => {
                    out.push(MP_TAG_WITNESS);
                    out.extend_from_slice(hash);
                    out.extend_from_slice(&count.to_be_bytes());
                }
                Self::DivergedBranch {
                    depth,
                    prefix,
                    left_hash,
                    left_count,
                    right_hash,
                    right_count,
                } => {
                    out.push(MP_TAG_DIVERGED);
                    out.extend_from_slice(&u16::from(*depth).to_be_bytes());
                    let prefix_bytes = usize::from(*depth).div_ceil(8);
                    out.extend_from_slice(&prefix[..prefix_bytes]);
                    out.extend_from_slice(left_hash);
                    out.extend_from_slice(&left_count.to_be_bytes());
                    out.extend_from_slice(right_hash);
                    out.extend_from_slice(&right_count.to_be_bytes());
                }
                Self::InternalBranch { depth, left, right } => {
                    out.push(MP_TAG_INTERNAL);
                    out.extend_from_slice(&u16::from(*depth).to_be_bytes());
                    left.write_to(out);
                    right.write_to(out);
                }
            }
        }
    }

    impl PatriciaMultiproof {
        /// Encodes the proof in the v2 wire format.
        ///
        /// # Errors
        ///
        /// Returns [`MultiproofError`] when the query list is invalid or the
        /// tree exceeds the derived node or body caps.
        pub fn encode(&self) -> Result<Vec<u8>, MultiproofError> {
            validate_multiproof_queries(&self.queries)?;
            let query_count = self.queries.len();
            check_multiproof_shape(&self.root, query_count)?;
            let validated = validate_multiproof_node(&self.root, None)?;
            check_multiproof_queries(&validated, &self.queries, None)?;
            let node_count = self.root.node_count();
            let max_nodes = MAX_MULTIPROOF_NODES_PER_QUERY.saturating_mul(query_count);
            if node_count > max_nodes {
                return Err(MultiproofError::TooLarge);
            }
            let body_len = self.root.body_len();
            let max_body = MAX_MULTIPROOF_BODY_PER_QUERY.saturating_mul(query_count);
            if body_len > max_body {
                return Err(MultiproofError::TooLarge);
            }

            let mut out = Vec::with_capacity(
                6_usize
                    .saturating_add(query_count.saturating_mul(33))
                    .saturating_add(body_len),
            );
            let query_count_u16 =
                u16::try_from(query_count).map_err(|_| MultiproofError::TooManyQueries)?;
            out.extend_from_slice(&query_count_u16.to_be_bytes());
            for query in &self.queries {
                out.extend_from_slice(&query.key);
                out.push(query.kind.to_byte());
            }
            let node_count_u32 =
                u32::try_from(node_count).map_err(|_| MultiproofError::TooLarge)?;
            out.extend_from_slice(&node_count_u32.to_be_bytes());
            self.root.write_to(&mut out);
            Ok(out)
        }

        /// Decodes the v2 wire format, enforcing the full structural shape.
        ///
        /// # Errors
        ///
        /// Returns [`MultiproofError`] for malformed headers, tags, lengths,
        /// depths, prefixes, counts, node counts, or trailing bytes.
        pub fn decode(bytes: &[u8]) -> Result<Self, MultiproofError> {
            let mut reader = ByteReader::new(bytes);
            let query_count = usize::from(reader.read_u16()?);
            let max_queries = super::causal::MAX_MULTIPROOF_QUERIES;
            if query_count == 0 {
                return Err(MultiproofError::NoQueries);
            }
            if query_count > max_queries {
                return Err(MultiproofError::TooManyQueries);
            }
            let max_total = 6_usize.saturating_add(
                query_count.saturating_mul(33_usize.saturating_add(MAX_MULTIPROOF_BODY_PER_QUERY)),
            );
            if bytes.len() > max_total {
                return Err(MultiproofError::TooLarge);
            }

            let mut queries = Vec::with_capacity(query_count);
            for _ in 0..query_count {
                let key = reader.read_hash()?;
                let kind = match reader.read_u8()? {
                    0x00 => CausalQueryKind::Inclusion,
                    0x01 => CausalQueryKind::NonInclusion,
                    _ => return Err(MultiproofError::InvalidTag),
                };
                queries.push(MultiproofQuery { key, kind });
            }
            validate_multiproof_queries(&queries)?;

            let declared_nodes =
                usize::try_from(reader.read_u32()?).map_err(|_| MultiproofError::TooLarge)?;
            if declared_nodes == 0 {
                return Err(MultiproofError::NodeCountMismatch);
            }
            let max_nodes = MAX_MULTIPROOF_NODES_PER_QUERY.saturating_mul(query_count);
            if declared_nodes > max_nodes {
                return Err(MultiproofError::TooLarge);
            }

            let mut parsed_nodes = 0_usize;
            let mut counts = MultiproofCounts::default();
            let (root, _) = parse_multiproof_node(
                &mut reader,
                &mut parsed_nodes,
                &mut counts,
                declared_nodes,
                query_count,
                None,
            )?;
            let max_internals = MAX_MULTIPROOF_INTERNALS_PER_QUERY.saturating_mul(query_count);
            if counts.terminals > query_count || counts.internals > max_internals {
                return Err(MultiproofError::TooLarge);
            }
            if parsed_nodes != declared_nodes {
                return Err(MultiproofError::NodeCountMismatch);
            }
            if reader.pos != bytes.len() {
                return Err(MultiproofError::TrailingBytes);
            }
            let validated = validate_multiproof_node(&root, None)?;
            check_multiproof_queries(&validated, &queries, None)?;
            Ok(Self { queries, root })
        }
    }

    struct ParsedMeta {
        known_bits: usize,
        prefix: Hash,
        count: u64,
    }

    fn parse_multiproof_node(
        reader: &mut ByteReader<'_>,
        parsed_nodes: &mut usize,
        counts: &mut MultiproofCounts,
        limit: usize,
        query_count: usize,
        parent_depth: Option<usize>,
    ) -> Result<(MultiproofNode, ParsedMeta), MultiproofError> {
        if *parsed_nodes >= limit {
            return Err(MultiproofError::NodeCountMismatch);
        }
        *parsed_nodes = parsed_nodes.saturating_add(1);

        let tag = reader.read_u8()?;
        match tag {
            MP_TAG_EMPTY => {
                if parent_depth.is_some() {
                    return Err(MultiproofError::NestedEmpty);
                }
                Ok((
                    MultiproofNode::Empty,
                    ParsedMeta {
                        known_bits: 0,
                        prefix: [0_u8; 32],
                        count: 0,
                    },
                ))
            }
            MP_TAG_LEAF => {
                counts.terminals = counts.terminals.saturating_add(1);
                if counts.terminals > query_count {
                    return Err(MultiproofError::TooLarge);
                }
                let key = reader.read_hash()?;
                Ok((
                    MultiproofNode::Leaf { key },
                    ParsedMeta {
                        known_bits: CAUSAL_DEPTH,
                        prefix: key,
                        count: 1,
                    },
                ))
            }
            MP_TAG_WITNESS => {
                let hash = reader.read_hash()?;
                let count = reader.read_u64()?;
                if count == 0 {
                    return Err(MultiproofError::ZeroCount);
                }
                if parent_depth.is_none() {
                    return Err(MultiproofError::NonMinimal);
                }
                Ok((
                    MultiproofNode::Witness { hash, count },
                    ParsedMeta {
                        known_bits: 0,
                        prefix: [0_u8; 32],
                        count,
                    },
                ))
            }
            MP_TAG_DIVERGED => {
                counts.terminals = counts.terminals.saturating_add(1);
                if counts.terminals > query_count {
                    return Err(MultiproofError::TooLarge);
                }
                parse_diverged_tag(reader, parent_depth)
            }
            MP_TAG_INTERNAL => {
                counts.internals = counts.internals.saturating_add(1);
                if counts.internals > MAX_MULTIPROOF_INTERNALS_PER_QUERY.saturating_mul(query_count)
                {
                    return Err(MultiproofError::TooLarge);
                }
                parse_internal_tag(
                    reader,
                    parsed_nodes,
                    counts,
                    limit,
                    query_count,
                    parent_depth,
                )
            }
            _ => Err(MultiproofError::InvalidTag),
        }
    }

    fn parse_diverged_tag(
        reader: &mut ByteReader<'_>,
        parent_depth: Option<usize>,
    ) -> Result<(MultiproofNode, ParsedMeta), MultiproofError> {
        let depth = usize::from(reader.read_u16()?);
        if depth == 0 || depth >= CAUSAL_DEPTH {
            return Err(MultiproofError::InvalidDepth);
        }
        if let Some(parent) = parent_depth {
            if depth <= parent.saturating_add(1) {
                return Err(MultiproofError::InvalidDivergence);
            }
        }
        let prefix_bytes = depth.div_ceil(8);
        let mut prefix = [0_u8; 32];
        prefix[..prefix_bytes].copy_from_slice(reader.read_slice(prefix_bytes)?);
        if mask_prefix(&prefix, depth) != prefix {
            return Err(MultiproofError::UnmaskedPrefix);
        }
        let left_hash = reader.read_hash()?;
        let left_count = reader.read_u64()?;
        let right_hash = reader.read_hash()?;
        let right_count = reader.read_u64()?;
        if left_count == 0 || right_count == 0 {
            return Err(MultiproofError::ZeroCount);
        }
        let count = left_count
            .checked_add(right_count)
            .ok_or(MultiproofError::CountOverflow)?;
        let node = MultiproofNode::DivergedBranch {
            depth: u8::try_from(depth).expect("validated depth fits u8"),
            prefix,
            left_hash,
            left_count,
            right_hash,
            right_count,
        };
        Ok((
            node,
            ParsedMeta {
                known_bits: depth,
                prefix,
                count,
            },
        ))
    }

    fn parse_internal_tag(
        reader: &mut ByteReader<'_>,
        parsed_nodes: &mut usize,
        counts: &mut MultiproofCounts,
        limit: usize,
        query_count: usize,
        parent_depth: Option<usize>,
    ) -> Result<(MultiproofNode, ParsedMeta), MultiproofError> {
        let depth = usize::from(reader.read_u16()?);
        if depth >= CAUSAL_DEPTH {
            return Err(MultiproofError::InvalidDepth);
        }
        if let Some(parent) = parent_depth {
            if depth <= parent {
                return Err(MultiproofError::InvalidDepth);
            }
        }
        let (left, left_meta) = parse_multiproof_node(
            reader,
            parsed_nodes,
            counts,
            limit,
            query_count,
            Some(depth),
        )?;
        let (right, right_meta) = parse_multiproof_node(
            reader,
            parsed_nodes,
            counts,
            limit,
            query_count,
            Some(depth),
        )?;

        let mut prefix = None;
        if left_meta.known_bits != 0 {
            if left_meta.known_bits <= depth {
                return Err(MultiproofError::InvalidDepth);
            }
            if key_bit(&left_meta.prefix, depth) != 0 {
                return Err(MultiproofError::PrefixMismatch);
            }
            prefix = Some(mask_prefix(&left_meta.prefix, depth));
        }
        if right_meta.known_bits != 0 {
            if right_meta.known_bits <= depth {
                return Err(MultiproofError::InvalidDepth);
            }
            if key_bit(&right_meta.prefix, depth) != 1 {
                return Err(MultiproofError::PrefixMismatch);
            }
            prefix = Some(mask_prefix(&right_meta.prefix, depth));
        }
        let (Some(prefix), false) = (
            prefix,
            left_meta.known_bits == 0 && right_meta.known_bits == 0,
        ) else {
            return Err(MultiproofError::NonMinimal);
        };
        if left_meta.known_bits != 0
            && right_meta.known_bits != 0
            && !prefix_eq(&left_meta.prefix, &right_meta.prefix, depth)
        {
            return Err(MultiproofError::PrefixMismatch);
        }
        let count = left_meta
            .count
            .checked_add(right_meta.count)
            .ok_or(MultiproofError::CountOverflow)?;
        let node = MultiproofNode::InternalBranch {
            depth: u8::try_from(depth).expect("validated depth fits u8"),
            left: Box::new(left),
            right: Box::new(right),
        };
        Ok((
            node,
            ParsedMeta {
                known_bits: depth,
                prefix,
                count,
            },
        ))
    }

    struct ByteReader<'a> {
        bytes: &'a [u8],
        pos: usize,
    }

    impl<'a> ByteReader<'a> {
        const fn new(bytes: &'a [u8]) -> Self {
            Self { bytes, pos: 0 }
        }

        fn read_slice(&mut self, len: usize) -> Result<&'a [u8], MultiproofError> {
            let end = self
                .pos
                .checked_add(len)
                .ok_or(MultiproofError::Truncated)?;
            let slice = self
                .bytes
                .get(self.pos..end)
                .ok_or(MultiproofError::Truncated)?;
            self.pos = end;
            Ok(slice)
        }

        fn read_u8(&mut self) -> Result<u8, MultiproofError> {
            Ok(self.read_slice(1)?[0])
        }

        fn read_u16(&mut self) -> Result<u16, MultiproofError> {
            let bytes = self.read_slice(2)?;
            Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
        }

        fn read_u32(&mut self) -> Result<u32, MultiproofError> {
            let bytes = self.read_slice(4)?;
            Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }

        fn read_u64(&mut self) -> Result<u64, MultiproofError> {
            let bytes = self.read_slice(8)?;
            Ok(u64::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]))
        }

        fn read_hash(&mut self) -> Result<Hash, MultiproofError> {
            let bytes = self.read_slice(32)?;
            let mut hash = [0_u8; 32];
            hash.copy_from_slice(bytes);
            Ok(hash)
        }
    }

    fn leaf_node(key: Hash) -> NodePtr {
        let hash = hash_parts(&[CAUSAL_LEAF_DST, &key]);
        Arc::new(Node::Leaf { key, hash })
    }

    /// Computes a branch commitment from its parts.
    fn branch_hash(
        depth: usize,
        prefix: [u8; 32],
        left_hash: Hash,
        left_count: u64,
        right_hash: Hash,
        right_count: u64,
    ) -> Hash {
        debug_assert!(depth < CAUSAL_DEPTH);
        let prefix_bytes = depth.div_ceil(8);
        let depth_u16 = u16::try_from(depth).expect("causal trie depth exceeds u16");
        hash_parts(&[
            CAUSAL_BRANCH_DST,
            &depth_u16.to_be_bytes(),
            &prefix[..prefix_bytes],
            &left_hash,
            &left_count.to_be_bytes(),
            &right_hash,
            &right_count.to_be_bytes(),
        ])
    }

    /// Builds a branch and computes its commitment. `d` is a split bit in
    /// `0..CAUSAL_DEPTH`; both children are non-empty by construction.
    fn branch_node(depth: usize, prefix: [u8; 32], left: NodePtr, right: NodePtr) -> NodePtr {
        debug_assert!(depth < CAUSAL_DEPTH);
        let left_hash = left.hash();
        let right_hash = right.hash();
        let left_count = left.count();
        let right_count = right.count();
        let count = left_count
            .checked_add(right_count)
            .expect("causal trie count overflow");
        let hash = branch_hash(
            depth,
            prefix,
            left_hash,
            left_count,
            right_hash,
            right_count,
        );
        let depth_u8 = u8::try_from(depth).expect("causal trie depth exceeds u8");
        Arc::new(Node::Branch {
            depth: depth_u8,
            prefix,
            left,
            right,
            hash,
            count,
        })
    }

    fn key_bit(key: &Hash, bit: usize) -> u8 {
        let byte = bit / 8;
        let shift = 7_usize.saturating_sub(bit % 8);
        (key[byte] >> shift) & 1
    }

    /// Returns the absolute `[0, len)` prefix of `key`, masked so unused bits
    /// of the final byte are zero.
    fn mask_prefix(key: &Hash, len: usize) -> [u8; 32] {
        let mut prefix = [0_u8; 32];
        let bytes = len.div_ceil(8);
        prefix[..bytes].copy_from_slice(&key[..bytes]);
        let rem = len % 8;
        if rem != 0 {
            prefix[len / 8] &= !(0xFF_u8 >> rem);
        }
        prefix
    }

    fn mask_prefix_of(node: &Node, len: usize) -> [u8; 32] {
        match node {
            Node::Leaf { key, .. } => mask_prefix(key, len),
            Node::Branch { prefix, .. } => {
                let mut masked = *prefix;
                let rem = len % 8;
                if rem != 0 {
                    masked[len / 8] &= !(0xFF_u8 >> rem);
                }
                for byte in &mut masked[len.div_ceil(8)..] {
                    *byte = 0;
                }
                masked
            }
        }
    }

    /// Compares the first `bits` bits of two keys. `bits` may be 0 or 256; it
    /// never indexes byte 32.
    fn prefix_eq(a: &Hash, b: &Hash, bits: usize) -> bool {
        debug_assert!(bits <= CAUSAL_DEPTH);
        let bytes = bits / 8;
        if a[..bytes] != b[..bytes] {
            return false;
        }
        let rem = bits % 8;
        rem == 0 || ((a[bytes] ^ b[bytes]) & !(0xFF_u8 >> rem)) == 0
    }

    /// Range of queries whose keys start with the `depth`-bit `prefix`.
    fn prefix_query_range<T, F>(
        queries: &[T],
        prefix: &Hash,
        depth: usize,
        key: F,
    ) -> (usize, usize)
    where
        F: Fn(&T) -> &Hash,
    {
        let low = queries.partition_point(|query| key(query) < prefix);
        let high = low.saturating_add(
            queries[low..].partition_point(|query| prefix_eq(key(query), prefix, depth)),
        );
        (low, high)
    }

    /// Decodes a branch depth and returns the matching query window.
    fn branch_query_window<T, F>(
        queries: &[T],
        depth: u8,
        prefix: &Hash,
        key: F,
    ) -> (usize, usize, usize)
    where
        F: Fn(&T) -> &Hash,
    {
        let depth = usize::from(depth);
        let (low, high) = prefix_query_range(queries, prefix, depth, key);
        (depth, low, high)
    }

    /// Returns the first bit where `a` and `b` differ, or `CAUSAL_DEPTH`.
    ///
    /// Word-at-a-time: four `u64` XORs plus `leading_zeros`, not 256 bit
    /// tests.
    fn first_differing_bit(a: &Hash, b: &Hash) -> usize {
        for (index, (a_word, b_word)) in a
            .as_chunks::<8>()
            .0
            .iter()
            .zip(b.as_chunks::<8>().0)
            .enumerate()
        {
            let a_word = u64::from_be_bytes([
                a_word[0], a_word[1], a_word[2], a_word[3], a_word[4], a_word[5], a_word[6],
                a_word[7],
            ]);
            let b_word = u64::from_be_bytes([
                b_word[0], b_word[1], b_word[2], b_word[3], b_word[4], b_word[5], b_word[6],
                b_word[7],
            ]);
            let diff = a_word ^ b_word;
            if diff != 0 {
                let offset =
                    usize::try_from(diff.leading_zeros()).expect("leading zeros fit in usize");
                return index.saturating_mul(64).saturating_add(offset);
            }
        }
        CAUSAL_DEPTH
    }

    /// The exact prefix of a node on `[0, split_depth())`; a leaf's key is
    /// exact everywhere.
    fn node_prefix(node: &Node) -> Hash {
        match node {
            Node::Leaf { key, .. } => *key,
            Node::Branch { prefix, .. } => *prefix,
        }
    }

    fn first_differing_node_bit(a: &Node, b: &Node, limit: usize) -> Option<usize> {
        let depth = first_differing_bit(&node_prefix(a), &node_prefix(b));
        (depth < limit).then_some(depth)
    }

    fn first_differing_prefix_bit(key: &Hash, prefix: &[u8; 32], limit: usize) -> Option<usize> {
        let depth = first_differing_bit(key, prefix);
        (depth < limit).then_some(depth)
    }

    /// Orders two roots so that the one whose bit `bit` is 0 is on the left.
    fn ordered(a: NodePtr, b: NodePtr, bit: usize) -> (NodePtr, NodePtr) {
        if a.prefix_bit(bit) == 0 {
            (a, b)
        } else {
            (b, a)
        }
    }

    /// `same` is pointer equality or the canonical hash/count equality. The
    /// count compare comes first so a new-key insert is rejected with one
    /// `u64` compare instead of a 32-byte hash compare. The structural branch
    /// is what lets independently built subset unions return the superset
    /// `Arc` without rehashing its spine.
    fn same(a: &NodePtr, b: &NodePtr) -> bool {
        Arc::ptr_eq(a, b) || (a.count() == b.count() && a.hash() == b.hash())
    }

    fn insert_node(node: Option<NodePtr>, key: Hash) -> NodePtr {
        let Some(node) = node else {
            return leaf_node(key);
        };
        match &*node {
            Node::Leaf { key: existing, .. } => {
                let existing = *existing;
                if existing == key {
                    return node;
                }
                let depth = first_differing_bit(&existing, &key);
                let prefix = mask_prefix(&key, depth);
                // Reuse the existing leaf's `Arc`; rebuilding it would rehash
                // the leaf and break snapshot sharing.
                let (left, right) = ordered(node, leaf_node(key), depth);
                branch_node(depth, prefix, left, right)
            }
            Node::Branch {
                depth,
                prefix,
                left,
                right,
                ..
            } => {
                let depth_usize = usize::from(*depth);
                if let Some(new_depth) = first_differing_prefix_bit(&key, prefix, depth_usize) {
                    let new_prefix = mask_prefix(&key, new_depth);
                    let (new_left, new_right) =
                        ordered(Arc::clone(&node), leaf_node(key), new_depth);
                    return branch_node(new_depth, new_prefix, new_left, new_right);
                }
                let side = key_bit(&key, depth_usize);
                let old_child = if side == 0 { left } else { right };
                let new_child = insert_node(Some(Arc::clone(old_child)), key);
                replace_child(&node, side, new_child)
            }
        }
    }

    /// Returns `node` unchanged when the child is structurally unchanged.
    fn replace_child(node: &NodePtr, side: u8, new_child: NodePtr) -> NodePtr {
        let Node::Branch {
            depth,
            prefix,
            left,
            right,
            ..
        } = &**node
        else {
            unreachable!("replace_child called on a leaf");
        };
        let old_child = if side == 0 { left } else { right };
        if same(&new_child, old_child) {
            return Arc::clone(node);
        }
        let (new_left, new_right) = if side == 0 {
            (new_child, Arc::clone(right))
        } else {
            (Arc::clone(left), new_child)
        };
        branch_node(usize::from(*depth), *prefix, new_left, new_right)
    }

    fn merge(a: Option<NodePtr>, b: Option<NodePtr>) -> Option<NodePtr> {
        match (a, b) {
            (None, None) => None,
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (Some(a), Some(b)) => Some(merge_nodes(a, b)),
        }
    }

    /// Pushes `candidate` unless an equal subtree is already present.
    ///
    /// Shared parents contribute the same `Arc` to a partition at every level
    /// above their fork, so deduplicating here keeps the merge from carrying
    /// `k - 1` copies of one subtree down the whole shared spine. Matrix caps
    /// `prev_events` at 20, so the quadratic scan is bounded to a handful of
    /// pointers; larger partitions skip it and stay linear.
    fn push_unique(part: &mut Vec<NodePtr>, candidate: &NodePtr) {
        const DEDUP_LIMIT: usize = 32;
        if part.len() < DEDUP_LIMIT && part.iter().any(|seen| same(seen, candidate)) {
            return;
        }
        part.push(Arc::clone(candidate));
    }

    /// Merges one non-empty partition, using the zero-allocation binary path
    /// when deduplication has reduced it to one or two subtrees.
    fn merge_partition(roots: &[NodePtr]) -> NodePtr {
        match roots {
            [] => unreachable!("empty merge partition"),
            [only] => only.clone(),
            [a, b] => merge_nodes(a.clone(), b.clone()),
            many => merge_many(many).expect("non-empty merge partition"),
        }
    }

    fn merge_many(roots: &[NodePtr]) -> Option<NodePtr> {
        let first = roots.first()?;
        if roots.iter().skip(1).all(|root| same(first, root)) {
            return Some(first.clone());
        }

        let min_depth = roots
            .iter()
            .map(|root| root.split_depth())
            .min()
            .unwrap_or(CAUSAL_DEPTH);
        let divergence = roots
            .iter()
            .skip(1)
            .filter_map(|root| first_differing_node_bit(first, root, min_depth))
            .min();
        let depth = divergence.unwrap_or(min_depth);
        if depth == CAUSAL_DEPTH {
            // All roots are leaves. Distinct leaf keys must have diverged
            // above, so this is the duplicate-key/equal-root case.
            return Some(first.clone());
        }

        let mut left_roots = Vec::with_capacity(roots.len());
        let mut right_roots = Vec::with_capacity(roots.len());
        let mut maximum_count_root = first;
        for root in roots {
            if root.count() > maximum_count_root.count() {
                maximum_count_root = root;
            }
            if root.split_depth() == depth {
                push_unique(&mut left_roots, root.left());
                push_unique(&mut right_roots, root.right());
            } else if root.prefix_bit(depth) == 0 {
                push_unique(&mut left_roots, root);
            } else {
                push_unique(&mut right_roots, root);
            }
        }
        debug_assert!(!left_roots.is_empty() && !right_roots.is_empty());

        let left = merge_partition(&left_roots);
        let right = merge_partition(&right_roots);

        if maximum_count_root.split_depth() == depth
            && same(&left, maximum_count_root.left())
            && same(&right, maximum_count_root.right())
        {
            return Some(maximum_count_root.clone());
        }

        let prefix = mask_prefix(&node_prefix(first), depth);
        Some(branch_node(depth, prefix, left, right))
    }

    fn merge_nodes(a: NodePtr, b: NodePtr) -> NodePtr {
        if same(&a, &b) {
            return a;
        }

        if let (Node::Leaf { key: ka, .. }, Node::Leaf { key: kb, .. }) = (&*a, &*b) {
            if ka == kb {
                return a;
            }
            let depth = first_differing_bit(ka, kb);
            let prefix = mask_prefix(ka, depth);
            let (left, right) = ordered(a, b, depth);
            return branch_node(depth, prefix, left, right);
        }

        let da = a.split_depth();
        let db = b.split_depth();
        let limit = da.min(db);
        if let Some(depth) = first_differing_node_bit(&a, &b, limit) {
            let prefix = mask_prefix_of(&a, depth);
            let (left, right) = ordered(a, b, depth);
            return branch_node(depth, prefix, left, right);
        }

        if da < db {
            let side = b.prefix_bit(da);
            let old_child = Arc::clone(if side == 0 { a.left() } else { a.right() });
            let new_child = merge_nodes(old_child, Arc::clone(&b));
            return replace_child(&a, side, new_child);
        }

        if db < da {
            let side = a.prefix_bit(db);
            let old_child = Arc::clone(if side == 0 { b.left() } else { b.right() });
            let new_child = merge_nodes(Arc::clone(&a), old_child);
            return replace_child(&b, side, new_child);
        }

        // Equal depths with the same prefix: merge both children pairwise.
        let left = merge_nodes(Arc::clone(a.left()), Arc::clone(b.left()));
        let right = merge_nodes(Arc::clone(a.right()), Arc::clone(b.right()));
        if same(&left, a.left()) && same(&right, a.right()) {
            return a;
        }
        if same(&left, b.left()) && same(&right, b.right()) {
            return b;
        }
        let Node::Branch { depth, prefix, .. } = &*a else {
            unreachable!("equal split depths on leaves");
        };
        branch_node(usize::from(*depth), *prefix, left, right)
    }

    /// Validates a proof terminal and returns its `(hash, count)`.
    fn terminal_commitment(
        key: &Hash,
        terminal: ProofTerminal,
        parent_depth: Option<usize>,
    ) -> Result<(Hash, u64), ProofError> {
        match terminal {
            ProofTerminal::Empty => {
                if parent_depth.is_some() {
                    return Err(ProofError::EmptyWithSteps);
                }
                Ok((EMPTY_HASH, 0))
            }
            ProofTerminal::Leaf { key: leaf_key } => {
                if leaf_key != *key {
                    return Err(ProofError::PrefixMismatch);
                }
                Ok((hash_parts(&[CAUSAL_LEAF_DST, &leaf_key]), 1))
            }
            ProofTerminal::ForeignLeaf { key: leaf_key } => {
                if leaf_key == *key {
                    return Err(ProofError::PrefixMismatch);
                }
                if let Some(parent) = parent_depth {
                    if !prefix_eq(&leaf_key, key, parent.saturating_add(1)) {
                        return Err(ProofError::PrefixMismatch);
                    }
                }
                Ok((hash_parts(&[CAUSAL_LEAF_DST, &leaf_key]), 1))
            }
            ProofTerminal::DivergedBranch {
                depth,
                prefix,
                left_hash,
                left_count,
                right_hash,
                right_count,
            } => {
                let depth_usize = usize::from(depth);
                if depth_usize == 0 || depth_usize >= CAUSAL_DEPTH {
                    return Err(ProofError::InvalidDivergence);
                }
                if mask_prefix(&prefix, depth_usize) != prefix {
                    return Err(ProofError::UnmaskedPrefix);
                }
                if left_count == 0 || right_count == 0 {
                    return Err(ProofError::ZeroSiblingCount);
                }
                let low = parent_depth.map_or(0, |parent| parent.saturating_add(1));
                if depth_usize <= low {
                    return Err(ProofError::InvalidDivergence);
                }
                let divergence = first_differing_bit(&prefix, key);
                if divergence < low || divergence >= depth_usize {
                    return Err(ProofError::InvalidDivergence);
                }
                let total = left_count
                    .checked_add(right_count)
                    .ok_or(ProofError::CountOverflow)?;
                let hash = branch_hash(
                    depth_usize,
                    prefix,
                    left_hash,
                    left_count,
                    right_hash,
                    right_count,
                );
                Ok((hash, total))
            }
        }
    }

    /// Verifies a v2 single-key proof against `root` and `count`.
    ///
    /// Structural and claim violations return `Err`; a well-formed proof that
    /// folds to a different root or count returns `Ok(false)`. Count overflow
    /// can be detected while folding parent steps.
    ///
    /// # Errors
    ///
    /// Returns [`ProofError`] when the step order, sibling counts, terminal
    /// prefix, divergence range, claim kind, or count sums violate the v2
    /// proof rules.
    pub fn verify_proof(
        key: &Hash,
        expected: CausalQueryKind,
        proof: &CausalProof,
        root: Hash,
        count: u64,
    ) -> Result<bool, ProofError> {
        let mut previous_depth = None;
        for step in &proof.steps {
            if step.sibling_count == 0 {
                return Err(ProofError::ZeroSiblingCount);
            }
            if previous_depth.is_some_and(|previous| step.depth <= previous) {
                return Err(ProofError::NonIncreasingDepth);
            }
            previous_depth = Some(step.depth);
        }

        let parent_depth = proof.steps.last().map(|step| usize::from(step.depth));
        let (mut hash, mut current_count) = terminal_commitment(key, proof.terminal, parent_depth)?;

        for step in proof.steps.iter().rev() {
            let depth = usize::from(step.depth);
            let total = current_count
                .checked_add(step.sibling_count)
                .ok_or(ProofError::CountOverflow)?;
            let (left_hash, left_count, right_hash, right_count) = if key_bit(key, depth) == 0 {
                (hash, current_count, step.sibling_hash, step.sibling_count)
            } else {
                (step.sibling_hash, step.sibling_count, hash, current_count)
            };
            hash = branch_hash(
                depth,
                mask_prefix(key, depth),
                left_hash,
                left_count,
                right_hash,
                right_count,
            );
            current_count = total;
        }

        let proved = match proof.terminal {
            ProofTerminal::Leaf { .. } => CausalQueryKind::Inclusion,
            ProofTerminal::Empty
            | ProofTerminal::ForeignLeaf { .. }
            | ProofTerminal::DivergedBranch { .. } => CausalQueryKind::NonInclusion,
        };
        if proved != expected {
            return Err(ProofError::ClaimMismatch);
        }

        Ok(hash == root && current_count == count)
    }

    /// Builds the canonical trie from a sorted, deduplicated key slice.
    /// Splits each range on the first bit where its first and last keys
    /// differ, so it never consults `insert` or `merge`.
    fn build_sorted(keys: &[Hash]) -> Option<NodePtr> {
        match keys {
            [] => None,
            [key] => Some(leaf_node(*key)),
            [first, .., last] => {
                let depth = first_differing_bit(first, last);
                let split = keys.partition_point(|key| key_bit(key, depth) == 0);
                debug_assert!(split > 0 && split < keys.len());
                let prefix = mask_prefix(first, depth);
                let left = build_sorted(&keys[..split]);
                let right = build_sorted(&keys[split..]);
                Some(branch_node(
                    depth,
                    prefix,
                    left.expect("non-empty left half"),
                    right.expect("non-empty right half"),
                ))
            }
        }
    }

    /// Builds the canonical root from an unsorted key list. Duplicate keys are
    /// removed, matching `insert`'s distinct-key semantics.
    ///
    /// Test-only: the public API must not depend on an oracle.
    #[cfg(test)]
    fn oracle_root(mut keys: Vec<Hash>) -> (Hash, u64) {
        keys.sort_unstable();
        keys.dedup();
        match build_sorted(&keys) {
            None => (EMPTY_HASH, 0),
            Some(root) => (root.hash(), root.count()),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::merkle::merkle_keys::keys;
        use alloc::{vec, vec::Vec};

        fn build(keys: &[Hash]) -> PatriciaCausalSet {
            let mut set = PatriciaCausalSet::empty();
            set.extend(keys.iter().copied());
            set
        }

        fn root_ptr(set: &PatriciaCausalSet) -> &NodePtr {
            set.root.as_ref().expect("expected a non-empty set")
        }

        /// Asserts either union order returns the superset's root pointer.
        fn assert_union_is_superset(subset: &PatriciaCausalSet, superset: &PatriciaCausalSet) {
            let merged = subset.union(superset);
            assert!(Arc::ptr_eq(root_ptr(&merged), root_ptr(superset)));
            let merged = superset.union(subset);
            assert!(Arc::ptr_eq(root_ptr(&merged), root_ptr(superset)));
        }

        /// Appends a `depth` prefix followed by two leaf nodes.
        fn push_leaf_pair(bytes: &mut Vec<u8>, depth: u16, left: &Hash, right: &Hash) {
            bytes.extend_from_slice(&depth.to_be_bytes());
            for key in [left, right] {
                bytes.push(MP_TAG_LEAF);
                bytes.extend_from_slice(key);
            }
        }

        fn sorted(keys: &[Hash]) -> Vec<Hash> {
            let mut keys = keys.to_vec();
            keys.sort_unstable();
            keys.dedup();
            keys
        }

        #[test]
        fn empty_hash_matches_the_tag() {
            assert_eq!(EMPTY_HASH, hash_parts(&[CAUSAL_EMPTY_DST]));
        }

        #[test]
        fn roots_match_independent_python_blake3_vectors() {
            let a = [0xA1; 32];
            let b = [0xB2; 32];
            let c = [0xC3; 32];
            let expected_a = [
                0xF1, 0x55, 0xBF, 0xE8, 0x67, 0x34, 0xA1, 0x3A, 0x44, 0xBB, 0x26, 0x73, 0x57, 0x24,
                0x33, 0xFF, 0xA4, 0xFE, 0xCF, 0x61, 0xDD, 0x67, 0x4D, 0x04, 0x3D, 0xC6, 0x15, 0x38,
                0xE7, 0x5E, 0x44, 0x3C,
            ];
            let expected_ab = [
                0xF2, 0x05, 0x1A, 0xB4, 0xF4, 0x17, 0x4F, 0xDE, 0x64, 0x3C, 0xCC, 0xE4, 0x06, 0x4B,
                0xBA, 0x99, 0x66, 0xF5, 0x96, 0x3B, 0x80, 0xC0, 0x06, 0x79, 0xCA, 0xFC, 0xBD, 0x25,
                0xA8, 0xBF, 0x11, 0xC3,
            ];
            let expected_abc = [
                0xCD, 0xBC, 0x6E, 0x82, 0xF3, 0x12, 0x77, 0xED, 0xA2, 0x34, 0x65, 0x10, 0x4B, 0x26,
                0xE5, 0x9C, 0xC6, 0x43, 0x3A, 0x3E, 0x0E, 0x9E, 0xA6, 0xE2, 0x64, 0xE0, 0x22, 0x44,
                0x77, 0x45, 0x12, 0x37,
            ];

            assert_eq!(PatriciaCausalSet::from_keys([a]).root(), expected_a);
            assert_eq!(PatriciaCausalSet::from_keys([a, b]).root(), expected_ab);
            assert_eq!(PatriciaCausalSet::from_keys([a, b, c]).root(), expected_abc);
        }

        #[test]
        fn hash_parts_matches_streaming_around_the_stack_threshold() {
            for total in [0_usize, 1, 255, 256, 257, 300] {
                let data = vec![0xA5_u8; total];
                let split = total / 3;
                let parts = [&data[..split], &data[split..]];
                let mut hasher = blake3::Hasher::new();
                for part in parts {
                    hasher.update(part);
                }
                let expected = *hasher.finalize().as_bytes();
                assert_eq!(hash_parts(&parts), expected, "total={total}");
            }
        }

        #[test]
        fn prefix_masking_covers_bit_boundaries() {
            let key = [0xFF_u8; 32];
            for len in [0_usize, 1, 7, 8, 9, 255, 256] {
                let prefix = mask_prefix(&key, len);
                let bytes = len.div_ceil(8);
                for byte in &prefix[bytes..] {
                    assert_eq!(*byte, 0, "len={len}");
                }
                let rem = len % 8;
                if rem != 0 {
                    assert_eq!(prefix[len / 8], 0xFF << (8 - rem), "len={len}");
                } else {
                    for byte in &prefix[..bytes] {
                        assert_eq!(*byte, 0xFF, "len={len}");
                    }
                }
            }
        }

        #[test]
        fn prefix_eq_handles_zero_through_256_bits() {
            let a = [0_u8; 32];
            for bit in [0_usize, 1, 7, 8, 9, 254, 255] {
                let mut b = a;
                b[bit / 8] |= 0x80 >> (bit % 8);
                for bits in [0_usize, 1, 7, 8, 9, 255, 256] {
                    assert_eq!(
                        prefix_eq(&a, &b, bits),
                        bit >= bits,
                        "bit={bit} bits={bits}"
                    );
                }
            }
        }

        #[test]
        fn bulk_build_matches_insert_all() {
            let keys = keys(0xB01D_0000, 300);
            let mut with_dupes = keys.clone();
            with_dupes.extend_from_slice(&keys[..20]);
            let bulk = PatriciaCausalSet::from_keys(with_dupes);
            let inserted = build(&keys);
            assert_eq!(bulk.root(), inserted.root());
            assert_eq!(bulk.count(), inserted.count());
            assert!(bulk.contains(&keys[0]));
        }

        #[test]
        fn insert_order_matches_independent_oracle() {
            let keys = keys(0x4511_CAFE, 256);
            let expected = oracle_root(keys.clone());
            let forward = build(&keys);
            let mut reversed = keys.clone();
            reversed.reverse();
            let reverse = build(&reversed);
            let mut interleaved = keys.clone();
            interleaved.sort_unstable_by_key(|key| key[0]);
            let interleaved = build(&interleaved);

            for set in [&forward, &reverse, &interleaved] {
                assert_eq!((set.root(), set.count()), expected);
            }
            assert_eq!(forward.count(), keys.len() as u64);
        }

        #[test]
        fn insert_existing_key_is_noop() {
            let key = keys(7, 1)[0];
            let set = PatriciaCausalSet::empty().insert(key);
            let again = set.insert(key);
            assert!(Arc::ptr_eq(root_ptr(&set), root_ptr(&again)));
            assert_eq!(again.count(), 1);
        }

        #[test]
        fn split_reuses_the_existing_leaf_pointer() {
            let first = [0_u8; 32];
            let mut second = first;
            second[0] = 0x80;
            let one = PatriciaCausalSet::empty().insert(first);
            let two = one.insert(second);
            let Node::Branch { left, right, .. } = &**root_ptr(&two) else {
                panic!("two keys must form a branch");
            };
            assert!(
                Arc::ptr_eq(left, root_ptr(&one)) || Arc::ptr_eq(right, root_ptr(&one)),
                "the original leaf Arc must survive the split"
            );
        }

        #[test]
        fn union_matches_insert_all() {
            let base = keys(0xA11C_E000, 300);
            let extras = keys(0xB22D_F000, 64);
            let left_keys: Vec<_> = base.iter().chain(extras[..32].iter()).copied().collect();
            let right_keys: Vec<_> = base.iter().chain(extras[32..].iter()).copied().collect();
            let all_keys: Vec<_> = base.iter().chain(extras.iter()).copied().collect();

            let left = build(&left_keys);
            let right = build(&right_keys);
            let expected = oracle_root(all_keys);
            let merged = left.union(&right);
            assert_eq!((merged.root(), merged.count()), expected);

            let disjoint_left = build(&extras[..32]);
            let disjoint_right = build(&extras[32..]);
            let disjoint_expected = oracle_root(extras.clone());
            let disjoint = disjoint_left.union(&disjoint_right);
            assert_eq!((disjoint.root(), disjoint.count()), disjoint_expected);
        }

        #[test]
        fn subset_union_returns_superset_pointer_both_orders() {
            let base_keys = keys(0xC33E_0000, 128);
            let extra = keys(0xD44F_0000, 1)[0];

            // Shared-ancestor case.
            let base = build(&base_keys);
            let superset = base.insert(extra);
            assert_union_is_superset(&base, &superset);

            // Independently built case: hash/count must short-circuit even
            // though the two roots share no pointers.
            let subset = build(&base_keys);
            let mut superset_keys = base_keys;
            superset_keys.push(extra);
            let superset = build(&superset_keys);
            assert_union_is_superset(&subset, &superset);
        }

        #[test]
        fn subset_union_across_a_root_split_returns_superset() {
            // Every subset key shares leading bit 0, so the subset root sits
            // below d = 0 while the superset adds a leading-1 key and roots
            // at d = 0. This exercises the da != db pointer-return path.
            let mut base_keys = keys(0x1357_9000, 64);
            for key in &mut base_keys {
                key[0] &= 0x7F;
            }
            let mut extra = [0_u8; 32];
            extra[0] = 0x80;

            let subset = build(&base_keys);
            let mut all_keys = base_keys;
            all_keys.push(extra);
            let superset = build(&all_keys);

            assert_union_is_superset(&subset, &superset);
            let merged = superset.union(&subset);
            assert_eq!((merged.root(), merged.count()), oracle_root(all_keys));
        }

        #[test]
        fn union_all_matches_pairwise_and_preserves_superset_root() {
            let a = build(&keys(0xA110_0000, 90));
            let b = build(&keys(0xB220_0000, 75));
            let c = build(&keys(0xC330_0000, 64));
            let sets = [a.clone(), b.clone(), c.clone()];
            let expected = sets
                .iter()
                .skip(1)
                .fold(sets[0].clone(), |acc, set| acc.union(set));
            let actual = PatriciaCausalSet::union_all(&sets);
            assert_eq!(
                (actual.root(), actual.count()),
                (expected.root(), expected.count())
            );

            // Three inputs force the multiway merge, so its superset
            // short-circuit is exercised rather than the binary fast path.
            let base_keys = keys(0xA110_0000, 90);
            let superset = build(&base_keys);
            let subset_a = build(&base_keys[..24]);
            let subset_b = build(&base_keys[24..60]);
            for sets in [
                [subset_a.clone(), subset_b.clone(), superset.clone()],
                [superset.clone(), subset_a.clone(), subset_b.clone()],
            ] {
                let merged = PatriciaCausalSet::union_all(&sets);
                assert!(Arc::ptr_eq(root_ptr(&merged), root_ptr(&superset)));
                assert_eq!(merged.count(), superset.count());
            }

            // Duplicate roots are deduplicated inside each partition.
            let duplicated = PatriciaCausalSet::union_all(&[
                superset.clone(),
                subset_a,
                superset.clone(),
                subset_b,
            ]);
            assert!(Arc::ptr_eq(root_ptr(&duplicated), root_ptr(&superset)));
        }

        #[test]
        fn union_all_handles_empty_and_singleton_inputs() {
            let empty = PatriciaCausalSet::union_all(&[]);
            assert_eq!((empty.root(), empty.count()), (EMPTY_HASH, 0));

            let set = build(&keys(0xD00D_0000, 4));
            let singleton = PatriciaCausalSet::union_all(core::slice::from_ref(&set));
            assert!(Arc::ptr_eq(root_ptr(&singleton), root_ptr(&set)));

            let with_empty =
                PatriciaCausalSet::union_all(&[PatriciaCausalSet::empty(), set.clone()]);
            assert!(Arc::ptr_eq(root_ptr(&with_empty), root_ptr(&set)));
        }

        #[test]
        fn union_all_merges_three_leaves_that_diverge_above_the_minimum_depth() {
            let first = [0_u8; 32];
            let mut second = [0_u8; 32];
            let mut third = [0_u8; 32];
            second[0] = 0x40;
            third[0] = 0x80;

            let sets = [build(&[first]), build(&[second]), build(&[third])];
            let merged = PatriciaCausalSet::union_all(&sets);
            assert_eq!(
                (merged.root(), merged.count()),
                oracle_root(vec![first, second, third])
            );
        }

        #[test]
        fn from_predecessors_fast_paths_match_the_general_merge() {
            let id = keys(0xA440_0000, 1)[0];
            let other_id = keys(0xA550_0000, 1)[0];
            let parent = build(&keys(0xA660_0000, 20));
            let second_parent = build(&keys(0xA770_0000, 18));

            let genesis = PatriciaCausalSet::from_predecessors(&[], &[]);
            assert_eq!((genesis.root(), genesis.count()), (EMPTY_HASH, 0));

            let no_parents = PatriciaCausalSet::from_predecessors(&[], &[id, other_id]);
            let expected = PatriciaCausalSet::from_keys([id, other_id]);
            assert_eq!(
                (no_parents.root(), no_parents.count()),
                (expected.root(), expected.count())
            );

            let single =
                PatriciaCausalSet::from_predecessors(core::slice::from_ref(&parent), &[id]);
            let expected = parent.insert(id);
            assert_eq!(
                (single.root(), single.count()),
                (expected.root(), expected.count())
            );

            let no_ids =
                PatriciaCausalSet::from_predecessors(&[parent.clone(), second_parent.clone()], &[]);
            let expected = PatriciaCausalSet::union_all(&[parent, second_parent]);
            assert_eq!(
                (no_ids.root(), no_ids.count()),
                (expected.root(), expected.count())
            );
        }

        #[test]
        fn from_predecessors_unions_parent_sets_and_parent_ids() {
            let first_id = keys(0xA440_0000, 1)[0];
            let second_id = keys(0xA550_0000, 1)[0];
            let first_past = build(&keys(0xA660_0000, 20));
            let second_past = build(&keys(0xA770_0000, 18));
            let actual = PatriciaCausalSet::from_predecessors(
                &[first_past.clone(), second_past.clone()],
                &[first_id, second_id],
            );
            let expected = first_past
                .union(&second_past)
                .union(&PatriciaCausalSet::from_keys([first_id, second_id]));
            assert_eq!(
                (actual.root(), actual.count()),
                (expected.root(), expected.count())
            );
        }

        #[test]
        fn union_of_identical_sets_reuses_the_root() {
            let set = build(&keys(0xE55A_0000, 64));
            let merged = set.union(&set);
            assert!(Arc::ptr_eq(root_ptr(&merged), root_ptr(&set)));
        }

        #[test]
        fn keys_sharing_255_bits_split_at_255() {
            let first = [0_u8; 32];
            let mut second = first;
            second[31] = 0x01; // differ only at bit 255

            let left = build(&[first]);
            let right = build(&[second]);
            let expected = oracle_root(vec![first, second]);
            let merged = left.union(&right);
            assert_eq!((merged.root(), merged.count()), expected);

            let inserted = left.insert(second);
            assert_eq!((inserted.root(), inserted.count()), expected);

            let reversed = build(&[second, first]);
            assert_eq!((reversed.root(), reversed.count()), expected);
        }

        #[test]
        fn contains_tracks_membership_and_foreign_leaves() {
            let member = keys(0x1122_3344, 1)[0];
            let mut absent = member;
            absent[31] ^= 0x01;
            let set = build(&[member]);
            assert!(set.contains(&member));
            assert!(!set.contains(&absent));
            assert!(!PatriciaCausalSet::empty().contains(&member));

            let two = set.insert(absent);
            assert!(two.contains(&member));
            assert!(two.contains(&absent));
        }

        #[test]
        fn single_key_proofs_roundtrip() {
            let members = keys(0x9001_0000, 200);
            let set = build(&members);
            for key in &members {
                let proof = set.prove(key);
                assert!(matches!(proof.terminal, ProofTerminal::Leaf { .. }));
                assert!(
                    verify_proof(
                        key,
                        CausalQueryKind::Inclusion,
                        &proof,
                        set.root(),
                        set.count()
                    )
                    .unwrap(),
                    "membership proof failed"
                );
            }
            for key in keys(0x9002_0000, 50) {
                let proof = set.prove(&key);
                assert!(!matches!(proof.terminal, ProofTerminal::Leaf { .. }));
                assert!(
                    verify_proof(
                        &key,
                        CausalQueryKind::NonInclusion,
                        &proof,
                        set.root(),
                        set.count()
                    )
                    .unwrap(),
                    "non-inclusion proof failed"
                );
            }

            let empty = PatriciaCausalSet::empty();
            let proof = empty.prove(&members[0]);
            assert_eq!(proof.terminal, ProofTerminal::Empty);
            assert!(verify_proof(
                &members[0],
                CausalQueryKind::NonInclusion,
                &proof,
                EMPTY_HASH,
                0
            )
            .unwrap());

            let mut tampered = set.prove(&members[0]);
            tampered.steps[0].sibling_hash[0] ^= 1;
            assert!(!verify_proof(
                &members[0],
                CausalQueryKind::Inclusion,
                &tampered,
                set.root(),
                set.count()
            )
            .unwrap());
        }

        #[test]
        fn single_key_proof_at_the_depth_boundaries() {
            // A one-key set: a query differing only at bit 255 is a foreign
            // leaf with no steps.
            let member = [0_u8; 32];
            let mut absent = member;
            absent[31] = 0x01;
            let one = build(&[member]);
            let proof = one.prove(&absent);
            assert!(matches!(proof.terminal, ProofTerminal::ForeignLeaf { .. }));
            assert!(verify_proof(
                &absent,
                CausalQueryKind::NonInclusion,
                &proof,
                one.root(),
                one.count()
            )
            .unwrap());

            // Two keys sharing 255 bits: the root branch is at d = 255, so a
            // query diverging above it is a DivergedBranch terminal.
            let mut sibling = member;
            sibling[31] = 0x01;
            let two = build(&[member, sibling]);
            let mut diverging = [0_u8; 32];
            diverging[0] = 0x40;
            let proof = two.prove(&diverging);
            assert!(matches!(
                proof.terminal,
                ProofTerminal::DivergedBranch { depth: 255, .. }
            ));
            assert!(verify_proof(
                &diverging,
                CausalQueryKind::NonInclusion,
                &proof,
                two.root(),
                two.count()
            )
            .unwrap());
        }

        #[test]
        fn single_key_proof_rejects_malformed() {
            let key = [0xAB_u8; 32];
            let zero = [0_u8; 32];
            let step = |depth: u8| ProofStep {
                depth,
                sibling_hash: zero,
                sibling_count: 1,
            };
            let leaf = ProofTerminal::Leaf { key };
            let check = |proof: &CausalProof| {
                verify_proof(&key, CausalQueryKind::NonInclusion, proof, EMPTY_HASH, 0).unwrap_err()
            };

            let empty_with_steps = CausalProof {
                steps: vec![step(0)],
                terminal: ProofTerminal::Empty,
            };
            assert_eq!(check(&empty_with_steps), ProofError::EmptyWithSteps);

            let repeated = CausalProof {
                steps: vec![step(5), step(5)],
                terminal: leaf,
            };
            assert_eq!(check(&repeated), ProofError::NonIncreasingDepth);

            let zero_count = CausalProof {
                steps: vec![ProofStep {
                    depth: 5,
                    sibling_hash: zero,
                    sibling_count: 0,
                }],
                terminal: leaf,
            };
            assert_eq!(check(&zero_count), ProofError::ZeroSiblingCount);

            let overflow = CausalProof {
                steps: vec![ProofStep {
                    depth: 5,
                    sibling_hash: zero,
                    sibling_count: u64::MAX,
                }],
                terminal: leaf,
            };
            assert_eq!(check(&overflow), ProofError::CountOverflow);

            let mut unmasked_prefix = zero;
            unmasked_prefix[0] = 0x40;
            let unmasked = CausalProof {
                steps: vec![],
                terminal: ProofTerminal::DivergedBranch {
                    depth: 1,
                    prefix: unmasked_prefix,
                    left_hash: zero,
                    left_count: 1,
                    right_hash: zero,
                    right_count: 1,
                },
            };
            assert_eq!(check(&unmasked), ProofError::UnmaskedPrefix);

            let no_room = CausalProof {
                steps: vec![step(5)],
                terminal: ProofTerminal::DivergedBranch {
                    depth: 6,
                    prefix: mask_prefix(&key, 6),
                    left_hash: zero,
                    left_count: 1,
                    right_hash: zero,
                    right_count: 1,
                },
            };
            assert_eq!(check(&no_room), ProofError::InvalidDivergence);

            let foreign_equals_target = CausalProof {
                steps: vec![],
                terminal: ProofTerminal::ForeignLeaf { key },
            };
            assert_eq!(check(&foreign_equals_target), ProofError::PrefixMismatch);

            let mut other = key;
            other[0] ^= 1;
            let leaf_mismatch = CausalProof {
                steps: vec![],
                terminal: ProofTerminal::Leaf { key: other },
            };
            assert_eq!(check(&leaf_mismatch), ProofError::PrefixMismatch);
        }

        #[test]
        fn single_key_proof_rejects_the_wrong_claim_kind() {
            let key = keys(0xABCD_0000, 1)[0];
            let set = build(&[key]);
            let proof = set.prove(&key);
            assert_eq!(
                verify_proof(
                    &key,
                    CausalQueryKind::NonInclusion,
                    &proof,
                    set.root(),
                    set.count()
                )
                .unwrap_err(),
                ProofError::ClaimMismatch
            );
        }

        #[test]
        fn multiproof_roundtrip_and_codec() {
            let members = keys(0x7001_0000, 200);
            let absent = keys(0x7002_0000, 20);
            let set = build(&members);

            let mut queries = Vec::new();
            for key in members.iter().step_by(7) {
                queries.push(MultiproofQuery {
                    key: *key,
                    kind: CausalQueryKind::Inclusion,
                });
            }
            for key in absent.iter().take(10) {
                queries.push(MultiproofQuery {
                    key: *key,
                    kind: CausalQueryKind::NonInclusion,
                });
            }

            let proof = set.multiproof(&queries).unwrap();
            assert!(verify_multiproof(&proof, set.root(), set.count()).unwrap());

            let bytes = proof.encode().unwrap();
            let decoded = PatriciaMultiproof::decode(&bytes).unwrap();
            assert_eq!(decoded, proof);
            assert!(verify_multiproof(&decoded, set.root(), set.count()).unwrap());
            assert!(!verify_multiproof(&decoded, [0_u8; 32], set.count()).unwrap());
        }

        #[test]
        fn multiproof_handles_the_empty_set_and_shared_leaf() {
            let member = [0_u8; 32];
            let mut other = member;
            other[31] = 0x01;

            let empty = PatriciaCausalSet::empty();
            let proof = empty
                .multiproof(&[MultiproofQuery {
                    key: other,
                    kind: CausalQueryKind::NonInclusion,
                }])
                .unwrap();
            assert_eq!(proof.root, MultiproofNode::Empty);
            assert!(verify_multiproof(&proof, EMPTY_HASH, 0).unwrap());
            assert_eq!(
                empty
                    .multiproof(&[MultiproofQuery {
                        key: other,
                        kind: CausalQueryKind::Inclusion,
                    }])
                    .unwrap_err(),
                MultiproofError::ClaimMismatch
            );

            let one = build(&[member]);
            let proof = one
                .multiproof(&[
                    MultiproofQuery {
                        key: member,
                        kind: CausalQueryKind::Inclusion,
                    },
                    MultiproofQuery {
                        key: other,
                        kind: CausalQueryKind::NonInclusion,
                    },
                ])
                .unwrap();
            assert_eq!(proof.root, MultiproofNode::Leaf { key: member });
            assert!(verify_multiproof(&proof, one.root(), one.count()).unwrap());
        }

        #[test]
        fn multiproof_rejects_non_minimal_and_bad_headers() {
            let key = [0_u8; 32];
            let witness = MultiproofNode::Witness {
                hash: [0_u8; 32],
                count: 1,
            };
            let non_minimal = PatriciaMultiproof {
                queries: vec![MultiproofQuery {
                    key,
                    kind: CausalQueryKind::NonInclusion,
                }],
                root: MultiproofNode::InternalBranch {
                    depth: 0,
                    left: Box::new(witness.clone()),
                    right: Box::new(witness),
                },
            };
            assert_eq!(
                verify_multiproof(&non_minimal, EMPTY_HASH, 0).unwrap_err(),
                MultiproofError::NonMinimal
            );

            let set = build(&[key]);
            let proof = set
                .multiproof(&[MultiproofQuery {
                    key,
                    kind: CausalQueryKind::Inclusion,
                }])
                .unwrap();
            let mut bytes = proof.encode().unwrap();
            let query_count = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
            let node_offset = 2_usize.saturating_add(query_count.saturating_mul(33));
            let declared = u32::from_be_bytes([
                bytes[node_offset],
                bytes[node_offset + 1],
                bytes[node_offset + 2],
                bytes[node_offset + 3],
            ]);
            bytes[node_offset..node_offset + 4]
                .copy_from_slice(&declared.saturating_add(1).to_be_bytes());
            assert_eq!(
                PatriciaMultiproof::decode(&bytes).unwrap_err(),
                MultiproofError::NodeCountMismatch
            );
        }

        #[test]
        fn multiproof_decode_rejects_nested_empty() {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&1_u16.to_be_bytes());
            bytes.extend_from_slice(&[0_u8; 32]);
            bytes.push(0x01);
            bytes.extend_from_slice(&3_u32.to_be_bytes());
            bytes.push(MP_TAG_INTERNAL);
            bytes.extend_from_slice(&0_u16.to_be_bytes());
            bytes.push(MP_TAG_EMPTY);
            bytes.push(MP_TAG_WITNESS);
            bytes.extend_from_slice(&[0_u8; 32]);
            bytes.extend_from_slice(&1_u64.to_be_bytes());
            assert_eq!(
                PatriciaMultiproof::decode(&bytes).unwrap_err(),
                MultiproofError::NestedEmpty
            );
        }

        #[test]
        fn multiproof_checks_minimality_before_claims() {
            let member = [0_u8; 32];
            let witness = MultiproofNode::Witness {
                hash: [0_u8; 32],
                count: 1,
            };
            // The sole query diverges above d = 8, so no query enters this
            // branch. That is a structural NonMinimal, not a claim mismatch,
            // even though an Inclusion claim could never be proven here.
            let proof = PatriciaMultiproof {
                queries: vec![MultiproofQuery {
                    key: [0x80_u8; 32],
                    kind: CausalQueryKind::Inclusion,
                }],
                root: MultiproofNode::InternalBranch {
                    depth: 8,
                    left: Box::new(MultiproofNode::Leaf { key: member }),
                    right: Box::new(witness),
                },
            };
            assert_eq!(
                verify_multiproof(&proof, EMPTY_HASH, 0).unwrap_err(),
                MultiproofError::NonMinimal
            );
        }

        #[test]
        fn multiproof_decode_checks_child_prefixes() {
            let left = [0_u8; 32];
            let mut right = [0_u8; 32];
            right[0] = 0x01; // differs from left inside [0, d)
            right[1] = 0x80; // but sits on the right of d = 8
            let proof = PatriciaMultiproof {
                queries: vec![
                    MultiproofQuery {
                        key: left,
                        kind: CausalQueryKind::Inclusion,
                    },
                    MultiproofQuery {
                        key: right,
                        kind: CausalQueryKind::Inclusion,
                    },
                ],
                root: MultiproofNode::InternalBranch {
                    depth: 8,
                    left: Box::new(MultiproofNode::Leaf { key: left }),
                    right: Box::new(MultiproofNode::Leaf { key: right }),
                },
            };
            assert_eq!(proof.encode().unwrap_err(), MultiproofError::PrefixMismatch);

            let mut bytes = Vec::new();
            bytes.extend_from_slice(&2_u16.to_be_bytes());
            bytes.extend_from_slice(&left);
            bytes.push(0x00);
            bytes.extend_from_slice(&right);
            bytes.push(0x00);
            bytes.extend_from_slice(&3_u32.to_be_bytes());
            bytes.push(MP_TAG_INTERNAL);
            push_leaf_pair(&mut bytes, 8, &left, &right);
            assert_eq!(
                PatriciaMultiproof::decode(&bytes).unwrap_err(),
                MultiproofError::PrefixMismatch
            );
        }

        #[test]
        fn multiproof_enforces_terminal_and_length_caps() {
            let left = [0_u8; 32];
            let mut right = [0_u8; 32];
            right[0] = 0x80;

            let mut bytes = Vec::new();
            bytes.extend_from_slice(&1_u16.to_be_bytes());
            bytes.extend_from_slice(&left);
            bytes.push(0x00);
            bytes.extend_from_slice(&3_u32.to_be_bytes());
            bytes.push(MP_TAG_INTERNAL);
            push_leaf_pair(&mut bytes, 0, &left, &right);
            assert_eq!(
                PatriciaMultiproof::decode(&bytes).unwrap_err(),
                MultiproofError::TooLarge
            );

            let mut oversized = vec![0_u8; 20_000];
            oversized[..2].copy_from_slice(&1_u16.to_be_bytes());
            assert_eq!(
                PatriciaMultiproof::decode(&oversized).unwrap_err(),
                MultiproofError::TooLarge
            );
        }

        #[test]
        fn multiproof_for_keys_infers_claims() {
            let members = keys(0x7101_0000, 80);
            let absent = keys(0x7102_0000, 8);
            let set = build(&members);

            let requested: Vec<Hash> = members
                .iter()
                .take(8)
                .chain(absent.iter().take(4))
                .copied()
                .collect();
            let proof = set.multiproof_for_keys(&requested).unwrap();
            for query in &proof.queries {
                let expected = if set.contains(&query.key) {
                    CausalQueryKind::Inclusion
                } else {
                    CausalQueryKind::NonInclusion
                };
                assert_eq!(query.kind, expected);
            }
            assert!(verify_multiproof(&proof, set.root(), set.count()).unwrap());
            assert!(
                verify_multiproof_for_keys(&proof, &requested, set.root(), set.count()).unwrap()
            );
            let mut wrong = requested.clone();
            wrong.push([0x5A_u8; 32]);
            assert_eq!(
                verify_multiproof_for_keys(&proof, &wrong, set.root(), set.count()).unwrap_err(),
                MultiproofError::QueryMismatch
            );
        }

        #[test]
        fn multiproof_binds_the_caller_query_set() {
            let set = build(&keys(0x7201_0000, 40));
            let absent = keys(0x7202_0000, 3);
            let queries: Vec<_> = absent
                .iter()
                .map(|key| MultiproofQuery {
                    key: *key,
                    kind: CausalQueryKind::NonInclusion,
                })
                .collect();
            let proof = set.multiproof(&queries).unwrap();
            assert!(verify_multiproof_queries(&proof, &queries, set.root(), set.count()).unwrap());
            assert_eq!(
                verify_multiproof_queries(&proof, &queries[..2], set.root(), set.count())
                    .unwrap_err(),
                MultiproofError::QueryMismatch
            );
        }

        #[test]
        fn multiproof_mutations_never_verify_for_the_original_queries() {
            // Deterministic mix that exercises every non-empty tag:
            // root Internal, left Internal + Witness, shared Leaf, and a
            // root-level DivergedBranch on the right.
            let member = [0_u8; 32];
            let mut shared_leaf_query = member;
            shared_leaf_query[31] = 0x01;
            let mut unqueried = [0_u8; 32];
            unqueried[1] = 0x80;
            let mut right = [0_u8; 32];
            right[0] = 0x80;
            let mut right_other = [0_u8; 32];
            right_other[0] = 0x80;
            right_other[1] = 0xff;
            let mut diverging = [0_u8; 32];
            diverging[0] = 0x90;

            let set = build(&[member, unqueried, right, right_other]);
            let queries = vec![
                MultiproofQuery {
                    key: member,
                    kind: CausalQueryKind::Inclusion,
                },
                MultiproofQuery {
                    key: shared_leaf_query,
                    kind: CausalQueryKind::NonInclusion,
                },
                MultiproofQuery {
                    key: diverging,
                    kind: CausalQueryKind::NonInclusion,
                },
            ];
            let proof = set.multiproof(&queries).unwrap();
            let bytes = proof.encode().unwrap();

            for index in 0..bytes.len() {
                for bit in 0..8_u8 {
                    let mut mutated = bytes.clone();
                    mutated[index] ^= 1_u8 << bit;
                    if let Ok(decoded) = PatriciaMultiproof::decode(&mutated) {
                        let verdict =
                            verify_multiproof(&decoded, set.root(), set.count()).unwrap_or(false);
                        assert!(
                            !(verdict && decoded.queries == proof.queries),
                            "bit {bit} of byte {index} produced a valid proof"
                        );
                    }
                }
            }
        }

        #[test]
        fn multiproof_agrees_with_single_key_proofs() {
            let members = keys(0x7401_0000, 60);
            let absent = keys(0x7402_0000, 6);
            let set = build(&members);
            let queries: Vec<_> = members
                .iter()
                .take(6)
                .map(|key| MultiproofQuery {
                    key: *key,
                    kind: CausalQueryKind::Inclusion,
                })
                .chain(absent.iter().take(4).map(|key| MultiproofQuery {
                    key: *key,
                    kind: CausalQueryKind::NonInclusion,
                }))
                .collect();
            let proof = set.multiproof(&queries).unwrap();
            assert!(verify_multiproof(&proof, set.root(), set.count()).unwrap());
            for query in &proof.queries {
                let single = set.prove(&query.key);
                assert!(
                    verify_proof(&query.key, query.kind, &single, set.root(), set.count()).unwrap(),
                    "single-key proof disagreed with multiproof"
                );
            }
        }

        #[test]
        fn oracle_dedups_and_counts_distinct_keys() {
            let mut keys = keys(0xF66B_0000, 32);
            let duplicate = keys[0];
            keys.push(duplicate);
            let set = build(&keys);
            let unique = sorted(&keys);
            assert_eq!(set.count(), unique.len() as u64);
            assert_eq!(set.root(), oracle_root(keys).0);
        }

        #[test]
        fn empty_and_single_leaf_roots_are_stable() {
            let empty = PatriciaCausalSet::empty();
            assert_eq!(empty.count(), 0);
            assert!(empty.is_empty());
            assert_eq!(empty.root(), EMPTY_HASH);

            let key = [0xAB_u8; 32];
            let single = empty.insert(key);
            assert_eq!(single.count(), 1);
            assert!(!single.is_empty());
            assert_eq!(single.root(), hash_parts(&[CAUSAL_LEAF_DST, &key]));

            assert!(empty.union(&empty).is_empty());
            let merged = empty.union(&single);
            assert!(Arc::ptr_eq(root_ptr(&merged), root_ptr(&single)));
        }
    }
}
