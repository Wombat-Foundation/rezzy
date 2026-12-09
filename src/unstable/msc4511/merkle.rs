//! MSC4511 Merkleized event-metadata primitives.

use alloc::{format, string::String, vec::Vec};
use core::fmt;

use crate::json::Value;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

#[cfg(test)]
#[path = "../../../support/merkle_keys.rs"]
mod merkle_keys;

/// BLAKE3 digest size (32 bytes) used by MSC4511.
pub const HASH_SIZE: usize = 32;

const LEAF_DST: &[u8] = b"msc4511:leaf:blake3:v1";
const NODE_DST: &[u8] = b"msc4511:node:blake3:v1";
const ROOT_DST: &[u8] = b"msc4511:root:blake3:v1";
const STRUCT_DST: &[u8] = b"msc4511:struct:blake3:v1";
const PREV_DAG_DST: &[u8] = b"msc4511:pdag:blake3:v1";
const STATE_DAG_DST: &[u8] = b"msc4511:sdag:blake3:v1";
const CAUSAL_DST: &[u8] = b"msc4511:causal:blake3:v1";
const BODY_DST: &[u8] = b"msc4511:body:blake3:v1";

/// A 32-byte BLAKE3 digest.
pub type Hash = [u8; HASH_SIZE];

/// A Merkle root that nobody has signed.
///
/// Some root-computing functions in this crate return this wrapper
/// ([`header_root`], [`causal::CausalSet::unsigned_root`],
/// [`crate::unstable::msc4511::state_merkle::StateMap::unsigned_root`]); others return a bare
/// [`type@Hash`] ([`root`], [`causal::CausalSet::root`],
/// [`crate::unstable::msc4511::state_merkle::StateMap::root`]). The wrapper exists so a caller at a return site that
/// produces `UnsignedRoot` is reminded that the value is only a *proof* of
/// anything when it is either (a) folded into an `event_root` an event's
/// sender actually signed (a true MSC4511C Part C proof), or (b) signed
/// after the fact by whoever computed it, standing behind it as a responder
/// (a Part B attestation -- see `crate::unstable::msc4511::sign_attest` when the
/// `signing-consensus` feature is enabled). Neither case is automatic: this type
/// exists so a caller cannot accidentally hand a bare computed root to code
/// that presents it as authoritative without having gone through one of
/// those two steps.
///
/// A root computed over event IDs from a room that never adopted MSC4511C
/// (any room in existence today) can *never* reach case (a) -- nothing signs
/// a `causal_set`/`state_root` field on those events. It can still reach
/// case (b): sign this value yourself via `crate::unstable::msc4511::sign_attest::sign_attestation`
/// and the result is a real, checkable claim -- just a Part B one, only as
/// trustworthy as that one signer, not a room-participant-committed
/// guarantee.
///
/// Callers who receive a root over federation should prefer
/// [`causal::verify_causal_inclusion`] /
/// [`crate::unstable::msc4511::state_merkle::verify_inclusion`] only after confirming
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
    pub origin_server_ts: i64,
}

/// The causal-set commitment included in the structural event-root subtree.
#[derive(Clone, Copy)]
pub struct CausalSetCommitment {
    /// Root of the event's causal-set Patricia trie.
    pub root: Hash,
    /// Number of keys committed at `root`.
    pub count: u64,
}

/// Typed wrapper for the `prev_events` component hash in [`event_root`].
#[derive(Clone, Copy)]
pub struct PrevEventsHash(pub Hash);

/// Typed wrapper for the `auth_events` component hash in [`event_root`].
#[derive(Clone, Copy)]
pub struct AuthEventsHash(pub Hash);

/// Typed wrapper for the `state_predecessors_hash` component in [`event_root`].
///
/// This hashes `prev_state_events`; in rooms without State DAGs it hashes the
/// empty JSON array, matching the absent `depth_state = 0` sentinel.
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

/// Create-event opening: the four body components plus the header paths that
/// prove `type` and `state_key`. Ordinary bundles carry only the opaque
/// `body_root`.
#[derive(Debug, Clone)]
pub struct CreateHeaderProof {
    pub event_type: Vec<ProofStep>,
    pub state_key: Vec<ProofStep>,
    pub auth_events_hash: Hash,
    pub event_header_root: Hash,
    pub content_hash: Hash,
    pub other_signed_fields_hash: Hash,
}

/// Compact event material for checking the structural event-root commitment.
/// Parent IDs are raw event roots; their canonical JSON event IDs are rebuilt
/// locally before hashing the predecessor arrays.
#[derive(Clone)]
pub struct StructuralBundle {
    pub depth: u64,
    /// Zero when State DAGs are not enabled and the JSON field is omitted.
    pub depth_state: u64,
    pub prev_events: Vec<Hash>,
    /// Empty when State DAGs are not enabled.
    pub prev_state_events: Vec<Hash>,
    pub causal_set: CausalSetCommitment,
    /// Opaque commitment to the authorization, header, content, and other
    /// signed fields. Ordinary backfill entries carry only this 32-byte root.
    pub body_root: Hash,
    /// Present only for the empty-parent base case.
    pub create_header_proof: Option<CreateHeaderProof>,
}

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
/// `sender_domain`, `type`, `state_key`, `redacts`, and `origin_server_ts`.
/// `depth` and `depth_state` are committed in the structural event-root
/// subtree, not in this header tree. Missing optional fields are encoded as
/// `null`.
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

/// Inputs to [`event_root`].
///
/// `depth_state` is `0` when the room version has no State DAG and the field
/// is omitted from the event; valid State-DAG values are `1..=2^53 - 1`, so
/// the sentinel cannot alias a real state depth.
pub struct EventRootParts {
    pub depth: u64,
    pub depth_state: u64,
    pub prev_events_hash: PrevEventsHash,
    pub auth_events_hash: AuthEventsHash,
    pub state_predecessors_hash: StatePredecessorsHash,
    pub causal_set: CausalSetCommitment,
    pub event_header_root: EventHeaderRoot,
    pub content_hash: ContentHash,
    pub other_signed_fields_hash: OtherSignedFieldsHash,
}

/// Inputs to [`event_root_from_body_root`].
///
/// This carries the structural subtree plus an already-computed opaque body
/// root, so a backfill bundle does not need to retain the four body components.
pub struct EventRootFromBodyParts {
    pub depth: u64,
    pub depth_state: u64,
    pub prev_events_hash: PrevEventsHash,
    pub state_predecessors_hash: StatePredecessorsHash,
    pub causal_set: CausalSetCommitment,
    pub body_root: Hash,
}

/// Computes the split MSC4511 event root. `depth`, `depth_state`, and the
/// causal-set root/count are committed in the structural subtree exactly once;
/// the reduced header root, authorization events, content, and remaining
/// signed fields are committed in the body subtree. Pass `depth_state = 0`
/// when the room version has no State DAG and omits the `depth_state` field;
/// an explicit field in such a room is invalid and must be rejected by the
/// event validator.
#[must_use]
pub fn event_root(parts: &EventRootParts) -> Hash {
    event_root_from_body_root(&EventRootFromBodyParts {
        depth: parts.depth,
        depth_state: parts.depth_state,
        prev_events_hash: parts.prev_events_hash,
        state_predecessors_hash: parts.state_predecessors_hash,
        causal_set: parts.causal_set,
        body_root: body_root(
            parts.auth_events_hash.0,
            parts.event_header_root.0,
            parts.content_hash.0,
            parts.other_signed_fields_hash.0,
        ),
    })
}

/// Combines the structural subtree with an opaque body root.
#[must_use]
pub fn event_root_from_body_root(parts: &EventRootFromBodyParts) -> Hash {
    let depth = parts.depth.to_be_bytes();
    let depth_state = parts.depth_state.to_be_bytes();
    let count = parts.causal_set.count.to_be_bytes();
    let prev_dag = hash_parts(&[PREV_DAG_DST, &depth, &parts.prev_events_hash.0]);
    let state_dag = hash_parts(&[
        STATE_DAG_DST,
        &depth_state,
        &parts.state_predecessors_hash.0,
    ]);
    let causal = hash_parts(&[CAUSAL_DST, &parts.causal_set.root, &count]);
    let struct_root = hash_parts(&[STRUCT_DST, &prev_dag, &state_dag, &causal]);
    hash_parts(&[ROOT_DST, &struct_root, &parts.body_root])
}

/// Computes the body subtree from its four committed components.
#[must_use]
pub fn body_root(
    auth_events_hash: Hash,
    event_header_root: Hash,
    content_hash: Hash,
    other_signed_fields_hash: Hash,
) -> Hash {
    hash_parts(&[
        BODY_DST,
        &auth_events_hash,
        &event_header_root,
        &content_hash,
        &other_signed_fields_hash,
    ])
}

/// Derives "$" || unpadded base64url(`event_root`).
#[must_use]
pub fn event_id(event_root: Hash) -> String {
    format!(
        "${}",
        crate::event::base64_utils::encode(&URL_SAFE_NO_PAD, &event_root)
    )
}

/// Hashes an event-ID array while accepting its members as raw 32-byte event
/// roots. The input order is preserved exactly.
///
/// This is useful for compact structural bundles: the wire format can carry
/// raw IDs, while the commitment remains the canonical JSON array of `$` plus
/// unpadded base64url event IDs.
///
/// # Errors
///
/// Returns [`MerkleError`] if `field_name` is invalid or the array cannot be
/// encoded as Matrix Canonical JSON.
pub fn event_id_list_hash(field_name: &str, ids: &[Hash]) -> Result<Hash, MerkleError> {
    let value = Value::Array(ids.iter().copied().map(event_id).map(Value::from).collect());
    component_hash(field_name, &value)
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

/// Recomputes a structural bundle's event root and compares its raw hash.
///
/// For a room without State DAGs, `depth_state` and `prev_state_events` must
/// both be absent-value representations (`0` and an empty list); the empty
/// list is hashed under `prev_state_events`. For a State-DAG room, non-create
/// bundles must include state predecessors. An empty `prev_events` list is
/// accepted only with proofs that the header says `m.room.create` and the
/// empty state key, and with the corresponding depth base values.
///
/// This authenticates the bundle fields against the event root. Callers must
/// still check the depth recurrences against authenticated parent bundles.
///
/// # Errors
///
/// Returns [`MerkleError`] if a predecessor list cannot be encoded as Matrix
/// Canonical JSON. A structurally invalid bundle or mismatching event root
/// returns `Ok(false)`.
pub fn verify_structural_bundle(
    bundle: &StructuralBundle,
    expected_event_root: Hash,
    state_dag: bool,
) -> Result<bool, MerkleError> {
    if bundle.depth == 0 || bundle.depth > crate::basespec::event_types::MAX_SAFE_JSON_INTEGER {
        return Ok(false);
    }

    let is_create = bundle.prev_events.is_empty();
    if is_create {
        let Some(proof) = &bundle.create_header_proof else {
            return Ok(false);
        };
        let expected_state_depth = u64::from(state_dag);
        if bundle.depth != 1
            || bundle.depth_state != expected_state_depth
            || !bundle.prev_state_events.is_empty()
            || bundle.causal_set.root != causal::EMPTY_HASH
            || bundle.causal_set.count != 0
            // In the fixed seven-leaf header tree, `type` is leaf 6 and
            // `state_key` is leaf 5: under the largest-power-of-two split
            // their sibling sides are exactly [L, L] and [L, R, L].
            || !path_sides_are(&proof.event_type, &[Side::Left, Side::Left])
            || !path_sides_are(&proof.state_key, &[Side::Left, Side::Right, Side::Left])
            || !verify_create_header_proof(proof)?
        {
            return Ok(false);
        }
        if body_root(
            proof.auth_events_hash,
            proof.event_header_root,
            proof.content_hash,
            proof.other_signed_fields_hash,
        ) != bundle.body_root
        {
            return Ok(false);
        }
    } else {
        if bundle.create_header_proof.is_some() {
            return Ok(false);
        }
        // Every parent has depth >= 1, so a non-create event has depth >= 2.
        if bundle.depth < 2 {
            return Ok(false);
        }
        if state_dag {
            if bundle.prev_state_events.is_empty()
                || bundle.depth_state < 2
                || bundle.depth_state > crate::basespec::event_types::MAX_SAFE_JSON_INTEGER
            {
                return Ok(false);
            }
        } else if bundle.depth_state != 0 || !bundle.prev_state_events.is_empty() {
            return Ok(false);
        }
    }

    if bundle.depth.saturating_sub(1) > bundle.causal_set.count
        || (state_dag && bundle.depth_state.saturating_sub(1) > bundle.causal_set.count)
    {
        return Ok(false);
    }

    let prev_events_hash = event_id_list_hash("prev_events", &bundle.prev_events)?;
    let state_predecessors_hash =
        event_id_list_hash("prev_state_events", &bundle.prev_state_events)?;
    let root = event_root_from_body_root(&EventRootFromBodyParts {
        depth: bundle.depth,
        depth_state: bundle.depth_state,
        prev_events_hash: PrevEventsHash(prev_events_hash),
        state_predecessors_hash: StatePredecessorsHash(state_predecessors_hash),
        causal_set: bundle.causal_set,
        body_root: bundle.body_root,
    });
    Ok(root == expected_event_root)
}

fn path_sides_are(path: &[ProofStep], sides: &[Side]) -> bool {
    path.len() == sides.len()
        && path
            .iter()
            .zip(sides)
            .all(|(step, side)| step.side == *side)
}

fn verify_create_header_proof(proof: &CreateHeaderProof) -> Result<bool, MerkleError> {
    let type_leaf = component_hash("type", &Value::from("m.room.create"))?;
    let state_key_leaf = component_hash("state_key", &Value::from(""))?;
    Ok(
        verify_leaf_path(type_leaf, &proof.event_type, proof.event_header_root)
            && verify_leaf_path(state_key_leaf, &proof.state_key, proof.event_header_root),
    )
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

/// Persistent, path-compressed causal trie for MSC4511 causal sets.
///
/// This is the logical model from `docs/msc4511_compressed_trie.md`: a
/// canonical `Empty`/`Leaf`/`Branch` tree in immutable `Arc` form. A
/// branch commits its absolute `[0, d)` prefix, both child hashes and both
/// child counts, so non-inclusion can stop at a diverged branch.
pub mod causal {
    use super::{hash_parts, Hash, UnsignedRoot};
    use alloc::{
        boxed::Box,
        collections::{BTreeMap, BTreeSet},
        sync::Arc,
        vec::Vec,
    };
    use core::fmt;

    /// The number of key bits in the causal keyspace.
    pub const CAUSAL_DEPTH: usize = 256;

    /// Maximum number of keys accepted in one causal multiproof.
    pub const MAX_MULTIPROOF_QUERIES: usize = 1024;

    /// Whether a queried key is claimed to be in the committed set.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum CausalQueryKind {
        Inclusion,
        NonInclusion,
    }

    impl CausalQueryKind {
        const fn to_byte(self) -> u8 {
            match self {
                Self::Inclusion => 0,
                Self::NonInclusion => 1,
            }
        }
    }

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
    /// There is no `Empty` variant: an empty set is `CausalSet {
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

    /// One root-first branch step in a causal single-key proof.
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

    /// The terminal of a causal single-key proof.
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

    /// A causal single-key proof: root-first steps plus one terminal.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CausalProof {
        pub steps: Vec<ProofStep>,
        pub terminal: ProofTerminal,
    }

    impl CausalProof {
        /// Encodes this proof as a one-query [`CausalMultiproof`].
        ///
        /// The `q = 1` multiproof is an exact bijection with a canonical
        /// single-key proof: every step becomes an `InternalBranch` with the
        /// sibling as an opaque `Witness`, and the terminal becomes the
        /// matching multiproof terminal. Reusing the multiproof codec keeps
        /// one wire format, parser, and rejection suite across implementations.
        ///
        /// Runs in `O(steps)` to build the spine, then the multiproof codec's
        /// `O(nodes + V log q)` validation.
        ///
        /// # Errors
        ///
        /// Returns [`MultiproofError`] when the proof is structurally invalid
        /// or the query kind disagrees with the terminal.
        pub fn encode(
            &self,
            key: &Hash,
            kind: CausalQueryKind,
        ) -> Result<Vec<u8>, MultiproofError> {
            if self.steps.len() > CAUSAL_DEPTH {
                return Err(MultiproofError::TooLarge);
            }
            let mut node = match self.terminal {
                ProofTerminal::Empty => MultiproofNode::Empty,
                ProofTerminal::Leaf { key: leaf_key } => {
                    if kind != CausalQueryKind::Inclusion {
                        return Err(MultiproofError::ClaimMismatch);
                    }
                    if leaf_key != *key {
                        return Err(MultiproofError::PrefixMismatch);
                    }
                    MultiproofNode::Leaf { key: leaf_key }
                }
                ProofTerminal::ForeignLeaf { key: leaf_key } => {
                    if kind != CausalQueryKind::NonInclusion {
                        return Err(MultiproofError::ClaimMismatch);
                    }
                    if leaf_key == *key {
                        return Err(MultiproofError::PrefixMismatch);
                    }
                    MultiproofNode::Leaf { key: leaf_key }
                }
                ProofTerminal::DivergedBranch {
                    depth,
                    prefix,
                    left_hash,
                    left_count,
                    right_hash,
                    right_count,
                } => MultiproofNode::DivergedBranch {
                    depth,
                    prefix,
                    left_hash,
                    left_count,
                    right_hash,
                    right_count,
                },
            };
            for step in self.steps.iter().rev() {
                let witness = MultiproofNode::Witness {
                    hash: step.sibling_hash,
                    count: step.sibling_count,
                };
                node = if key_bit(key, usize::from(step.depth)) == 0 {
                    MultiproofNode::InternalBranch {
                        depth: step.depth,
                        left: Box::new(node),
                        right: Box::new(witness),
                    }
                } else {
                    MultiproofNode::InternalBranch {
                        depth: step.depth,
                        left: Box::new(witness),
                        right: Box::new(node),
                    }
                };
            }
            CausalMultiproof {
                queries: alloc::vec![MultiproofQuery { key: *key, kind }],
                root: node,
            }
            .encode()
        }

        /// Decodes a one-query [`CausalMultiproof`] into a single-key proof.
        ///
        /// The encoded query must name `expected_key` and `expected_kind`.
        /// A different key is [`MultiproofError::QueryMismatch`]; the right key
        /// with the wrong claim is [`MultiproofError::ClaimMismatch`].
        ///
        /// # Errors
        ///
        /// Returns any [`MultiproofError`] from
        /// [`CausalMultiproof::decode`], or a query/claim mismatch when the
        /// decoded proof is not for the caller's expected query.
        pub fn decode(
            bytes: &[u8],
            expected_key: &Hash,
            expected_kind: CausalQueryKind,
        ) -> Result<Self, MultiproofError> {
            if bytes.len() < 2 {
                return Err(MultiproofError::Truncated);
            }
            let query_count = u16::from_be_bytes([bytes[0], bytes[1]]);
            match query_count {
                0 => return Err(MultiproofError::NoQueries),
                1 => {}
                count if usize::from(count) > MAX_MULTIPROOF_QUERIES => {
                    return Err(MultiproofError::TooManyQueries);
                }
                _ => return Err(MultiproofError::QueryMismatch),
            }
            let proof = CausalMultiproof::decode(bytes)?;
            let [query] = proof.queries.as_slice() else {
                return Err(MultiproofError::QueryMismatch);
            };
            if query.key != *expected_key {
                return Err(MultiproofError::QueryMismatch);
            }
            if query.kind != expected_kind {
                return Err(MultiproofError::ClaimMismatch);
            }

            let mut steps = Vec::new();
            let mut node = &proof.root;
            let terminal = loop {
                match node {
                    MultiproofNode::Empty => break ProofTerminal::Empty,
                    MultiproofNode::Leaf { key } => {
                        break if *key == *expected_key {
                            ProofTerminal::Leaf { key: *key }
                        } else {
                            ProofTerminal::ForeignLeaf { key: *key }
                        };
                    }
                    MultiproofNode::DivergedBranch {
                        depth,
                        prefix,
                        left_hash,
                        left_count,
                        right_hash,
                        right_count,
                    } => {
                        break ProofTerminal::DivergedBranch {
                            depth: *depth,
                            prefix: *prefix,
                            left_hash: *left_hash,
                            left_count: *left_count,
                            right_hash: *right_hash,
                            right_count: *right_count,
                        };
                    }
                    MultiproofNode::Witness { .. } => {
                        return Err(MultiproofError::NonMinimal);
                    }
                    MultiproofNode::InternalBranch { depth, left, right } => {
                        let depth_usize = usize::from(*depth);
                        let (next, sibling) = if key_bit(expected_key, depth_usize) == 0 {
                            (left.as_ref(), right.as_ref())
                        } else {
                            (right.as_ref(), left.as_ref())
                        };
                        let MultiproofNode::Witness { hash, count } = sibling else {
                            return Err(MultiproofError::NonMinimal);
                        };
                        steps.push(ProofStep {
                            depth: *depth,
                            sibling_hash: *hash,
                            sibling_count: *count,
                        });
                        node = next;
                    }
                }
            };
            Ok(Self { steps, terminal })
        }
    }

    /// Why a causal single-key proof was structurally rejected.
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
        ParentMismatch,
    }

    impl fmt::Display for ProofError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let message = match self {
                Self::EmptyWithSteps => "empty proof has steps",
                Self::NonIncreasingDepth => "proof depths are not increasing",
                Self::ZeroSiblingCount => "proof sibling has zero count",
                Self::CountOverflow => "proof count overflow",
                Self::InvalidDivergence => "invalid divergence terminal",
                Self::UnmaskedPrefix => "divergence prefix is not masked",
                Self::PrefixMismatch => "proof terminal key or prefix mismatch",
                Self::ClaimMismatch => "proof claim mismatch",
                Self::ParentMismatch => "proof does not match the parent root or count",
            };
            f.write_str(message)
        }
    }

    impl core::error::Error for ProofError {}

    /// A persistent causal set backed by the Patricia trie.
    #[derive(Clone, Default)]
    pub struct CausalSet {
        root: Option<NodePtr>,
    }

    /// Returns the canonical root of the empty causal set.
    #[must_use]
    pub const fn empty_root() -> Hash {
        EMPTY_HASH
    }

    impl CausalSet {
        /// Creates the empty set without allocating.
        ///
        /// Runs in `O(1)` time and space.
        #[must_use]
        pub const fn empty() -> Self {
            Self { root: None }
        }

        /// Returns the committed root hash.
        ///
        /// Runs in `O(1)` time without hashing or allocating.
        #[must_use]
        pub fn root(&self) -> Hash {
            self.root.as_ref().map_or(EMPTY_HASH, |node| node.hash())
        }

        /// Returns the root with its unsigned provenance made explicit.
        #[must_use]
        pub fn unsigned_root(&self) -> UnsignedRoot {
            UnsignedRoot(self.root())
        }

        /// Returns the committed key count.
        ///
        /// Runs in `O(1)` time.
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
        ///
        /// Runs in `O(depth)` tree steps and performs zero hashes.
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
        ///
        /// Runs in `O(depth)` hashes and new nodes. For uniformly hashed keys
        /// `depth` is about `log2 n`; the format bound is 256.
        #[must_use]
        pub fn insert(&self, key: Hash) -> Self {
            Self {
                root: Some(insert_node(self.root.clone(), key)),
            }
        }

        /// Inserts `key` in place, returning whether the set changed.
        ///
        /// Runs in `O(depth)` hashes and new nodes, like [`Self::insert`].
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
        ///
        /// Small batches cost `O(k · depth)`; bulk batches add an
        /// `O(k log k)` sort before the single merge.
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
        ///
        /// Runs in `O(n log n)` for the sort plus `O(n)` hashes, and stores
        /// exactly `2m - 1` nodes for `m >= 1` distinct keys (`0` when
        /// `m == 0`).
        #[must_use]
        pub fn from_keys<I: IntoIterator<Item = Hash>>(keys: I) -> Self {
            let mut keys: Vec<Hash> = keys.into_iter().collect();
            keys.sort_unstable();
            keys.dedup();
            Self {
                root: build_sorted(&keys),
            }
        }

        /// Returns every committed key in ascending byte order.
        ///
        /// Runs in `O(n)` traversal and allocates one entry per key. A
        /// left-to-right walk of the MSB-first Patricia trie already emits
        /// keys in ascending byte order.
        #[must_use]
        pub fn keys(&self) -> Vec<Hash> {
            let mut keys = Vec::with_capacity(usize::try_from(self.count()).unwrap_or(0));
            if let Some(root) = self.root.as_deref() {
                collect_keys(root, &mut keys);
            }
            keys
        }

        /// Builds the causal single-key proof for `key`.
        ///
        /// Steps are collected root-first, so their depths strictly increase
        /// and verification folds them from the terminal upward.
        ///
        /// Runs in `O(depth)` tree steps and emits at most `depth` steps. All
        /// hashes are read from cached node commitments, so `prove` performs
        /// zero hashes.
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
        ///
        /// Runs in `O(|A Δ B| · depth)` worst case, where `A Δ B` is the
        /// symmetric difference of the key sets. A union where one side is a
        /// subset stops as soon as it reaches an equal subtree.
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
        ///
        /// Cost is about `k` times the nodes in which the `k` inputs differ.
        /// Deduplication keeps a shared base from being revisited, so the
        /// common shared-parent case approaches `O(depth)`.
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
        ///
        /// The common one-parent event costs `O(depth)`; other shapes pay one
        /// [`Self::from_keys`] plus one [`Self::union_all`].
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

    /// One key claim in a causal multiproof.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MultiproofQuery {
        pub key: Hash,
        pub kind: CausalQueryKind,
    }

    /// One node of the pruned causal multiproof tree, in wire preorder.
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

    /// A causal multiproof: sorted queries plus the pruned proof tree.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CausalMultiproof {
        pub queries: Vec<MultiproofQuery>,
        pub root: MultiproofNode,
    }

    /// Why a causal multiproof was rejected.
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

    impl fmt::Display for MultiproofError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let message = match self {
                Self::NoQueries => "multiproof has no queries",
                Self::TooManyQueries => "multiproof has too many queries",
                Self::DuplicateQuery => "multiproof has duplicate queries",
                Self::UnsortedQueries => "multiproof queries are not sorted",
                Self::InvalidTag => "multiproof has an invalid tag",
                Self::Truncated => "multiproof is truncated",
                Self::TrailingBytes => "multiproof has trailing bytes",
                Self::NodeCountMismatch => "multiproof node count mismatch",
                Self::NestedEmpty => "multiproof has a nested empty node",
                Self::InvalidDepth => "multiproof has an invalid depth",
                Self::UnmaskedPrefix => "multiproof prefix is not masked",
                Self::ZeroCount => "multiproof has a zero count",
                Self::CountOverflow => "multiproof count overflow",
                Self::InvalidDivergence => "multiproof has an invalid divergence",
                Self::NonMinimal => "multiproof is not minimal",
                Self::ClaimMismatch => "multiproof claim mismatch",
                Self::PrefixMismatch => "multiproof prefix mismatch",
                Self::QueryMismatch => "multiproof query mismatch",
                Self::TooLarge => "multiproof is too large",
            };
            f.write_str(message)
        }
    }

    impl core::error::Error for MultiproofError {}

    impl CausalSet {
        /// Builds the causal multiproof for `queries`.
        ///
        /// The tree is a direct top-down walk over the trie and the sorted
        /// query slice. It is not derived from query LCAs alone: Patricia
        /// branches need not be LCAs, and several queries may share one
        /// terminal.
        ///
        /// Runs in `O(q log q + V log q)`, where `q` is the query count and
        /// `V` is the number of visited internal branches (`V <= 256q`).
        ///
        /// # Errors
        ///
        /// Returns [`MultiproofError`] for an empty, oversized, duplicate, or
        /// self-contradictory query set.
        pub fn multiproof(
            &self,
            queries: &[MultiproofQuery],
        ) -> Result<CausalMultiproof, MultiproofError> {
            let max = MAX_MULTIPROOF_QUERIES;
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
            Ok(CausalMultiproof {
                queries: sorted,
                root,
            })
        }

        /// Builds a multiproof for keys, determining inclusion claims during
        /// the trie walk.
        ///
        /// Runs in `O(q log q + V log q)`, like [`Self::multiproof`].
        ///
        /// # Errors
        ///
        /// Returns [`MultiproofError`] for an empty, oversized, or duplicate
        /// key list.
        pub fn multiproof_for_keys(
            &self,
            keys: &[Hash],
        ) -> Result<CausalMultiproof, MultiproofError> {
            let max = MAX_MULTIPROOF_QUERIES;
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
            Ok(CausalMultiproof { queries, root })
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

    /// Verifies a causal multiproof against `root` and `count`.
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
    /// Runs in `O(nodes + V log q)` for `q` queries, `V` visited internal
    /// branches, and `nodes` in the proof tree, including at most `257q`
    /// BLAKE3 hashes.
    ///
    /// # Errors
    ///
    /// Returns [`MultiproofError`] when the query list or proof tree violates
    /// the proof shape, claim, depth, prefix, or count rules.
    pub(crate) fn verify_multiproof(
        proof: &CausalMultiproof,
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
    /// Runs in `O(q log q + nodes + V log q)` for `q` queries, `V` visited
    /// internal branches, and `nodes` in the proof tree, including at most
    /// `257q` BLAKE3 hashes. A well-formed proof that reconstructs a different
    /// root or count returns `Ok(false)`; structural and claim violations
    /// return `Err`.
    ///
    /// # Errors
    ///
    /// Returns [`MultiproofError::QueryMismatch`] when the proof carries a
    /// different query set, plus every structural, claim, depth, prefix, or
    /// count error from multiproof verification.
    pub fn verify_multiproof_queries(
        proof: &CausalMultiproof,
        expected: &[MultiproofQuery],
        root: Hash,
        count: u64,
    ) -> Result<bool, MultiproofError> {
        if expected.len() > MAX_MULTIPROOF_QUERIES {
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
    /// Runs in `O(q log q + nodes + V log q)` for `q` keys, `V` visited
    /// internal branches, and `nodes` in the proof tree, including at most
    /// `257q` BLAKE3 hashes. A well-formed proof that reconstructs a different
    /// root or count returns `Ok(false)`; structural and claim violations
    /// return `Err`.
    ///
    /// # Errors
    ///
    /// Returns [`MultiproofError::QueryMismatch`] when the key list differs,
    /// plus every structural, claim, depth, prefix, or count error from
    /// multiproof verification.
    pub fn verify_multiproof_for_keys(
        proof: &CausalMultiproof,
        keys: &[Hash],
        root: Hash,
        count: u64,
    ) -> Result<bool, MultiproofError> {
        if keys.len() > MAX_MULTIPROOF_QUERIES {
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
        if queries.len() > MAX_MULTIPROOF_QUERIES {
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

    fn count_multiproof_shape(
        node: &MultiproofNode,
        counts: &mut MultiproofCounts,
        query_count: usize,
        parent_depth: Option<u8>,
        remaining_internals: &mut usize,
    ) -> Result<(), MultiproofError> {
        match node {
            MultiproofNode::Leaf { .. } => {
                counts.terminals = counts.terminals.saturating_add(1);
                if counts.terminals > query_count {
                    return Err(MultiproofError::TooLarge);
                }
            }
            MultiproofNode::DivergedBranch { depth, .. } => {
                let depth = usize::from(*depth);
                if depth == 0 || depth >= CAUSAL_DEPTH {
                    return Err(MultiproofError::InvalidDepth);
                }
                if parent_depth.is_some_and(|parent| depth <= usize::from(parent).saturating_add(1))
                {
                    return Err(MultiproofError::InvalidDivergence);
                }
                counts.terminals = counts.terminals.saturating_add(1);
                if counts.terminals > query_count {
                    return Err(MultiproofError::TooLarge);
                }
            }
            MultiproofNode::InternalBranch { depth, left, right } => {
                if usize::from(*depth) >= CAUSAL_DEPTH {
                    return Err(MultiproofError::InvalidDepth);
                }
                if parent_depth.is_some_and(|parent| *depth <= parent) {
                    return Err(MultiproofError::InvalidDepth);
                }
                if *remaining_internals == 0 {
                    return Err(MultiproofError::TooLarge);
                }
                *remaining_internals = remaining_internals.saturating_sub(1);
                counts.internals = counts.internals.saturating_add(1);
                count_multiproof_shape(
                    left,
                    counts,
                    query_count,
                    Some(*depth),
                    remaining_internals,
                )?;
                count_multiproof_shape(
                    right,
                    counts,
                    query_count,
                    Some(*depth),
                    remaining_internals,
                )?;
            }
            MultiproofNode::Empty | MultiproofNode::Witness { .. } => {}
        }
        Ok(())
    }

    fn check_multiproof_shape(
        node: &MultiproofNode,
        query_count: usize,
    ) -> Result<(), MultiproofError> {
        let mut counts = MultiproofCounts::default();
        let max_internals = MAX_MULTIPROOF_INTERNALS_PER_QUERY.saturating_mul(query_count);
        let mut remaining_internals = max_internals;
        count_multiproof_shape(
            node,
            &mut counts,
            query_count,
            None,
            &mut remaining_internals,
        )?;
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

    impl CausalMultiproof {
        /// Encodes the proof in the wire format.
        ///
        /// Runs in `O(nodes + V log q)` validation plus the encoded body size,
        /// where `q` is the query count and `V` is the number of visited
        /// internal branches. Encoding performs zero hashes.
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

        /// Decodes the wire format, enforcing the full structural shape.
        ///
        /// Runs in `O(bytes + nodes + V log q)` validation for `q` queries and
        /// `V` visited internal branches, and performs zero hashes.
        ///
        /// # Errors
        ///
        /// Returns [`MultiproofError`] for malformed headers, tags, lengths,
        /// depths, prefixes, counts, node counts, or trailing bytes, and for
        /// a tree that fails the same query-routing, minimality, divergence,
        /// and claim checks that [`Self::encode`] enforces.
        pub fn decode(bytes: &[u8]) -> Result<Self, MultiproofError> {
            let mut reader = ByteReader::new(bytes);
            let query_count = usize::from(reader.read_u16()?);
            let max_queries = MAX_MULTIPROOF_QUERIES;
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

    /// The authenticated commitment of one predecessor set.
    ///
    /// `id` is present for every predecessor. `root` and `count` may be omitted
    /// for a covered predecessor; maximal predecessors require both.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct UnionPredecessor {
        pub id: Hash,
        /// Authenticated root, required only for a maximal predecessor.
        pub root: Option<Hash>,
        /// Authenticated count, required only for a maximal predecessor.
        pub count: Option<u64>,
    }

    /// Inclusion proof that a covered predecessor is in a maximal set.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UnionCover {
        pub covered: Hash,
        pub against: Hash,
        pub proof: CausalProof,
    }

    /// One non-inclusion proof applied as an insertion in a union chain.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UnionInsert {
        pub key: Hash,
        pub proof: CausalProof,
    }

    /// One maximal predecessor's insertion chain.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UnionChain {
        pub predecessor: Hash,
        pub inserts: Vec<UnionInsert>,
    }

    /// Inclusion multiproof for inserted keys that are not maximal.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UnionMemberBatch {
        pub against: Hash,
        pub proof: CausalMultiproof,
    }

    /// A self-authenticating witness for a multi-parent causal-set union.
    ///
    /// The witness proves `root(E) = root(K)` for
    /// `K = ⋃ (C(P) ∪ {P})` without a joint partial-trie merge. Each maximal
    /// predecessor has one insertion chain; covered predecessors and inserted
    /// keys are proved against maximal roots. This API is experimental and
    /// non-normative; its witness design remains subject to bandwidth review.
    /// The form is not canonical: any valid witness yields the same root.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UnionWitness {
        pub predecessors: Vec<UnionPredecessor>,
        pub covers: Vec<UnionCover>,
        pub chains: Vec<UnionChain>,
        pub members: Vec<UnionMemberBatch>,
    }

    type UnionCommitments = BTreeMap<Hash, UnionPredecessor>;

    /// Maximum insertion steps accepted before a union witness falls back.
    pub const MAX_UNION_WITNESS_STEPS: usize = 4096;

    /// Why a union transition witness was rejected or cannot be verified.
    ///
    /// [`Self::TooLarge`] means the caller must fetch and recompute instead of
    /// rejecting the event; every other variant is a structural failure.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum UnionWitnessError {
        NoPredecessors,
        DuplicatePredecessor,
        UnknownPredecessor,
        MissingPredecessor,
        PredecessorMismatch,
        SelfContainedPredecessor,
        NoMaximalPredecessor,
        DuplicateCover,
        CoverClaimMismatch,
        CoverAgainstNotMaximal,
        UncoverablePredecessor,
        MissingChain,
        DuplicateChain,
        ChainNotMaximal,
        ChainStepCount,
        ChainNonInclusion,
        ChainRootMismatch,
        ChainMissingPredecessor,
        MissingMemberProof,
        MemberClaimMismatch,
        MemberNotInserted,
        MemberAgainstNotMaximal,
        DuplicateMemberProof,
        TooLarge,
        InconsistentBuild,
    }

    impl fmt::Display for UnionWitnessError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let message = match self {
                Self::NoPredecessors => "union witness has no predecessors",
                Self::DuplicatePredecessor => "duplicate predecessor in union witness",
                Self::UnknownPredecessor => "union witness names an unknown predecessor",
                Self::MissingPredecessor => "union witness omits a predecessor",
                Self::PredecessorMismatch => "union witness predecessor commitment mismatch",
                Self::SelfContainedPredecessor => "predecessor contains its own event ID",
                Self::NoMaximalPredecessor => "union witness has no maximal predecessor",
                Self::DuplicateCover => "duplicate cover proof in union witness",
                Self::CoverClaimMismatch => "cover proof does not prove inclusion",
                Self::CoverAgainstNotMaximal => "cover proof targets a non-maximal predecessor",
                Self::UncoverablePredecessor => "covered predecessor has no maximal container",
                Self::MissingChain => "maximal predecessor is missing its chain",
                Self::DuplicateChain => "duplicate chain in union witness",
                Self::ChainNotMaximal => "chain targets a non-maximal predecessor",
                Self::ChainStepCount => "chain step count does not match the count delta",
                Self::ChainNonInclusion => "chain step is not a valid non-inclusion proof",
                Self::ChainRootMismatch => "chain does not end at the claimed root and count",
                Self::ChainMissingPredecessor => "chain does not insert its predecessor ID",
                Self::MissingMemberProof => "inserted key has no member proof",
                Self::MemberClaimMismatch => "member proof is not an inclusion multiproof",
                Self::MemberNotInserted => "member proof covers a key no chain inserted",
                Self::MemberAgainstNotMaximal => "member proof targets a non-maximal predecessor",
                Self::DuplicateMemberProof => "duplicate or unexpected member proof key",
                Self::TooLarge => "union witness exceeds the verification bound",
                Self::InconsistentBuild => "predecessor sets cannot form a union witness",
            };
            f.write_str(message)
        }
    }

    impl core::error::Error for UnionWitnessError {}

    /// Builds a union transition witness from predecessor IDs and causal sets.
    ///
    /// Duplicate predecessor IDs are collapsed, covered predecessors are
    /// proved against a maximal predecessor, and each maximal predecessor gets
    /// one chain of non-inclusion proofs ending at the same union root.
    ///
    /// Builder only: runs in `O(k² · depth + m · n · depth)`, where `k` is
    /// the number of predecessors (bounded by the room-version edge limits),
    /// `n` the distinct union keys, and `m` the number of maximal predecessors.
    /// The `m · n · depth` chain scans dominate for large causal sets.
    ///
    /// # Errors
    ///
    /// Returns [`UnionWitnessError`] when the inputs are empty, a predecessor
    /// contains its own ID, or a key cannot be attributed to a maximal set.
    pub fn build_union_witness(
        predecessors: &[(Hash, CausalSet)],
    ) -> Result<UnionWitness, UnionWitnessError> {
        let ordered = prepare_union_predecessors(predecessors)?;
        if let [(id, set)] = ordered.as_slice() {
            return Ok(single_predecessor_witness(*id, set));
        }
        let ids: Vec<Hash> = ordered.iter().map(|(id, _)| *id).collect();
        let (covered, maximal) = union_coverage(&ordered, &ids)?;
        let parent_sets: Vec<CausalSet> = ordered.iter().map(|(_, set)| set.clone()).collect();
        let target = CausalSet::from_predecessors(&parent_sets, &ids);
        let total_steps = maximal
            .iter()
            .try_fold(0_usize, |total, index| {
                let delta =
                    usize::try_from(target.count().checked_sub(ordered[*index].1.count())?).ok()?;
                total.checked_add(delta)
            })
            .ok_or(UnionWitnessError::TooLarge)?;
        if total_steps > MAX_UNION_WITNESS_STEPS {
            return Err(UnionWitnessError::TooLarge);
        }
        let covers = build_union_covers(&ordered, &ids, &covered, &maximal)?;
        let union_keys = target.keys();
        let (chains, inserted_keys) =
            build_union_chains(&ordered, &ids, &maximal, &union_keys, &target)?;
        let members = build_union_members(&ordered, &ids, &maximal, &inserted_keys)?;
        let maximal_ids: BTreeSet<Hash> = maximal.iter().map(|index| ids[*index]).collect();
        let predecessors = ordered
            .iter()
            .map(|(id, set)| {
                let (root, count) = if maximal_ids.contains(id) {
                    (Some(set.root()), Some(set.count()))
                } else {
                    (None, None)
                };
                UnionPredecessor {
                    id: *id,
                    root,
                    count,
                }
            })
            .collect();
        Ok(UnionWitness {
            predecessors,
            covers,
            chains,
            members,
        })
    }

    /// One predecessor: the union is `set ∪ {id}`, so the witness is a single
    /// non-inclusion step for `id`, with no covers or member proofs.
    /// `prepare_union_predecessors` has already rejected `id ∈ set`.
    fn single_predecessor_witness(id: Hash, set: &CausalSet) -> UnionWitness {
        UnionWitness {
            predecessors: alloc::vec![UnionPredecessor {
                id,
                root: Some(set.root()),
                count: Some(set.count()),
            }],
            covers: Vec::new(),
            chains: alloc::vec![UnionChain {
                predecessor: id,
                inserts: alloc::vec![UnionInsert {
                    key: id,
                    proof: set.prove(&id),
                }],
            }],
            members: Vec::new(),
        }
    }

    fn prepare_union_predecessors(
        predecessors: &[(Hash, CausalSet)],
    ) -> Result<Vec<(Hash, CausalSet)>, UnionWitnessError> {
        if predecessors.is_empty() {
            return Err(UnionWitnessError::NoPredecessors);
        }
        let mut ordered = predecessors.to_vec();
        ordered.sort_by_key(|(id, _)| *id);
        ordered.dedup_by_key(|(id, _)| *id);
        for (id, set) in &ordered {
            if set.contains(id) {
                return Err(UnionWitnessError::SelfContainedPredecessor);
            }
        }
        Ok(ordered)
    }

    fn union_coverage(
        ordered: &[(Hash, CausalSet)],
        ids: &[Hash],
    ) -> Result<(Vec<bool>, Vec<usize>), UnionWitnessError> {
        let mut covered = alloc::vec![false; ordered.len()];
        for (index, id) in ids.iter().enumerate() {
            covered[index] = ordered
                .iter()
                .enumerate()
                .any(|(other, (_, set))| other != index && set.contains(id));
        }
        let maximal: Vec<usize> = (0..ordered.len())
            .filter(|index| !covered[*index])
            .collect();
        if maximal.is_empty() {
            return Err(UnionWitnessError::NoMaximalPredecessor);
        }
        Ok((covered, maximal))
    }

    fn build_union_covers(
        ordered: &[(Hash, CausalSet)],
        ids: &[Hash],
        covered: &[bool],
        maximal: &[usize],
    ) -> Result<Vec<UnionCover>, UnionWitnessError> {
        let mut covers = Vec::new();
        for (index, id) in ids.iter().enumerate() {
            if !covered[index] {
                continue;
            }
            let against = maximal
                .iter()
                .copied()
                .find(|candidate| ordered[*candidate].1.contains(id))
                .ok_or(UnionWitnessError::UncoverablePredecessor)?;
            let proof = ordered[against].1.prove(id);
            if !matches!(proof.terminal, ProofTerminal::Leaf { .. }) {
                return Err(UnionWitnessError::UncoverablePredecessor);
            }
            covers.push(UnionCover {
                covered: *id,
                against: ids[against],
                proof,
            });
        }
        Ok(covers)
    }

    fn build_union_chains(
        ordered: &[(Hash, CausalSet)],
        ids: &[Hash],
        maximal: &[usize],
        union_keys: &[Hash],
        target: &CausalSet,
    ) -> Result<(Vec<UnionChain>, BTreeSet<Hash>), UnionWitnessError> {
        let mut chains = Vec::with_capacity(maximal.len());
        let mut inserted_keys = BTreeSet::new();
        for index in maximal {
            let predecessor = ids[*index];
            let mut running = ordered[*index].1.clone();
            let mut inserts = Vec::new();
            for key in union_keys {
                if running.contains(key) {
                    continue;
                }
                let proof = running.prove(key);
                if matches!(proof.terminal, ProofTerminal::Leaf { .. }) {
                    return Err(UnionWitnessError::InconsistentBuild);
                }
                let (root, count) = apply_insert(key, &proof, running.root(), running.count())
                    .map_err(|_| UnionWitnessError::InconsistentBuild)?;
                running.insert_mut(*key);
                if (root, count) != (running.root(), running.count()) {
                    return Err(UnionWitnessError::InconsistentBuild);
                }
                inserts.push(UnionInsert { key: *key, proof });
                inserted_keys.insert(*key);
            }
            if !inserts.iter().any(|insert| insert.key == predecessor) {
                return Err(UnionWitnessError::InconsistentBuild);
            }
            if (running.root(), running.count()) != (target.root(), target.count()) {
                return Err(UnionWitnessError::InconsistentBuild);
            }
            chains.push(UnionChain {
                predecessor,
                inserts,
            });
        }
        Ok((chains, inserted_keys))
    }

    fn build_union_members(
        ordered: &[(Hash, CausalSet)],
        ids: &[Hash],
        maximal: &[usize],
        inserted_keys: &BTreeSet<Hash>,
    ) -> Result<Vec<UnionMemberBatch>, UnionWitnessError> {
        let maximal_ids: BTreeSet<Hash> = maximal.iter().map(|index| ids[*index]).collect();
        let mut member_groups: BTreeMap<Hash, Vec<Hash>> = BTreeMap::new();
        for key in inserted_keys {
            if maximal_ids.contains(key) {
                continue;
            }
            let against = maximal
                .iter()
                .copied()
                .find(|candidate| ordered[*candidate].1.contains(key))
                .ok_or(UnionWitnessError::UncoverablePredecessor)?;
            member_groups.entry(ids[against]).or_default().push(*key);
        }
        let mut members = Vec::with_capacity(member_groups.len());
        for (against, keys) in member_groups {
            let index = ids
                .binary_search(&against)
                .map_err(|_| UnionWitnessError::InconsistentBuild)?;
            for chunk in keys.chunks(MAX_MULTIPROOF_QUERIES) {
                let proof = ordered[index]
                    .1
                    .multiproof_for_keys(chunk)
                    .map_err(|_| UnionWitnessError::InconsistentBuild)?;
                members.push(UnionMemberBatch { against, proof });
            }
        }
        Ok(members)
    }

    /// Verifies a union transition witness against trusted predecessor roots.
    ///
    /// The caller supplies the complete predecessor ID list. Authenticated
    /// roots and counts are required only for maximal predecessors; covered
    /// predecessors are established by inclusion proofs against those roots.
    /// The witness proves the union root and count without a joint witness
    /// tree. Every predecessor has exactly one role: covered with a proof, or
    /// maximal with a chain.
    ///
    /// # Errors
    ///
    /// Returns [`UnionWitnessError::TooLarge`] when the witness exceeds
    /// [`MAX_UNION_WITNESS_STEPS`]; the caller must fall back to fetching and
    /// recomputing, not reject the event. Other variants are structural
    /// failures.
    pub fn verify_union_witness(
        witness: &UnionWitness,
        trusted_predecessors: &[UnionPredecessor],
        expected_root: Hash,
        expected_count: u64,
    ) -> Result<(), UnionWitnessError> {
        let (commitments, witness_entries) =
            verify_union_predecessors(witness, trusted_predecessors)?;
        verify_union_step_cap(witness)?;
        let covered = verify_union_covers(witness, &commitments)?;
        let maximal = union_maximal_set(&commitments, &covered)?;
        verify_union_commitment_roles(&witness_entries, &maximal, &commitments)?;
        verify_union_cover_targets(witness, &maximal)?;
        let chains = index_union_chains(witness, &maximal)?;
        let inserted = verify_union_chains(&chains, &commitments, expected_root, expected_count)?;
        verify_union_members(witness, &commitments, &maximal, &inserted)?;
        Ok(())
    }

    fn verify_union_predecessors(
        witness: &UnionWitness,
        trusted_predecessors: &[UnionPredecessor],
    ) -> Result<(UnionCommitments, UnionCommitments), UnionWitnessError> {
        if witness.predecessors.is_empty() {
            return Err(UnionWitnessError::NoPredecessors);
        }
        let mut trusted = BTreeMap::new();
        for predecessor in trusted_predecessors {
            if trusted.insert(predecessor.id, *predecessor).is_some() {
                return Err(UnionWitnessError::DuplicatePredecessor);
            }
        }
        let mut commitments = BTreeMap::new();
        for predecessor in &witness.predecessors {
            if commitments.insert(predecessor.id, *predecessor).is_some() {
                return Err(UnionWitnessError::DuplicatePredecessor);
            }
            if !trusted.contains_key(&predecessor.id) {
                return Err(UnionWitnessError::UnknownPredecessor);
            }
            if predecessor.root.is_some() != predecessor.count.is_some() {
                return Err(UnionWitnessError::PredecessorMismatch);
            }
        }
        if commitments.len() != trusted.len() {
            return Err(UnionWitnessError::MissingPredecessor);
        }
        for authenticated in trusted.values() {
            if authenticated.root.is_some() != authenticated.count.is_some() {
                return Err(UnionWitnessError::PredecessorMismatch);
            }
        }
        Ok((trusted, commitments))
    }

    fn verify_union_commitment_roles(
        witness_entries: &BTreeMap<Hash, UnionPredecessor>,
        maximal: &BTreeSet<Hash>,
        trusted: &BTreeMap<Hash, UnionPredecessor>,
    ) -> Result<(), UnionWitnessError> {
        for (id, entry) in witness_entries {
            if maximal.contains(id) {
                let trusted = trusted
                    .get(id)
                    .ok_or(UnionWitnessError::UnknownPredecessor)?;
                if entry.root.is_none()
                    || entry.count.is_none()
                    || entry.root != trusted.root
                    || entry.count != trusted.count
                {
                    return Err(UnionWitnessError::PredecessorMismatch);
                }
            } else if entry.root.is_some() || entry.count.is_some() {
                // Covered predecessors must not carry witness-side roots;
                // trusted roots are allowed and ignored.
                return Err(UnionWitnessError::PredecessorMismatch);
            }
        }
        Ok(())
    }

    fn verify_union_step_cap(witness: &UnionWitness) -> Result<(), UnionWitnessError> {
        let total_steps = witness
            .chains
            .iter()
            .try_fold(0_usize, |total, chain| {
                total.checked_add(chain.inserts.len())
            })
            .ok_or(UnionWitnessError::TooLarge)?;
        if total_steps > MAX_UNION_WITNESS_STEPS {
            return Err(UnionWitnessError::TooLarge);
        }
        if witness.members.len() > total_steps {
            return Err(UnionWitnessError::MemberClaimMismatch);
        }
        let mut total_member_keys = 0_usize;
        let mut member_keys = BTreeSet::new();
        for batch in &witness.members {
            let query_count = batch.proof.queries.len();
            if query_count == 0 || query_count > MAX_MULTIPROOF_QUERIES {
                return Err(UnionWitnessError::MemberClaimMismatch);
            }
            total_member_keys = total_member_keys
                .checked_add(query_count)
                .ok_or(UnionWitnessError::TooLarge)?;
            if total_member_keys > total_steps {
                return Err(UnionWitnessError::MemberClaimMismatch);
            }
            for query in &batch.proof.queries {
                if !member_keys.insert(query.key) {
                    return Err(UnionWitnessError::DuplicateMemberProof);
                }
            }
        }
        Ok(())
    }

    fn verify_union_covers(
        witness: &UnionWitness,
        commitments: &BTreeMap<Hash, UnionPredecessor>,
    ) -> Result<BTreeSet<Hash>, UnionWitnessError> {
        let mut covered = BTreeSet::new();
        for cover in &witness.covers {
            let Some(against) = commitments.get(&cover.against) else {
                return Err(UnionWitnessError::UnknownPredecessor);
            };
            if !commitments.contains_key(&cover.covered) {
                return Err(UnionWitnessError::UnknownPredecessor);
            }
            if cover.covered == cover.against {
                return Err(UnionWitnessError::CoverClaimMismatch);
            }
            if !covered.insert(cover.covered) {
                return Err(UnionWitnessError::DuplicateCover);
            }
            let (Some(root), Some(count)) = (against.root, against.count) else {
                return Err(UnionWitnessError::PredecessorMismatch);
            };
            if !verify_causal_inclusion(&cover.covered, &cover.proof, root, count).unwrap_or(false)
            {
                return Err(UnionWitnessError::CoverClaimMismatch);
            }
        }
        Ok(covered)
    }

    fn union_maximal_set(
        commitments: &BTreeMap<Hash, UnionPredecessor>,
        covered: &BTreeSet<Hash>,
    ) -> Result<BTreeSet<Hash>, UnionWitnessError> {
        let maximal: BTreeSet<Hash> = commitments
            .keys()
            .copied()
            .filter(|id| !covered.contains(id))
            .collect();
        if maximal.is_empty() {
            return Err(UnionWitnessError::NoMaximalPredecessor);
        }
        Ok(maximal)
    }

    fn verify_union_cover_targets(
        witness: &UnionWitness,
        maximal: &BTreeSet<Hash>,
    ) -> Result<(), UnionWitnessError> {
        for cover in &witness.covers {
            if !maximal.contains(&cover.against) {
                return Err(UnionWitnessError::CoverAgainstNotMaximal);
            }
        }
        Ok(())
    }

    fn index_union_chains<'a>(
        witness: &'a UnionWitness,
        maximal: &BTreeSet<Hash>,
    ) -> Result<BTreeMap<Hash, &'a UnionChain>, UnionWitnessError> {
        let mut chains = BTreeMap::new();
        for chain in &witness.chains {
            if chains.insert(chain.predecessor, chain).is_some() {
                return Err(UnionWitnessError::DuplicateChain);
            }
        }
        for id in maximal {
            if !chains.contains_key(id) {
                return Err(UnionWitnessError::MissingChain);
            }
        }
        for id in chains.keys() {
            if !maximal.contains(id) {
                return Err(UnionWitnessError::ChainNotMaximal);
            }
        }
        Ok(chains)
    }

    fn verify_union_chains(
        chains: &BTreeMap<Hash, &UnionChain>,
        commitments: &BTreeMap<Hash, UnionPredecessor>,
        expected_root: Hash,
        expected_count: u64,
    ) -> Result<BTreeSet<Hash>, UnionWitnessError> {
        let mut inserted = BTreeSet::new();
        for (id, chain) in chains {
            let predecessor = commitments
                .get(id)
                .ok_or(UnionWitnessError::UnknownPredecessor)?;
            let (Some(predecessor_root), Some(predecessor_count)) =
                (predecessor.root, predecessor.count)
            else {
                return Err(UnionWitnessError::PredecessorMismatch);
            };
            let expected_steps = expected_count
                .checked_sub(predecessor_count)
                .ok_or(UnionWitnessError::ChainStepCount)?;
            if usize::try_from(expected_steps).ok() != Some(chain.inserts.len()) {
                return Err(UnionWitnessError::ChainStepCount);
            }

            let mut root = predecessor_root;
            let mut count = predecessor_count;
            for insert in &chain.inserts {
                let (next_root, next_count) = apply_insert(&insert.key, &insert.proof, root, count)
                    .map_err(|_| UnionWitnessError::ChainNonInclusion)?;
                root = next_root;
                count = next_count;
                inserted.insert(insert.key);
            }
            if !chain.inserts.iter().any(|insert| insert.key == *id) {
                return Err(UnionWitnessError::ChainMissingPredecessor);
            }
            if root != expected_root || count != expected_count {
                return Err(UnionWitnessError::ChainRootMismatch);
            }
        }
        Ok(inserted)
    }

    fn verify_union_members(
        witness: &UnionWitness,
        commitments: &BTreeMap<Hash, UnionPredecessor>,
        maximal: &BTreeSet<Hash>,
        inserted: &BTreeSet<Hash>,
    ) -> Result<(), UnionWitnessError> {
        let required: BTreeSet<Hash> = inserted
            .iter()
            .copied()
            .filter(|key| !maximal.contains(key))
            .collect();
        let mut proved = BTreeSet::new();
        for batch in &witness.members {
            if !commitments.contains_key(&batch.against) {
                return Err(UnionWitnessError::UnknownPredecessor);
            }
            if !maximal.contains(&batch.against) {
                return Err(UnionWitnessError::MemberAgainstNotMaximal);
            }
            let predecessor = commitments
                .get(&batch.against)
                .ok_or(UnionWitnessError::UnknownPredecessor)?;
            for query in &batch.proof.queries {
                if query.kind != CausalQueryKind::Inclusion {
                    return Err(UnionWitnessError::MemberClaimMismatch);
                }
            }
            let keys: Vec<Hash> = batch.proof.queries.iter().map(|query| query.key).collect();
            if keys.is_empty() || keys.len() > MAX_MULTIPROOF_QUERIES {
                return Err(UnionWitnessError::MemberClaimMismatch);
            }
            for key in &keys {
                if !required.contains(key) {
                    return Err(UnionWitnessError::MemberNotInserted);
                }
                proved.insert(*key);
            }
            let (Some(root), Some(count)) = (predecessor.root, predecessor.count) else {
                return Err(UnionWitnessError::PredecessorMismatch);
            };
            if !verify_multiproof_for_keys(&batch.proof, &keys, root, count).unwrap_or(false) {
                return Err(UnionWitnessError::MemberClaimMismatch);
            }
        }
        if !required.is_subset(&proved) {
            return Err(UnionWitnessError::MissingMemberProof);
        }
        Ok(())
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

    fn collect_keys(node: &Node, out: &mut Vec<Hash>) {
        match node {
            Node::Leaf { key, .. } => out.push(*key),
            Node::Branch { left, right, .. } => {
                collect_keys(left, out);
                collect_keys(right, out);
            }
        }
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

    /// Verifies a causal single-key proof against `root` and `count`.
    ///
    /// Structural and claim violations return `Err`; a well-formed proof that
    /// folds to a different root or count returns `Ok(false)`. Count overflow
    /// can be detected while folding parent steps.
    ///
    /// Runs in `O(steps)` hashes, at most `O(depth)`.
    ///
    /// # Errors
    ///
    /// Returns [`ProofError`] when the step order, sibling counts, terminal
    /// prefix, divergence range, claim kind, or count sums violate the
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

    /// Applies a non-inclusion proof as a single-key insertion.
    ///
    /// Given a proof that `key` is absent from the set committed by
    /// `parent_root`/`parent_count`, returns the root and count of
    /// `parent.insert(*key)` without holding the parent set. The proof already
    /// carries every sibling needed to fold the new leaf back to the root.
    ///
    /// Runs in `O(depth)` tree steps and `O(depth)` hashes: one fold checks
    /// the parent commitment and a second folds the inserted leaf. `depth` is
    /// at most 256.
    ///
    /// # Errors
    ///
    /// Returns [`ProofError::ClaimMismatch`] when `proof` is an inclusion
    /// proof for `key`, [`ProofError::CountOverflow`] when a count would
    /// exceed `u64::MAX`, or [`ProofError::ParentMismatch`] when the proof is
    /// well formed but does not authenticate `parent_root`/`parent_count`.
    /// Unlike [`verify_proof`], which returns `Ok(false)`, this function
    /// returns a value rather than a verdict, so a mismatched parent is an
    /// error.
    pub fn apply_insert(
        key: &Hash,
        proof: &CausalProof,
        parent_root: Hash,
        parent_count: u64,
    ) -> Result<(Hash, u64), ProofError> {
        if !verify_proof(
            key,
            CausalQueryKind::NonInclusion,
            proof,
            parent_root,
            parent_count,
        )? {
            return Err(ProofError::ParentMismatch);
        }

        let (mut hash, mut count) = inserted_terminal(key, proof.terminal)?;
        for step in proof.steps.iter().rev() {
            let depth = usize::from(step.depth);
            let total = count
                .checked_add(step.sibling_count)
                .ok_or(ProofError::CountOverflow)?;
            let (left_hash, left_count, right_hash, right_count) = if key_bit(key, depth) == 0 {
                (hash, count, step.sibling_hash, step.sibling_count)
            } else {
                (step.sibling_hash, step.sibling_count, hash, count)
            };
            hash = branch_hash(
                depth,
                mask_prefix(key, depth),
                left_hash,
                left_count,
                right_hash,
                right_count,
            );
            count = total;
        }

        Ok((hash, count))
    }

    /// Applies every non-inclusion query of a verified multiproof as one batch
    /// insertion.
    ///
    /// Returns the root and count of the set committed by `parent_root` and
    /// `parent_count` with all of the proof's non-inclusion keys inserted.
    /// Inclusion queries are authenticated but not inserted. Each node of the
    /// pruned tree is rehashed once, so shared upper levels are paid for once
    /// per batch, not once per key as with repeated [`apply_insert`].
    ///
    /// # Errors
    ///
    /// Returns [`MultiproofError`] when the proof is malformed, has no
    /// non-inclusion query, or does not authenticate `parent_root` and
    /// `parent_count` (`QueryMismatch`).
    pub fn apply_batch_insert(
        proof: &CausalMultiproof,
        parent_root: Hash,
        parent_count: u64,
    ) -> Result<(Hash, u64), MultiproofError> {
        if !verify_multiproof(proof, parent_root, parent_count)? {
            return Err(MultiproofError::QueryMismatch);
        }
        let keys: Vec<Hash> = proof
            .queries
            .iter()
            .filter(|query| query.kind == CausalQueryKind::NonInclusion)
            .map(|query| query.key)
            .collect();
        if keys.is_empty() {
            return Err(MultiproofError::NoQueries);
        }
        batch_insert_node(&proof.root, &keys)
    }

    /// A member of a subtree being rebuilt: a new or existing leaf, or an
    /// existing subtree kept opaque. `prefix` is valid above `depth`.
    #[derive(Clone, Copy)]
    enum BatchItem {
        Key(Hash),
        Opaque {
            prefix: [u8; 32],
            hash: Hash,
            count: u64,
        },
    }

    impl BatchItem {
        fn bits(&self) -> &[u8; 32] {
            match self {
                Self::Key(key) => key,
                Self::Opaque { prefix, .. } => prefix,
            }
        }
    }

    fn batch_insert_node(
        node: &MultiproofNode,
        keys: &[Hash],
    ) -> Result<(Hash, u64), MultiproofError> {
        match node {
            MultiproofNode::Witness { hash, count } => {
                if keys.is_empty() {
                    Ok((*hash, *count))
                } else {
                    Err(MultiproofError::ClaimMismatch)
                }
            }
            MultiproofNode::Empty => {
                if keys.is_empty() {
                    return Ok((EMPTY_HASH, 0));
                }
                let mut items: Vec<BatchItem> = keys.iter().copied().map(BatchItem::Key).collect();
                build_batch_subtree(&mut items)
            }
            MultiproofNode::Leaf { key } => {
                if keys.contains(key) {
                    return Err(MultiproofError::ClaimMismatch);
                }
                let mut items: Vec<BatchItem> = keys.iter().copied().map(BatchItem::Key).collect();
                items.push(BatchItem::Key(*key));
                build_batch_subtree(&mut items)
            }
            MultiproofNode::DivergedBranch {
                depth,
                prefix,
                left_hash,
                left_count,
                right_hash,
                right_count,
            } => {
                let count = left_count
                    .checked_add(*right_count)
                    .ok_or(MultiproofError::CountOverflow)?;
                let hash = branch_hash(
                    usize::from(*depth),
                    *prefix,
                    *left_hash,
                    *left_count,
                    *right_hash,
                    *right_count,
                );
                if keys.is_empty() {
                    return Ok((hash, count));
                }
                let mut items: Vec<BatchItem> = keys.iter().copied().map(BatchItem::Key).collect();
                items.push(BatchItem::Opaque {
                    prefix: *prefix,
                    hash,
                    count,
                });
                build_batch_subtree(&mut items)
            }
            MultiproofNode::InternalBranch { depth, left, right } => {
                let depth = usize::from(*depth);
                let representative = multiproof_representative(left)
                    .or_else(|| multiproof_representative(right))
                    .ok_or(MultiproofError::NonMinimal)?;
                let prefix = mask_prefix(&representative, depth);
                // Queries routed here may diverge from this branch above its
                // split bit; they are inserted around the rebuilt branch.
                let (inside, outside): (Vec<Hash>, Vec<Hash>) = keys
                    .iter()
                    .partition(|key| mask_prefix(key, depth) == prefix);
                let split = inside.partition_point(|key| key_bit(key, depth) == 0);
                let (left_keys, right_keys) = inside.split_at(split);
                let (left_hash, left_count) = batch_insert_node(left, left_keys)?;
                let (right_hash, right_count) = batch_insert_node(right, right_keys)?;
                let count = left_count
                    .checked_add(right_count)
                    .ok_or(MultiproofError::CountOverflow)?;
                let hash = branch_hash(
                    depth,
                    prefix,
                    left_hash,
                    left_count,
                    right_hash,
                    right_count,
                );
                if outside.is_empty() {
                    return Ok((hash, count));
                }
                let mut items: Vec<BatchItem> = outside.into_iter().map(BatchItem::Key).collect();
                items.push(BatchItem::Opaque {
                    prefix,
                    hash,
                    count,
                });
                build_batch_subtree(&mut items)
            }
        }
    }

    /// Any key-like bit string under a pruned node, for its branch prefix.
    fn multiproof_representative(node: &MultiproofNode) -> Option<Hash> {
        match node {
            MultiproofNode::Leaf { key } => Some(*key),
            MultiproofNode::DivergedBranch { prefix, .. } => Some(*prefix),
            MultiproofNode::InternalBranch { left, right, .. } => {
                multiproof_representative(left).or_else(|| multiproof_representative(right))
            }
            MultiproofNode::Empty | MultiproofNode::Witness { .. } => None,
        }
    }

    /// Builds the canonical subtree over distinct leaves plus at most one
    /// opaque subtree that every leaf diverges from above its split depth.
    fn build_batch_subtree(items: &mut [BatchItem]) -> Result<(Hash, u64), MultiproofError> {
        match items {
            [] => Ok((EMPTY_HASH, 0)),
            [BatchItem::Key(key)] => Ok((hash_parts(&[CAUSAL_LEAF_DST, key]), 1)),
            [BatchItem::Opaque { hash, count, .. }] => Ok((*hash, *count)),
            _ => {
                let first = *items[0].bits();
                let depth = items[1..]
                    .iter()
                    .map(|item| first_differing_bit(&first, item.bits()))
                    .min()
                    .unwrap_or(CAUSAL_DEPTH);
                if depth >= CAUSAL_DEPTH {
                    return Err(MultiproofError::DuplicateQuery);
                }
                items.sort_by_key(|item| key_bit(item.bits(), depth));
                let split = items.partition_point(|item| key_bit(item.bits(), depth) == 0);
                let (left, right) = items.split_at_mut(split);
                let (left_hash, left_count) = build_batch_subtree(left)?;
                let (right_hash, right_count) = build_batch_subtree(right)?;
                let count = left_count
                    .checked_add(right_count)
                    .ok_or(MultiproofError::CountOverflow)?;
                Ok((
                    branch_hash(
                        depth,
                        mask_prefix(&first, depth),
                        left_hash,
                        left_count,
                        right_hash,
                        right_count,
                    ),
                    count,
                ))
            }
        }
    }

    /// Replaces a non-inclusion terminal with the branch that adds `key`.
    fn inserted_terminal(key: &Hash, terminal: ProofTerminal) -> Result<(Hash, u64), ProofError> {
        let new_leaf_hash = hash_parts(&[CAUSAL_LEAF_DST, key]);
        match terminal {
            ProofTerminal::Empty => Ok((new_leaf_hash, 1)),
            ProofTerminal::ForeignLeaf { key: foreign } => {
                if foreign == *key {
                    return Err(ProofError::PrefixMismatch);
                }
                let depth = first_differing_bit(&foreign, key);
                let (left_hash, left_count, right_hash, right_count) =
                    if key_bit(&foreign, depth) == 0 {
                        (
                            hash_parts(&[CAUSAL_LEAF_DST, &foreign]),
                            1,
                            new_leaf_hash,
                            1,
                        )
                    } else {
                        (
                            new_leaf_hash,
                            1,
                            hash_parts(&[CAUSAL_LEAF_DST, &foreign]),
                            1,
                        )
                    };
                Ok((
                    branch_hash(
                        depth,
                        mask_prefix(key, depth),
                        left_hash,
                        left_count,
                        right_hash,
                        right_count,
                    ),
                    2,
                ))
            }
            ProofTerminal::DivergedBranch {
                depth,
                prefix,
                left_hash,
                left_count,
                right_hash,
                right_count,
            } => {
                let divergence_depth = first_differing_bit(&prefix, key);
                debug_assert!(divergence_depth < usize::from(depth));
                let existing_count = left_count
                    .checked_add(right_count)
                    .ok_or(ProofError::CountOverflow)?;
                let existing_hash = branch_hash(
                    usize::from(depth),
                    prefix,
                    left_hash,
                    left_count,
                    right_hash,
                    right_count,
                );
                let (left_hash, left_count, right_hash, right_count) =
                    if key_bit(&prefix, divergence_depth) == 0 {
                        (existing_hash, existing_count, new_leaf_hash, 1)
                    } else {
                        (new_leaf_hash, 1, existing_hash, existing_count)
                    };
                let count = existing_count
                    .checked_add(1)
                    .ok_or(ProofError::CountOverflow)?;
                Ok((
                    branch_hash(
                        divergence_depth,
                        mask_prefix(key, divergence_depth),
                        left_hash,
                        left_count,
                        right_hash,
                        right_count,
                    ),
                    count,
                ))
            }
            ProofTerminal::Leaf { .. } => Err(ProofError::ClaimMismatch),
        }
    }

    /// Verifies that `key` is included in the supplied causal-set root.
    ///
    /// # Errors
    ///
    /// Returns [`ProofError`] when the proof is malformed or claims the
    /// opposite inclusion outcome. A well-formed proof for another root or
    /// count returns `Ok(false)`.
    pub fn verify_causal_inclusion(
        key: &Hash,
        proof: &CausalProof,
        root: Hash,
        count: u64,
    ) -> Result<bool, ProofError> {
        verify_proof(key, CausalQueryKind::Inclusion, proof, root, count)
    }

    /// Verifies that `key` is absent from the supplied causal-set root.
    ///
    /// # Errors
    ///
    /// Returns [`ProofError`] when the proof is malformed or claims the
    /// opposite inclusion outcome. A well-formed proof for another root or
    /// count returns `Ok(false)`.
    pub fn verify_causal_non_inclusion(
        key: &Hash,
        proof: &CausalProof,
        root: Hash,
        count: u64,
    ) -> Result<bool, ProofError> {
        verify_proof(key, CausalQueryKind::NonInclusion, proof, root, count)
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
        use crate::unstable::msc4511::merkle::merkle_keys::keys;
        use alloc::{vec, vec::Vec};

        #[test]
        fn apply_batch_insert_matches_set_insert() {
            for (seed, base_len, new_len) in [
                (1, 0, 1),
                (2, 0, 7),
                (3, 1, 1),
                (4, 1, 5),
                (5, 2, 3),
                (6, 37, 1),
                (7, 37, 20),
                (8, 500, 64),
                (9, 4096, 300),
            ] {
                let all = keys(seed, base_len + new_len);
                let (old, new) = all.split_at(base_len);
                let base = CausalSet::from_keys(old.iter().copied());
                let mut expected = base.clone();
                expected.extend(new.iter().copied());

                // Mix in inclusion queries for some existing keys: they must be
                // authenticated but not inserted.
                let mut queries: Vec<MultiproofQuery> = new
                    .iter()
                    .map(|&key| MultiproofQuery {
                        key,
                        kind: CausalQueryKind::NonInclusion,
                    })
                    .collect();
                queries.extend(old.iter().take(3).map(|&key| MultiproofQuery {
                    key,
                    kind: CausalQueryKind::Inclusion,
                }));
                let proof = base.multiproof(&queries).unwrap();
                let (root, count) = apply_batch_insert(&proof, base.root(), base.count()).unwrap();
                assert_eq!(
                    (root, count),
                    (expected.root(), expected.count()),
                    "seed {seed}"
                );
            }
        }

        #[test]
        fn apply_batch_insert_rejects_wrong_parent() {
            let base = CausalSet::from_keys(keys(11, 10));
            let other = CausalSet::from_keys(keys(12, 10));
            let new = keys(13, 4);
            let proof = base.multiproof_for_keys(&new).unwrap();
            assert_eq!(
                apply_batch_insert(&proof, other.root(), other.count()),
                Err(MultiproofError::QueryMismatch)
            );
            let included = base.multiproof_for_keys(&base.keys()[..2]).unwrap();
            assert_eq!(
                apply_batch_insert(&included, base.root(), base.count()),
                Err(MultiproofError::NoQueries)
            );
        }

        fn key(byte: u8) -> Hash {
            [byte; 32]
        }

        fn build(keys: &[Hash]) -> CausalSet {
            let mut set = CausalSet::empty();
            set.extend(keys.iter().copied());
            set
        }

        fn build_incremental(keys: &[Hash]) -> CausalSet {
            let mut set = CausalSet::empty();
            for key in keys {
                set.insert_mut(*key);
            }
            set
        }

        fn root_ptr(set: &CausalSet) -> &NodePtr {
            set.root.as_ref().expect("expected a non-empty set")
        }

        /// Asserts either union order returns the superset's root pointer.
        fn assert_union_is_superset(subset: &CausalSet, superset: &CausalSet) {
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

            assert_eq!(CausalSet::from_keys([a]).root(), expected_a);
            assert_eq!(CausalSet::from_keys([a, b]).root(), expected_ab);
            assert_eq!(CausalSet::from_keys([a, b, c]).root(), expected_abc);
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
            let bulk = CausalSet::from_keys(with_dupes);
            let inserted = build_incremental(&keys);
            assert_eq!(bulk.root(), inserted.root());
            assert_eq!(bulk.count(), inserted.count());
            assert!(bulk.contains(&keys[0]));
        }

        #[test]
        fn insert_order_matches_independent_oracle() {
            let keys = keys(0x4511_CAFE, 256);
            let expected = oracle_root(keys.clone());
            let forward = build_incremental(&keys);
            let mut reversed = keys.clone();
            reversed.reverse();
            let reverse = build_incremental(&reversed);
            let mut interleaved = keys.clone();
            interleaved.sort_unstable_by_key(|key| key[0]);
            let interleaved = build_incremental(&interleaved);

            for set in [&forward, &reverse, &interleaved] {
                assert_eq!((set.root(), set.count()), expected);
            }
            assert_eq!(forward.count(), keys.len() as u64);
        }

        #[test]
        fn insert_existing_key_is_noop() {
            let key = keys(7, 1)[0];
            let set = CausalSet::empty().insert(key);
            let again = set.insert(key);
            assert!(Arc::ptr_eq(root_ptr(&set), root_ptr(&again)));
            assert_eq!(again.count(), 1);
        }

        #[test]
        fn split_reuses_the_existing_leaf_pointer() {
            let first = [0_u8; 32];
            let mut second = first;
            second[0] = 0x80;
            let one = CausalSet::empty().insert(first);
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
            let actual = CausalSet::union_all(&sets);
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
                let merged = CausalSet::union_all(&sets);
                assert!(Arc::ptr_eq(root_ptr(&merged), root_ptr(&superset)));
                assert_eq!(merged.count(), superset.count());
            }

            // Duplicate roots are deduplicated inside each partition.
            let duplicated =
                CausalSet::union_all(&[superset.clone(), subset_a, superset.clone(), subset_b]);
            assert!(Arc::ptr_eq(root_ptr(&duplicated), root_ptr(&superset)));
        }

        #[test]
        fn union_all_handles_empty_and_singleton_inputs() {
            let empty = CausalSet::union_all(&[]);
            assert_eq!((empty.root(), empty.count()), (EMPTY_HASH, 0));

            let set = build(&keys(0xD00D_0000, 4));
            let singleton = CausalSet::union_all(core::slice::from_ref(&set));
            assert!(Arc::ptr_eq(root_ptr(&singleton), root_ptr(&set)));

            let with_empty = CausalSet::union_all(&[CausalSet::empty(), set.clone()]);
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
            let merged = CausalSet::union_all(&sets);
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

            let genesis = CausalSet::from_predecessors(&[], &[]);
            assert_eq!((genesis.root(), genesis.count()), (EMPTY_HASH, 0));

            let no_parents = CausalSet::from_predecessors(&[], &[id, other_id]);
            let expected = CausalSet::from_keys([id, other_id]);
            assert_eq!(
                (no_parents.root(), no_parents.count()),
                (expected.root(), expected.count())
            );

            let single = CausalSet::from_predecessors(core::slice::from_ref(&parent), &[id]);
            let expected = parent.insert(id);
            assert_eq!(
                (single.root(), single.count()),
                (expected.root(), expected.count())
            );

            let no_ids =
                CausalSet::from_predecessors(&[parent.clone(), second_parent.clone()], &[]);
            let expected = CausalSet::union_all(&[parent, second_parent]);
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
            let actual = CausalSet::from_predecessors(
                &[first_past.clone(), second_past.clone()],
                &[first_id, second_id],
            );
            let expected = first_past
                .union(&second_past)
                .union(&CausalSet::from_keys([first_id, second_id]));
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
            assert!(!CausalSet::empty().contains(&member));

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

            let empty = CausalSet::empty();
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
        fn union_witness_handles_linear_and_covered_shapes() {
            let ancestor_a = key(0xA1);
            let ancestor_b = key(0xB2);
            let predecessor_id = key(0xE1);
            let covered_id = key(0xE2);

            // Single parent: K = C(P) ∪ {P}.
            let single =
                build_union_witness(&[(predecessor_id, build(&[ancestor_a, ancestor_b]))]).unwrap();
            let trusted: Vec<UnionPredecessor> = single.predecessors.clone();
            let expected = build(&[ancestor_a, ancestor_b]).insert(predecessor_id);
            verify_union_witness(&single, &trusted, expected.root(), expected.count()).unwrap();
            assert_eq!(single.chains.len(), 1);
            assert_eq!(single.chains[0].inserts.len(), 1);

            // State-DAG: S is covered by P, and C(S) ⊆ C(P).
            let covered = build_union_witness(&[
                (predecessor_id, build(&[ancestor_a, covered_id])),
                (covered_id, build(&[ancestor_a])),
            ])
            .unwrap();
            let trusted: Vec<UnionPredecessor> = covered
                .predecessors
                .iter()
                .map(|entry| UnionPredecessor {
                    id: entry.id,
                    root: if entry.id == predecessor_id {
                        entry.root
                    } else {
                        None
                    },
                    count: if entry.id == predecessor_id {
                        entry.count
                    } else {
                        None
                    },
                })
                .collect();
            let expected = build(&[ancestor_a, covered_id]).insert(predecessor_id);
            assert_eq!(covered.chains.len(), 1);
            assert_eq!(covered.covers.len(), 1);
            verify_union_witness(&covered, &trusted, expected.root(), expected.count()).unwrap();

            let mut member_against_covered = covered.clone();
            member_against_covered.members.push(UnionMemberBatch {
                against: covered_id,
                proof: CausalMultiproof {
                    queries: vec![MultiproofQuery {
                        key: ancestor_a,
                        kind: CausalQueryKind::Inclusion,
                    }],
                    root: MultiproofNode::Leaf { key: ancestor_a },
                },
            });
            assert_eq!(
                verify_union_witness(
                    &member_against_covered,
                    &trusted,
                    expected.root(),
                    expected.count()
                )
                .unwrap_err(),
                UnionWitnessError::MemberAgainstNotMaximal
            );
        }

        #[test]
        fn union_witness_handles_a_two_sided_fork() {
            let left_only = key(0xA1);
            let shared = key(0xB2);
            let right_only = key(0xC3);
            let left_predecessor = key(0xE1);
            let right_predecessor = key(0xE3);
            // Both parents are maximal, so each chain inserts keys from the
            // other side and requires member proofs.
            let left = build(&[left_only, shared]);
            let right = build(&[shared, right_only]);
            let fork = build_union_witness(&[
                (left_predecessor, left.clone()),
                (right_predecessor, right.clone()),
            ])
            .unwrap();
            let trusted: Vec<UnionPredecessor> = fork.predecessors.clone();
            let expected = left
                .union(&right)
                .insert(left_predecessor)
                .insert(right_predecessor);
            assert_eq!(fork.chains.len(), 2);
            assert_ne!(fork.members.len(), 0);
            assert!(fork.chains.iter().all(|chain| {
                chain
                    .inserts
                    .iter()
                    .any(|insert| insert.key == left_predecessor || insert.key == right_predecessor)
            }));
            verify_union_witness(&fork, &trusted, expected.root(), expected.count()).unwrap();
            assert_eq!(
                verify_union_witness(&fork, &trusted, [0_u8; 32], expected.count()).unwrap_err(),
                UnionWitnessError::ChainRootMismatch
            );
        }

        #[test]
        fn union_witness_handles_a_three_parent_merge() {
            let ancestor_a = key(0xA1);
            let ancestor_b = key(0xB2);
            let ancestor_c = key(0xC3);
            let first_predecessor = key(0xE1);
            let second_predecessor = key(0xE2);
            let third_predecessor = key(0xE4);
            let left = build(&[ancestor_a, ancestor_b]);
            let right = build(&[ancestor_b, ancestor_c]);
            let third = build(&[ancestor_c, key(0xD4)]);
            let triple = build_union_witness(&[
                (first_predecessor, left.clone()),
                (second_predecessor, right.clone()),
                (third_predecessor, third.clone()),
            ])
            .unwrap();
            let trusted: Vec<UnionPredecessor> = triple.predecessors.clone();
            let expected = left
                .union(&right)
                .union(&third)
                .insert(first_predecessor)
                .insert(second_predecessor)
                .insert(third_predecessor);
            assert_eq!(triple.chains.len(), 3);
            verify_union_witness(&triple, &trusted, expected.root(), expected.count()).unwrap();
        }

        #[test]
        fn union_witness_accepts_full_trusted_covered_roots() {
            let ancestor = key(0xA1);
            let maximal_predecessor = key(0xE1);
            let covered_predecessor = key(0xE2);
            let maximal_set = build(&[ancestor, covered_predecessor]);
            let covered_set = build(&[ancestor]);
            let covered = build_union_witness(&[
                (maximal_predecessor, maximal_set.clone()),
                (covered_predecessor, covered_set.clone()),
            ])
            .unwrap();
            let full_trusted = vec![
                UnionPredecessor {
                    id: maximal_predecessor,
                    root: Some(maximal_set.root()),
                    count: Some(maximal_set.count()),
                },
                UnionPredecessor {
                    id: covered_predecessor,
                    root: Some(covered_set.root()),
                    count: Some(covered_set.count()),
                },
            ];
            let expected = maximal_set.insert(maximal_predecessor);
            verify_union_witness(&covered, &full_trusted, expected.root(), expected.count())
                .unwrap();
        }

        #[test]
        fn union_witness_rejects_commitments_with_the_wrong_role() {
            let ancestor = key(0xA1);
            let maximal_id = key(0xE1);
            let covered_id = key(0xE2);
            let maximal_set = build(&[ancestor, covered_id]);
            let covered_set = build(&[ancestor]);
            let witness = build_union_witness(&[
                (maximal_id, maximal_set.clone()),
                (covered_id, covered_set.clone()),
            ])
            .unwrap();
            let expected = maximal_set.insert(maximal_id);
            let mut trusted = witness.predecessors.clone();

            // Covered entries must omit their commitment even when the
            // verifier happens to know that predecessor's root and count.
            let covered_position = trusted
                .iter()
                .position(|predecessor| predecessor.id == covered_id)
                .unwrap();
            trusted[covered_position].root = Some(covered_set.root());
            trusted[covered_position].count = Some(covered_set.count());
            let mut covered_with_commitment = witness.clone();
            let witness_covered = covered_with_commitment
                .predecessors
                .iter_mut()
                .find(|predecessor| predecessor.id == covered_id)
                .unwrap();
            witness_covered.root = Some(covered_set.root());
            witness_covered.count = Some(covered_set.count());
            assert_eq!(
                verify_union_witness(
                    &covered_with_commitment,
                    &trusted,
                    expected.root(),
                    expected.count()
                )
                .unwrap_err(),
                UnionWitnessError::PredecessorMismatch
            );

            // Maximal entries must carry the authenticated commitment. Use a
            // two-sided fork so there are no covers; otherwise the cover check
            // rejects the missing root before the role check runs.
            let bridge = key(0xB2);
            let left = build(&[ancestor, bridge]);
            let right = build(&[bridge, key(0xC3)]);
            let fork =
                build_union_witness(&[(maximal_id, left.clone()), (covered_id, right.clone())])
                    .unwrap();
            let fork_expected = left.union(&right).insert(maximal_id).insert(covered_id);
            assert_eq!(fork.covers.len(), 0);
            let mut missing_trusted = fork.predecessors.clone();
            let maximal_position = missing_trusted
                .iter()
                .position(|predecessor| predecessor.id == maximal_id)
                .unwrap();
            missing_trusted[maximal_position].root = None;
            missing_trusted[maximal_position].count = None;
            assert_eq!(
                verify_union_witness(
                    &fork,
                    &missing_trusted,
                    fork_expected.root(),
                    fork_expected.count()
                )
                .unwrap_err(),
                UnionWitnessError::PredecessorMismatch
            );
        }

        #[test]
        #[allow(clippy::many_single_char_names)]
        fn union_witness_rejects_missing_members_and_bad_step_counts() {
            let a = key(0xA1);
            let b = key(0xB2);
            let c = key(0xC3);
            let p = key(0xE1);
            let q = key(0xE2);
            let left = build(&[a, b]);
            let right = build(&[b, c]);
            let witness = build_union_witness(&[(p, left.clone()), (q, right.clone())]).unwrap();
            let trusted: Vec<UnionPredecessor> = witness.predecessors.clone();
            let expected = left.union(&right).insert(p).insert(q);

            let mut missing_member = witness.clone();
            missing_member.members.clear();
            assert_eq!(
                verify_union_witness(&missing_member, &trusted, expected.root(), expected.count())
                    .unwrap_err(),
                UnionWitnessError::MissingMemberProof
            );

            let mut short_chain = witness.clone();
            short_chain.chains[0].inserts.pop();
            assert_eq!(
                verify_union_witness(&short_chain, &trusted, expected.root(), expected.count())
                    .unwrap_err(),
                UnionWitnessError::ChainStepCount
            );

            let mut missing_chain = witness.clone();
            missing_chain.chains.pop();
            assert_eq!(
                verify_union_witness(&missing_chain, &trusted, expected.root(), expected.count())
                    .unwrap_err(),
                UnionWitnessError::MissingChain
            );

            let mut wrong_trusted = trusted.clone();
            wrong_trusted[0].count = wrong_trusted[0].count.map(|count| count.saturating_add(1));
            assert_eq!(
                verify_union_witness(&witness, &wrong_trusted, expected.root(), expected.count())
                    .unwrap_err(),
                UnionWitnessError::PredecessorMismatch
            );

            let mut duplicate_key = witness.clone();
            duplicate_key.members.push(duplicate_key.members[0].clone());
            assert_eq!(
                verify_union_witness(&duplicate_key, &trusted, expected.root(), expected.count())
                    .unwrap_err(),
                UnionWitnessError::DuplicateMemberProof
            );

            let mut empty_batch = witness.clone();
            empty_batch.members[0].proof.queries.clear();
            assert_eq!(
                verify_union_witness(&empty_batch, &trusted, expected.root(), expected.count())
                    .unwrap_err(),
                UnionWitnessError::MemberClaimMismatch
            );

            let mut omitted_commitment = witness.clone();
            omitted_commitment.predecessors[0].root = None;
            omitted_commitment.predecessors[0].count = None;
            assert_eq!(
                verify_union_witness(
                    &omitted_commitment,
                    &trusted,
                    expected.root(),
                    expected.count()
                )
                .unwrap_err(),
                UnionWitnessError::PredecessorMismatch
            );
        }

        #[test]
        fn union_witness_chunks_large_member_multiproofs() {
            let p = key(0xF1);
            let q = key(0xF2);
            let remote_keys = keys(0xA551_1100, MAX_MULTIPROOF_QUERIES + 1);
            let left = CausalSet::empty();
            let right = build(&remote_keys);
            let witness = build_union_witness(&[(p, left.clone()), (q, right.clone())]).unwrap();
            let target = left.union(&right).insert(p).insert(q);

            assert_eq!(witness.members.len(), 2);
            assert_eq!(
                witness
                    .members
                    .iter()
                    .map(|batch| batch.proof.queries.len())
                    .collect::<Vec<_>>(),
                [MAX_MULTIPROOF_QUERIES, 1]
            );
            verify_union_witness(
                &witness,
                &witness.predecessors,
                target.root(),
                target.count(),
            )
            .unwrap();
        }

        #[test]
        fn union_witness_over_cap_falls_back() {
            let id = key(0xE1);
            let predecessor = UnionPredecessor {
                id,
                root: Some(EMPTY_HASH),
                count: Some(0),
            };
            let witness = UnionWitness {
                predecessors: vec![predecessor],
                covers: vec![],
                chains: vec![UnionChain {
                    predecessor: id,
                    inserts: (0..=MAX_UNION_WITNESS_STEPS)
                        .map(|byte| UnionInsert {
                            key: [u8::try_from(byte & 0xFF).unwrap_or_default(); 32],
                            proof: CausalProof {
                                steps: vec![],
                                terminal: ProofTerminal::Empty,
                            },
                        })
                        .collect(),
                }],
                members: vec![],
            };
            assert_eq!(
                verify_union_witness(&witness, &[predecessor], EMPTY_HASH, 0).unwrap_err(),
                UnionWitnessError::TooLarge
            );
        }

        #[test]
        fn single_key_proof_multiproof_codec_is_a_bijection() {
            let member = [0_u8; 32];
            let mut neighbour = member;
            neighbour[31] = 0x02;
            let mut bit255_sibling = member;
            bit255_sibling[31] = 0x01;
            let mut diverging = [0_u8; 32];
            diverging[0] = 0x40;

            let mixed_keys = keys(0x9101_0000, 40);
            let mixed = build(&mixed_keys);
            let mut fresh_key = [0xFF_u8; 32];
            while mixed.contains(&fresh_key) {
                fresh_key[0] = fresh_key[0].wrapping_sub(1);
            }
            let cases = [
                (mixed.clone(), mixed_keys[0], CausalQueryKind::Inclusion),
                (mixed, fresh_key, CausalQueryKind::NonInclusion),
                (build(&[member]), neighbour, CausalQueryKind::NonInclusion),
                (CausalSet::empty(), member, CausalQueryKind::NonInclusion),
                (
                    build(&[member, bit255_sibling]),
                    diverging,
                    CausalQueryKind::NonInclusion,
                ),
            ];

            for (set, key, kind) in cases {
                let proof = set.prove(&key);
                let bytes = proof.encode(&key, kind).unwrap();
                let decoded = CausalProof::decode(&bytes, &key, kind).unwrap();
                assert_eq!(decoded, proof);
                assert!(verify_proof(&key, kind, &decoded, set.root(), set.count()).unwrap());

                // The `q = 1` multiproof builder emits the same bytes.
                let multiproof = set.multiproof(&[MultiproofQuery { key, kind }]).unwrap();
                assert_eq!(multiproof.encode().unwrap(), bytes);
            }
        }

        #[test]
        fn single_key_proof_multiproof_codec_rejects_wrong_queries() {
            let key = [0xAB_u8; 32];
            let proof = build(&[key]).prove(&key);
            let bytes = proof.encode(&key, CausalQueryKind::Inclusion).unwrap();
            assert_eq!(
                CausalProof::decode(&bytes, &[0xCD_u8; 32], CausalQueryKind::Inclusion)
                    .unwrap_err(),
                MultiproofError::QueryMismatch
            );
            assert_eq!(
                CausalProof::decode(&bytes, &key, CausalQueryKind::NonInclusion).unwrap_err(),
                MultiproofError::ClaimMismatch
            );

            let multi = build(&[key, [0xCD_u8; 32]])
                .multiproof(&[
                    MultiproofQuery {
                        key,
                        kind: CausalQueryKind::Inclusion,
                    },
                    MultiproofQuery {
                        key: [0xCD_u8; 32],
                        kind: CausalQueryKind::Inclusion,
                    },
                ])
                .unwrap()
                .encode()
                .unwrap();
            assert_eq!(
                CausalProof::decode(&multi, &key, CausalQueryKind::Inclusion).unwrap_err(),
                MultiproofError::QueryMismatch
            );
            assert_eq!(
                CausalProof::decode(&[0x00, 0x00], &key, CausalQueryKind::Inclusion).unwrap_err(),
                MultiproofError::NoQueries
            );
            assert_eq!(
                CausalProof::decode(&[0x04, 0x01], &key, CausalQueryKind::Inclusion).unwrap_err(),
                MultiproofError::TooManyQueries
            );
            assert_eq!(
                CausalProof::decode(&[0x01], &key, CausalQueryKind::Inclusion).unwrap_err(),
                MultiproofError::Truncated
            );
        }

        #[test]
        fn single_key_codec_rejects_mismatched_terminal_variants() {
            let key = [0xAB_u8; 32];
            let mut other = key;
            other[31] ^= 1;
            let foreign_as_inclusion = CausalProof {
                steps: vec![],
                terminal: ProofTerminal::ForeignLeaf { key },
            };
            assert_eq!(
                foreign_as_inclusion
                    .encode(&key, CausalQueryKind::Inclusion)
                    .unwrap_err(),
                MultiproofError::ClaimMismatch
            );
            let leaf_as_non_inclusion = CausalProof {
                steps: vec![],
                terminal: ProofTerminal::Leaf { key: other },
            };
            assert_eq!(
                leaf_as_non_inclusion
                    .encode(&key, CausalQueryKind::NonInclusion)
                    .unwrap_err(),
                MultiproofError::ClaimMismatch
            );

            let wrong_leaf_key = CausalProof {
                steps: vec![],
                terminal: ProofTerminal::Leaf { key: other },
            };
            assert_eq!(
                wrong_leaf_key
                    .encode(&key, CausalQueryKind::Inclusion)
                    .unwrap_err(),
                MultiproofError::PrefixMismatch
            );
            let self_foreign = CausalProof {
                steps: vec![],
                terminal: ProofTerminal::ForeignLeaf { key },
            };
            assert_eq!(
                self_foreign
                    .encode(&key, CausalQueryKind::NonInclusion)
                    .unwrap_err(),
                MultiproofError::PrefixMismatch
            );

            let too_deep = CausalProof {
                steps: (0..=CAUSAL_DEPTH)
                    .map(|depth| ProofStep {
                        depth: u8::try_from(depth % CAUSAL_DEPTH).unwrap_or_default(),
                        sibling_hash: key,
                        sibling_count: 1,
                    })
                    .collect(),
                terminal: ProofTerminal::Empty,
            };
            assert_eq!(
                too_deep
                    .encode(&key, CausalQueryKind::NonInclusion)
                    .unwrap_err(),
                MultiproofError::TooLarge
            );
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
        fn apply_insert_matches_insert_after_a_non_inclusion_proof() {
            let mut empty_hits = 0_usize;
            let mut foreign_hits = 0_usize;
            let mut diverged_hits = 0_usize;
            for n in [0_usize, 1, 2, 17, 200] {
                let members = keys(0x9500_0000 + n as u64, n);
                let set = build(&members);
                for key in keys(0x9600_0000 + n as u64, 32) {
                    let proof = set.prove(&key);
                    match proof.terminal {
                        ProofTerminal::Empty => empty_hits += 1,
                        ProofTerminal::ForeignLeaf { .. } => foreign_hits += 1,
                        ProofTerminal::DivergedBranch { .. } => diverged_hits += 1,
                        ProofTerminal::Leaf { .. } => panic!("absent key produced a leaf proof"),
                    }
                    let inserted = set.insert(key);
                    assert_eq!(
                        apply_insert(&key, &proof, set.root(), set.count()).unwrap(),
                        (inserted.root(), inserted.count()),
                        "apply_insert diverged for n={n}"
                    );
                }
            }
            assert!(empty_hits > 0, "equivalence test missed the Empty terminal");
            assert!(
                foreign_hits > 0,
                "equivalence test missed the ForeignLeaf terminal"
            );
            assert!(
                diverged_hits > 0,
                "equivalence test missed the DivergedBranch terminal"
            );
        }

        #[test]
        fn apply_insert_covers_every_terminal_shape() {
            let empty = CausalSet::empty();
            let fresh = keys(0x9800_0000, 1)[0];
            let empty_proof = empty.prove(&fresh);
            assert_eq!(empty_proof.terminal, ProofTerminal::Empty);
            assert_eq!(
                apply_insert(&fresh, &empty_proof, empty.root(), empty.count()).unwrap(),
                (empty.insert(fresh).root(), 1)
            );

            // Differ from the only member in the final bit.
            let member = [0_u8; 32];
            let mut adjacent = member;
            adjacent[31] = 0x01;
            let one = build(&[member]);
            let foreign_proof = one.prove(&adjacent);
            assert_eq!(
                foreign_proof.terminal,
                ProofTerminal::ForeignLeaf { key: member }
            );
            assert_eq!(
                apply_insert(&adjacent, &foreign_proof, one.root(), one.count()).unwrap(),
                (one.insert(adjacent).root(), 2)
            );

            // The set branches at bit 1; the target diverges at bit 0.
            let mut second = [0_u8; 32];
            second[0] = 0x40;
            let mut target = [0_u8; 32];
            target[0] = 0x80;
            let branched = build(&[[0_u8; 32], second]);
            let diverged_proof = branched.prove(&target);
            assert!(matches!(
                diverged_proof.terminal,
                ProofTerminal::DivergedBranch { .. }
            ));
            assert_eq!(
                apply_insert(&target, &diverged_proof, branched.root(), branched.count()).unwrap(),
                (branched.insert(target).root(), 3)
            );
        }

        #[test]
        fn apply_insert_rejects_an_existing_key() {
            let members = keys(0x9900_0000, 20);
            let set = build(&members);
            let key = members[0];
            let proof = set.prove(&key);
            assert_eq!(
                apply_insert(&key, &proof, set.root(), set.count()).unwrap_err(),
                ProofError::ClaimMismatch
            );
        }

        #[test]
        fn apply_insert_reports_count_overflow() {
            let key = [0_u8; 32];
            let mut foreign = key;
            foreign[31] = 0x01;
            let sibling_count = u64::MAX - 1;
            let sibling_hash = [0xA5_u8; 32];
            let terminal_hash = hash_parts(&[CAUSAL_LEAF_DST, &foreign]);
            let parent_root = branch_hash(
                0,
                mask_prefix(&key, 0),
                terminal_hash,
                1,
                sibling_hash,
                sibling_count,
            );
            let proof = CausalProof {
                steps: vec![ProofStep {
                    depth: 0,
                    sibling_hash,
                    sibling_count,
                }],
                terminal: ProofTerminal::ForeignLeaf { key: foreign },
            };
            assert_eq!(
                apply_insert(&key, &proof, parent_root, u64::MAX).unwrap_err(),
                ProofError::CountOverflow
            );
        }

        #[test]
        fn apply_insert_rejects_a_foreign_parent_root() {
            let members = keys(0x9700_0000, 20);
            let set = build(&members);
            let key = keys(0x9701_0000, 1)[0];
            let proof = set.prove(&key);
            let mut wrong_root = set.root();
            wrong_root[0] ^= 1;
            assert_eq!(
                apply_insert(&key, &proof, wrong_root, set.count()).unwrap_err(),
                ProofError::ParentMismatch
            );
            assert_eq!(
                apply_insert(&key, &proof, set.root(), set.count() + 1).unwrap_err(),
                ProofError::ParentMismatch
            );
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
            let decoded = CausalMultiproof::decode(&bytes).unwrap();
            assert_eq!(decoded, proof);
            assert!(verify_multiproof(&decoded, set.root(), set.count()).unwrap());
            assert!(!verify_multiproof(&decoded, [0_u8; 32], set.count()).unwrap());
        }

        #[test]
        fn multiproof_handles_the_empty_set_and_shared_leaf() {
            let member = [0_u8; 32];
            let mut other = member;
            other[31] = 0x01;

            let empty = CausalSet::empty();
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
            let non_minimal = CausalMultiproof {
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
                CausalMultiproof::decode(&bytes).unwrap_err(),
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
                CausalMultiproof::decode(&bytes).unwrap_err(),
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
            let proof = CausalMultiproof {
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
            let proof = CausalMultiproof {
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
                CausalMultiproof::decode(&bytes).unwrap_err(),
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
                CausalMultiproof::decode(&bytes).unwrap_err(),
                MultiproofError::TooLarge
            );

            let mut oversized = vec![0_u8; 20_000];
            oversized[..2].copy_from_slice(&1_u16.to_be_bytes());
            assert_eq!(
                CausalMultiproof::decode(&oversized).unwrap_err(),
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
                    if let Ok(decoded) = CausalMultiproof::decode(&mutated) {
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
            let empty = CausalSet::empty();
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
