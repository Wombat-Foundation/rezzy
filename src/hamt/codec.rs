//! Dense binary serialization and deserialization for persisted HAMT nodes.

use super::hash::StructuralHash;
use alloc::{string::String, vec::Vec};

/// Magic prefix for a persisted HAMT node record.
pub const HAMT_NODE_MAGIC: &[u8; 4] = b"MTHN";
/// Magic prefix for a persisted state-group root record.
pub const HAMT_ROOT_MAGIC: &[u8; 4] = b"MTHR";

/// Wire version of the current persisted-node layout (32-byte structural
/// hashes, inline leaves, then child hashes in nodemap order).
///
/// Recorded after the four-byte magic prefix in every HAMT node.
pub const HAMT_WIRE_VERSION: u8 = 0x01;

/// Custom binary codec for HAMT leaf payloads.
///
/// This stays explicit and versioned instead of delegating persistence
/// semantics to a generic serializer.
///
/// The encoding must be deterministic and stable: a key's encoding is also its
/// routing input ([`HamtRoutingKey`]), and every encoded leaf is part of its
/// node's structural hash. Equal values must always encode to equal bytes, and
/// changing an encoding changes the shape and identity of every persisted tree
/// that uses it.
pub trait HamtCodec: Sized {
    /// Encodes the value into the provided buffer.
    fn encode_hamt(&self, out: &mut Vec<u8>);

    /// Decodes the value from the provided buffer cursor.
    ///
    /// # Errors
    /// Returns an error if the input buffer is too short or the encoded
    /// payload is malformed.
    fn decode_hamt(input: &[u8], cursor: &mut usize) -> Result<Self, &'static str>;
}

fn read_fixed<const N: usize>(input: &[u8], cursor: &mut usize) -> Result<[u8; N], &'static str> {
    let end = cursor.checked_add(N).ok_or("HAMT codec cursor overflow")?;
    let bytes = input
        .get(*cursor..end)
        .ok_or("HAMT codec buffer too short")?;
    let mut raw = [0u8; N];
    raw.copy_from_slice(bytes);
    *cursor = end;
    Ok(raw)
}

fn read_len_prefixed<'a>(input: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], &'static str> {
    let len = u32::from_le_bytes(read_fixed::<4>(input, cursor)?) as usize;
    let end = cursor
        .checked_add(len)
        .ok_or("HAMT codec cursor overflow")?;
    let bytes = input
        .get(*cursor..end)
        .ok_or("HAMT codec buffer too short")?;
    *cursor = end;
    Ok(bytes)
}

/// Validates the canonical ordering of a terminal collision bucket.
///
/// Collision leaves must be encoded in strictly ascending key-byte order so
/// the persisted bytes (and therefore the structural hash) cannot depend on
/// insertion order. Both the decoder and the direct verified-conversion path
/// use this, so a caller cannot bypass the check by constructing
/// [`PersistedInternalNode`] fields by hand.
pub(super) fn check_collision_key_order<K: HamtCodec, V>(
    leaves: &[(K, V)],
) -> Result<(), &'static str> {
    let mut previous: Option<Vec<u8>> = None;
    for (key, _) in leaves {
        let mut encoded = Vec::new();
        key.encode_hamt(&mut encoded);
        if previous.as_ref().is_some_and(|old| old >= &encoded) {
            return Err("MTHC keys are not in canonical order");
        }
        previous = Some(encoded);
    }
    Ok(())
}

fn decode_node_header(
    buf: &[u8],
    datamap_start: usize,
) -> Result<(u32, u32, usize, usize), &'static str> {
    let mut cursor = datamap_start;
    let datamap = u32::from_le_bytes(
        read_fixed::<4>(buf, &mut cursor).map_err(|_| "Buffer too short for datamap")?,
    );
    let nodemap = u32::from_le_bytes(
        read_fixed::<4>(buf, &mut cursor).map_err(|_| "Buffer too short for nodemap")?,
    );
    if (datamap & nodemap) != 0 {
        return Err("Datamap and nodemap overlap: node is corrupt");
    }
    let leaf_count = u32::from_le_bytes(
        read_fixed::<4>(buf, &mut cursor).map_err(|_| "Buffer too short for leaf count")?,
    ) as usize;
    let child_count = u32::from_le_bytes(
        read_fixed::<4>(buf, &mut cursor).map_err(|_| "Buffer too short for child count")?,
    ) as usize;
    let expected_leaves = datamap.count_ones() as usize;
    let expected_children = nodemap.count_ones() as usize;
    let collision_bucket = datamap == 0 && nodemap == 0 && leaf_count >= 2 && child_count == 0;
    if leaf_count != expected_leaves && !collision_bucket {
        return Err("Leaf count does not match datamap");
    }
    if child_count != expected_children {
        return Err("Child count does not match nodemap");
    }
    // A collision bucket with `n` distinct keys must consume at least `n - 1`
    // bytes of key payload (at most one key can encode to zero bytes). Reject
    // a hostile count before `decode_leaves` can spin on `u32::MAX`.
    let payload_len = buf.len().saturating_sub(cursor);
    if collision_bucket && leaf_count.saturating_sub(1) > payload_len {
        return Err("Leaf count exceeds remaining payload");
    }
    Ok((datamap, nodemap, leaf_count, child_count))
}

fn decode_leaves<K, V>(
    buf: &[u8],
    cursor: &mut usize,
    leaf_count: usize,
) -> Result<Vec<(K, V)>, &'static str>
where
    K: HamtCodec,
    V: HamtCodec,
{
    // Collision buckets may contain more than the 32 ordinary datamap slots.
    // Do not trust their persisted count as an allocation size before reading
    // the payload; truncated hostile records should fail without huge allocs.
    let mut leaves = Vec::with_capacity(leaf_count.min(32));
    for _ in 0..leaf_count {
        let key = K::decode_hamt(buf, cursor)?;
        let value = V::decode_hamt(buf, cursor)?;
        leaves.push((key, value));
    }
    Ok(leaves)
}

fn check_child_payload(
    buf: &[u8],
    cursor: usize,
    child_count: usize,
    width: usize,
) -> Result<(), &'static str> {
    let child_bytes = child_count
        .checked_mul(width)
        .ok_or("Child hash payload size overflows usize")?;
    let total_len = cursor
        .checked_add(child_bytes)
        .ok_or("Child hash payload size overflows usize")?;
    if buf.len() < total_len {
        return Err("Buffer too short for child hashes");
    }
    if buf.len() > total_len {
        return Err("Buffer contains trailing bytes");
    }
    Ok(())
}

macro_rules! impl_le_hamt_codec {
    ($($ty:ty => $len:literal),+ $(,)?) => {
        $(
            impl HamtCodec for $ty {
                #[inline]
                fn encode_hamt(&self, out: &mut Vec<u8>) {
                    out.extend_from_slice(&self.to_le_bytes());
                }

                #[inline]
                fn decode_hamt(input: &[u8], cursor: &mut usize) -> Result<Self, &'static str> {
                    Ok(Self::from_le_bytes(read_fixed::<$len>(input, cursor)?))
                }
            }
        )+
    };
}

impl_le_hamt_codec!(
    u8 => 1,
    u16 => 2,
    u32 => 4,
    u64 => 8,
    u128 => 16,
    i8 => 1,
    i16 => 2,
    i32 => 4,
    i64 => 8,
    i128 => 16,
);

impl HamtCodec for usize {
    #[inline]
    fn encode_hamt(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(*self as u64).to_le_bytes());
    }

    #[inline]
    fn decode_hamt(input: &[u8], cursor: &mut usize) -> Result<Self, &'static str> {
        usize::try_from(u64::from_le_bytes(read_fixed::<8>(input, cursor)?))
            .map_err(|_| "HAMT codec usize out of range")
    }
}

impl HamtCodec for isize {
    #[inline]
    fn encode_hamt(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(*self as i64).to_le_bytes());
    }

    #[inline]
    fn decode_hamt(input: &[u8], cursor: &mut usize) -> Result<Self, &'static str> {
        isize::try_from(i64::from_le_bytes(read_fixed::<8>(input, cursor)?))
            .map_err(|_| "HAMT codec isize out of range")
    }
}

impl HamtCodec for bool {
    #[inline]
    fn encode_hamt(&self, out: &mut Vec<u8>) {
        out.push(u8::from(*self));
    }

    #[inline]
    fn decode_hamt(input: &[u8], cursor: &mut usize) -> Result<Self, &'static str> {
        let end = cursor.checked_add(1).ok_or("HAMT codec cursor overflow")?;
        let byte = *input.get(*cursor).ok_or("HAMT codec buffer too short")?;
        *cursor = end;
        match byte {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err("HAMT codec invalid bool encoding"),
        }
    }
}

/// The bytes a key routes by.
///
/// Every [`HamtCodec`] type routes by its own encoding, so a tree's shape
/// depends only on the persisted bytes of its keys, never on a Rust `Hash`
/// implementation. A borrowed form used for lookups (`str` for `String`) must
/// produce exactly the bytes of its owned form: the same contract `Borrow`
/// places on `Hash`. Key encodings must also be injective: distinct keys must
/// not serialize to identical bytes.
pub trait HamtRoutingKey {
    /// Appends the routing bytes of `self` to `out`.
    fn encode_routing(&self, out: &mut Vec<u8>);
}

impl<T: HamtCodec> HamtRoutingKey for T {
    #[inline]
    fn encode_routing(&self, out: &mut Vec<u8>) {
        self.encode_hamt(out);
    }
}

/// A `u32` length, then the UTF-8 bytes. Every [`HamtStrCodec`] type encodes
/// through this, so owned and borrowed forms always route alike.
impl HamtRoutingKey for str {
    fn encode_routing(&self, out: &mut Vec<u8>) {
        write_len_prefixed(self.as_bytes(), out, "string too long for HAMT codec");
    }
}

/// Appends a `u32` little-endian length, then `bytes`.
fn write_len_prefixed(bytes: &[u8], out: &mut Vec<u8>, too_long: &str) {
    let len = u32::try_from(bytes.len()).expect(too_long);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
}

/// A key or value stored as a length-prefixed UTF-8 string.
///
/// Every implementor encodes through `str`, so it is byte-identical to the same
/// text as a `String` and a `&str` lookup routes exactly like it.
pub trait HamtStrCodec: Sized {
    /// The text this value encodes as.
    fn as_codec_str(&self) -> &str;

    /// Rebuilds the value from decoded text.
    ///
    /// # Errors
    /// Returns an error if the text is not a valid value of this type.
    fn from_codec_string(text: String) -> Result<Self, &'static str>;
}

impl<T: HamtStrCodec> HamtCodec for T {
    fn encode_hamt(&self, out: &mut Vec<u8>) {
        self.as_codec_str().encode_routing(out);
    }

    fn decode_hamt(input: &[u8], cursor: &mut usize) -> Result<Self, &'static str> {
        let text = String::from_utf8(read_len_prefixed(input, cursor)?.to_vec())
            .map_err(|_| "HAMT codec invalid UTF-8")?;
        Self::from_codec_string(text)
    }
}

impl HamtStrCodec for String {
    fn as_codec_str(&self) -> &str {
        self
    }

    fn from_codec_string(text: String) -> Result<Self, &'static str> {
        Ok(text)
    }
}

impl HamtStrCodec for crate::basespec::event_types::EventType {
    fn as_codec_str(&self) -> &str {
        self.as_str()
    }

    fn from_codec_string(text: String) -> Result<Self, &'static str> {
        Ok(Self::from(text))
    }
}

impl HamtCodec for Vec<u8> {
    fn encode_hamt(&self, out: &mut Vec<u8>) {
        write_len_prefixed(self, out, "byte vector too long for HAMT codec");
    }

    fn decode_hamt(input: &[u8], cursor: &mut usize) -> Result<Self, &'static str> {
        Ok(read_len_prefixed(input, cursor)?.to_vec())
    }
}

/// Fixed-width byte arrays are stored raw: `N` is part of the type, so no
/// length prefix is needed. This is the value codec for raw 32-byte event
/// reference hashes.
impl<const N: usize> HamtCodec for [u8; N] {
    #[inline]
    fn encode_hamt(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }

    #[inline]
    fn decode_hamt(input: &[u8], cursor: &mut usize) -> Result<Self, &'static str> {
        read_fixed::<N>(input, cursor)
    }
}

impl<A: HamtCodec, B: HamtCodec> HamtCodec for (A, B) {
    fn encode_hamt(&self, out: &mut Vec<u8>) {
        self.0.encode_hamt(out);
        self.1.encode_hamt(out);
    }

    fn decode_hamt(input: &[u8], cursor: &mut usize) -> Result<Self, &'static str> {
        let a = A::decode_hamt(input, cursor)?;
        let b = B::decode_hamt(input, cursor)?;
        Ok((a, b))
    }
}

/// A representation of an internal node that is safe to persist to disk.
///
/// Leaves are stored inline as `(K, V)` pairs in datamap order, while child
/// references are stored separately in nodemap order.
#[derive(Debug, PartialEq, Eq)]
pub struct PersistedInternalNode<K, V> {
    pub datamap: u32,
    pub nodemap: u32,
    pub leaves: Vec<(K, V)>,
    pub child_hashes: Vec<StructuralHash>,
}

impl<K, V> PersistedInternalNode<K, V>
where
    K: HamtCodec,
    V: HamtCodec,
{
    /// Encodes the canonical v1 representation shared by persistence and
    /// structural hashing. Keeping this in one place ensures a node's
    /// storage key commits to precisely the bytes stored under that key.
    pub(crate) fn encode_v1_parts(
        datamap: u32,
        nodemap: u32,
        leaves: &[(K, V)],
        child_hashes: &[StructuralHash],
    ) -> Vec<u8> {
        // This shape is necessarily MTHC territory: in v1, both maps clear
        // normally means an empty node, so multiple leaves with no children
        // identify a terminal collision bucket without changing the wire.
        let leaf_slots = datamap.count_ones() as usize;
        let child_slots = nodemap.count_ones() as usize;
        let collision_bucket =
            datamap == 0 && nodemap == 0 && leaves.len() > 1 && child_hashes.is_empty();
        assert!(
            leaves.len() == leaf_slots || collision_bucket,
            "leaf count must match datamap bits unless this is an MTHC bucket"
        );
        assert_eq!(
            child_hashes.len(),
            child_slots,
            "child count must match nodemap bits"
        );
        assert_eq!(datamap & nodemap, 0, "datamap and nodemap must not overlap");
        if collision_bucket {
            assert!(
                leaves.windows(2).all(|pair| {
                    let mut left = Vec::new();
                    let mut right = Vec::new();
                    pair[0].0.encode_hamt(&mut left);
                    pair[1].0.encode_hamt(&mut right);
                    left < right
                }),
                "collision leaves must be strictly ascending by encoded key bytes"
            );
        }

        let leaf_count = u32::try_from(leaves.len()).expect("too many leaves for v1 encoding");
        let child_count =
            u32::try_from(child_hashes.len()).expect("too many child hashes for v1 encoding");
        // Encode straight into the final buffer; the old body-then-copy path
        // allocated two vectors every time a node was hashed or persisted.
        let mut buf =
            Vec::with_capacity(21_usize.saturating_add(child_hashes.len().saturating_mul(32)));
        buf.extend_from_slice(HAMT_NODE_MAGIC);
        buf.push(HAMT_WIRE_VERSION);
        buf.extend_from_slice(&datamap.to_le_bytes());
        buf.extend_from_slice(&nodemap.to_le_bytes());
        buf.extend_from_slice(&leaf_count.to_le_bytes());
        buf.extend_from_slice(&child_count.to_le_bytes());
        for (key, value) in leaves {
            key.encode_hamt(&mut buf);
            value.encode_hamt(&mut buf);
        }
        for hash in child_hashes {
            buf.extend_from_slice(hash);
        }
        buf
    }

    /// Encodes the node to a dense binary format.
    ///
    /// Layout:
    /// - Magic (4 bytes): `MTHN`
    /// - Version (1 byte): `0x01`
    /// - Datamap (4 bytes, LE)
    /// - Nodemap (4 bytes, LE)
    /// - Leaf count (4 bytes, LE)
    /// - Child count (4 bytes, LE)
    /// - Inline leaves (`K`, `V` pairs in datamap order)
    /// - Child hashes (`32 * child_count` bytes in nodemap order)
    ///
    /// # Panics
    /// Panics if the payload lengths disagree with the bitmaps, if `datamap`
    /// and `nodemap` overlap, or if the payloads would overflow `usize`.
    #[must_use]
    pub fn encode_v1(&self) -> Vec<u8> {
        Self::encode_v1_parts(self.datamap, self.nodemap, &self.leaves, &self.child_hashes)
    }

    /// Decodes the node from a dense binary format.
    ///
    /// # Errors
    /// Returns an error when the version byte is invalid or the buffer is too
    /// short for the declared payload.
    pub fn decode_v1_unverified(buf: &[u8]) -> Result<Self, &'static str> {
        if buf.get(..HAMT_NODE_MAGIC.len()) != Some(HAMT_NODE_MAGIC.as_slice()) {
            return Err("Invalid HAMT node magic");
        }
        if !matches!(buf.get(4).copied(), Some(HAMT_WIRE_VERSION)) {
            return Err("Invalid version byte");
        }
        if buf.len() < 21 {
            return Err("Buffer too short for v1 header");
        }

        let (datamap, nodemap, leaf_count, child_count) = decode_node_header(buf, 5)?;

        let mut cursor = 21_usize;
        let leaves = decode_leaves::<K, V>(buf, &mut cursor, leaf_count)?;
        if datamap == 0 && nodemap == 0 && leaf_count > 1 {
            check_collision_key_order(&leaves)?;
        }

        check_child_payload(
            buf,
            cursor,
            child_count,
            core::mem::size_of::<StructuralHash>(),
        )?;

        let mut child_hashes = Vec::with_capacity(child_count);
        for i in 0..child_count {
            let start = cursor
                .checked_add(
                    i.checked_mul(core::mem::size_of::<StructuralHash>())
                        .ok_or("Child hash index overflows usize")?,
                )
                .ok_or("Child hash index overflows usize")?;
            let end = start
                .checked_add(core::mem::size_of::<StructuralHash>())
                .ok_or("Child hash index overflows usize")?;
            let mut hash = [0u8; core::mem::size_of::<StructuralHash>()];
            hash.copy_from_slice(&buf[start..end]);
            child_hashes.push(hash);
        }

        Ok(Self {
            datamap,
            nodemap,
            leaves,
            child_hashes,
        })
    }

    /// Validates this decoded node against the storage key that selected it.
    ///
    /// Persisted v1 nodes deliberately do not carry a duplicate structural
    /// hash. Callers must supply the hash used to fetch the bytes; this
    /// recomputes the node identity under `structural_key` and rejects a
    /// shape-valid node stored under the wrong key.
    ///
    /// # Errors
    /// Returns an error if the node's contents do not reproduce
    /// `expected_hash`.
    pub fn into_hamt_node_verified(
        self,
        structural_key: &[u8],
        expected_hash: StructuralHash,
    ) -> Result<crate::hamt::HamtNode<K, V>, &'static str> {
        if (self.datamap & self.nodemap) != 0 {
            return Err("PersistedInternalNode datamap and nodemap overlap");
        }
        let collision = self.datamap == 0 && self.nodemap == 0 && self.leaves.len() > 1;
        if collision {
            check_collision_key_order(&self.leaves)?;
        }
        if !collision && self.leaves.len() != self.datamap.count_ones() as usize {
            return Err("PersistedInternalNode leaf count does not match datamap");
        }
        if self.child_hashes.len() != self.nodemap.count_ones() as usize {
            return Err("PersistedInternalNode child count does not match nodemap");
        }

        let children: Vec<_> = self
            .child_hashes
            .into_iter()
            .map(crate::hamt::NodeRef::Lazy)
            .collect();
        let recomputed = crate::hamt::HamtNode::compute_structural_hash(
            structural_key,
            self.datamap,
            self.nodemap,
            &self.leaves,
            &children,
        );
        if recomputed != expected_hash {
            return Err("persisted node contents do not match expected structural hash");
        }

        Ok(crate::hamt::HamtNode {
            datamap: self.datamap,
            nodemap: self.nodemap,
            leaves: self.leaves,
            children,
            structural_hash: expected_hash,
        })
    }

    /// Decodes a v1 node and verifies it against the storage key that selected
    /// the bytes.
    ///
    /// This is the normal cold-storage load path.
    /// [`Self::decode_v1_unverified`] is only the syntactic decoder for
    /// callers that need to inspect persisted data before choosing an expected
    /// hash.
    ///
    /// # Errors
    /// Returns an error when the bytes are malformed or their recomputed
    /// structural hash does not match `expected_hash`.
    pub fn decode_v1_verified(
        buf: &[u8],
        structural_key: &[u8],
        expected_hash: StructuralHash,
    ) -> Result<crate::hamt::HamtNode<K, V>, &'static str> {
        Self::decode_v1_unverified(buf)?.into_hamt_node_verified(structural_key, expected_hash)
    }
}

impl<K: Clone, V: Clone> From<&crate::hamt::HamtNode<K, V>> for PersistedInternalNode<K, V> {
    fn from(node: &crate::hamt::HamtNode<K, V>) -> Self {
        let child_hashes = node
            .children
            .iter()
            .map(super::NodeRef::structural_hash)
            .collect();

        Self {
            datamap: node.datamap,
            nodemap: node.nodemap,
            leaves: node.leaves.clone(),
            child_hashes,
        }
    }
}
