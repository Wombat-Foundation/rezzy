//! Structural hashing and state-group identity for HAMT nodes.

/// A 256-bit structural hash for HAMT nodes.
///
/// This is a local storage/cache key used to skip identical subtrees within a
/// caller-selected structural-key namespace; it is not a wire format. The
/// structural key is included in both node identity and routing, so callers
/// using distinct per-room keys intentionally produce disjoint node hashes.
///
/// The structural key separates the caller-selected namespaces and is included
/// in both routing and node identity. Its public nature does not raise the
/// cost of a collision within a namespace, so a full 256-bit digest is retained
/// to provide a 128-bit generic collision-security margin.
///
/// # Threat model
///
/// The `structural_key` is the room's `room_id`: fully public, not a secret,
/// and known in advance to anyone who can address the room. This is safe for
/// HAMT routing because:
///
/// - **BLAKE3 is collision-resistant** at 128-bit security. Targeting a fixed
///   key's prefix of k levels costs about `2^(5k)` hash evaluations; finding
///   any colliding pair costs about `2^(5k/2)`. Even k = 10 (2^50 for a fixed
///   target) only causes O(depth) slowdown — the tree still terminates.
/// - Full-depth collisions are stored in a terminal collision bucket: routing
///   remains bounded by `HAMT_MAX_DEPTH`, though the bucket's leaf count is not
///   capped and is bounded only by the number of colliding entries.
///
/// The threat model assumes the structural key is per-room (`room_id`), so
/// precomputed collisions for one room cannot be transferred to another.
/// Because the key is public and fixed to `room_id`, an attacker can precompute
/// shallow collisions against a known room. That residual cost (seconds of
/// compute for a handful of extra tree levels) is bounded and accepted;
/// defending against deliberate depth spam within a single room is an admission
/// / rate-limiting concern at the homeserver level.
pub type StructuralHash = [u8; 32];

/// A 32-byte state-group identifier derived from the full root lattice.
///
/// This is the cross-server, deduplicable identifier for a resolved root. It
/// must not be confused with the local-only `StructuralHash`.
pub type StateGroupId = [u8; 32];

/// Current codec version (1 = dense format with 32-byte BLAKE3 structural hashes).
pub const HAMT_CODEC_VERSION: u8 = 1;
/// Current routing version (1 = full keyed structural hash routing).
pub const HAMT_ROUTING_VERSION: u8 = 1;

/// Why a JSON document is not a valid [`RootHandle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootHandleJsonError {
    /// The document is not a JSON object.
    NotAnObject,
    /// A required field is missing or has the wrong shape.
    InvalidField(&'static str),
    /// A codec or routing version is well-formed but unsupported.
    UnsupportedVersion {
        /// The metadata field containing the unsupported version.
        field: &'static str,
        /// The unsupported version byte.
        version: u8,
    },
}

/// A resolved root handle carrying the local structural hash, global state-group identifier,
/// and explicit codec/routing version metadata.
///
/// # Persistence contract
///
/// `RootHandle` is designed for **JSON persistence only**. Its `[u8; 32]` fields
/// map naturally to JSON number arrays. `codec_version` and `routing_version`
/// are required when reading; unknown versions are rejected rather than
/// reinterpreted. Missing `routing_params` defaults to zero for the initial
/// routing format.
///
/// **Do not use bincode or other positional binary formats** with this struct.
/// The field layout has changed since initial design (`StructuralHash` widened from
/// `[u8; 16]` to `[u8; 32]`, version fields were prepended), and bincode's
/// position-dependent decoding would silently misparse legacy payloads. If binary
/// persistence is needed, use a versioned envelope with an explicit format tag.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RootHandle {
    pub codec_version: u8,
    pub routing_version: u8,
    pub routing_params: [u8; 4],
    pub structural_hash: StructuralHash,
    pub state_group_id: StateGroupId,
}

impl RootHandle {
    /// Serializes to the JSON persistence form (byte arrays as number arrays).
    #[must_use]
    pub fn to_json(&self) -> rezzy_json::Value {
        fn bytes(b: &[u8]) -> rezzy_json::Value {
            rezzy_json::Value::Array(
                b.iter()
                    .map(|x| rezzy_json::Value::from(u64::from(*x)))
                    .collect(),
            )
        }
        rezzy_json::json!({
            "codec_version": u64::from(self.codec_version),
            "routing_version": u64::from(self.routing_version),
            "routing_params": bytes(&self.routing_params),
            "structural_hash": bytes(&self.structural_hash),
            "state_group_id": bytes(&self.state_group_id),
        })
    }

    /// Reads the JSON persistence form.
    ///
    /// `codec_version` and `routing_version` are required and must match a
    /// version this reader supports. Documents written before those fields
    /// existed are not accepted. Missing `routing_params` default to zero.
    ///
    /// # Errors
    /// Returns an error if the value is not an object, a field is missing or
    /// malformed, or a codec/routing version is unsupported.
    pub fn from_json(value: &rezzy_json::Value) -> Result<Self, RootHandleJsonError> {
        fn byte_array<const N: usize>(
            value: &rezzy_json::Value,
            name: &'static str,
        ) -> Result<[u8; N], RootHandleJsonError> {
            let items = value
                .as_array()
                .filter(|a| a.len() == N)
                .ok_or(RootHandleJsonError::InvalidField(name))?;
            let mut out = [0_u8; N];
            for (slot, item) in out.iter_mut().zip(items) {
                *slot = item
                    .as_u64()
                    .and_then(|v| u8::try_from(v).ok())
                    .ok_or(RootHandleJsonError::InvalidField(name))?;
            }
            Ok(out)
        }
        fn version(
            value: &rezzy_json::Value,
            name: &'static str,
            supported: u8,
        ) -> Result<u8, RootHandleJsonError> {
            let version = value
                .get(name)
                .ok_or(RootHandleJsonError::InvalidField(name))?
                .as_u64()
                .and_then(|v| u8::try_from(v).ok())
                .ok_or(RootHandleJsonError::InvalidField(name))?;
            if version != supported {
                return Err(RootHandleJsonError::UnsupportedVersion {
                    field: name,
                    version,
                });
            }
            Ok(version)
        }
        if value.as_object().is_none() {
            return Err(RootHandleJsonError::NotAnObject);
        }
        let required = |name: &'static str| {
            value
                .get(name)
                .ok_or(RootHandleJsonError::InvalidField(name))
        };
        Ok(Self {
            codec_version: version(value, "codec_version", HAMT_CODEC_VERSION)?,
            routing_version: version(value, "routing_version", HAMT_ROUTING_VERSION)?,
            routing_params: match value.get("routing_params") {
                Some(v) => byte_array(v, "routing_params")?,
                None => [0; 4],
            },
            structural_hash: byte_array(required("structural_hash")?, "structural_hash")?,
            state_group_id: byte_array(required("state_group_id")?, "state_group_id")?,
        })
    }

    /// Builds a root handle with the current codec and v1 routing from a precomputed
    /// structural hash and a state lattice.
    #[must_use]
    pub fn from_lthash(
        structural_hash: StructuralHash,
        lattice: &crate::incremental::LtHash,
    ) -> Self {
        Self::with_versions(
            HAMT_CODEC_VERSION,
            HAMT_ROUTING_VERSION,
            [0; 4],
            structural_hash,
            lattice,
        )
    }

    /// Builds a root handle with explicit codec and routing versioning.
    #[must_use]
    pub fn with_versions(
        codec_version: u8,
        routing_version: u8,
        routing_params: [u8; 4],
        structural_hash: StructuralHash,
        lattice: &crate::incremental::LtHash,
    ) -> Self {
        Self {
            codec_version,
            routing_version,
            routing_params,
            structural_hash,
            state_group_id: state_group_id_from_lthash(lattice),
        }
    }
}

/// The structural-key-prefixed BLAKE3 builder.
///
/// BLAKE3's digest is a fixed 32 bytes, which is the width the persisted
/// structural hash already used, so there is no truncation step and no
/// parameterized digest type to carry around.
pub(crate) struct StructuralHashBuilder(blake3::Hasher);

impl StructuralHashBuilder {
    /// Starts a hasher domain-separated by the length-prefixed structural key.
    pub(crate) fn new(key: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&(key.len() as u64).to_le_bytes());
        hasher.update(key);
        Self(hasher)
    }

    /// Absorbs `bytes` into the hash.
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    /// Finishes the hash and returns the 32-byte structural hash.
    pub(crate) fn finalize(self) -> StructuralHash {
        *self.0.finalize().as_bytes()
    }
}

/// Computes the 32-byte state-group identifier from the full resolved lattice.
///
/// This uses the `LtHash` digest, which is `BLAKE3(lattice)`.
#[must_use]
pub fn state_group_id_from_lthash(lattice: &crate::incremental::LtHash) -> StateGroupId {
    lattice.digest()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_root_handle_hashable() {
        let handle = RootHandle {
            codec_version: HAMT_CODEC_VERSION,
            routing_version: HAMT_ROUTING_VERSION,
            routing_params: [0; 4],
            structural_hash: [1; 32],
            state_group_id: [2; 32],
        };
        let mut set = HashSet::new();
        set.insert(handle.clone());
        assert!(set.contains(&handle));
    }

    #[test]
    fn root_handle_json_round_trips() {
        let handle = RootHandle {
            codec_version: 1,
            routing_version: 1,
            routing_params: [1, 2, 3, 4],
            structural_hash: [7; 32],
            state_group_id: [9; 32],
        };
        assert!(RootHandle::from_json(&handle.to_json()).unwrap() == handle);
    }

    #[test]
    fn root_handle_json_requires_version_metadata() {
        let legacy = rezzy_json::Value::parse(&std::format!(
            r#"{{"structural_hash":{:?},"state_group_id":{:?}}}"#,
            [1; 32],
            [2; 32]
        ))
        .unwrap();
        assert!(matches!(
            RootHandle::from_json(&legacy),
            Err(RootHandleJsonError::InvalidField("codec_version"))
        ));

        let mut missing_routing = RootHandle {
            codec_version: HAMT_CODEC_VERSION,
            routing_version: HAMT_ROUTING_VERSION,
            routing_params: [0; 4],
            structural_hash: [1; 32],
            state_group_id: [2; 32],
        }
        .to_json();
        missing_routing
            .as_object_mut()
            .unwrap()
            .remove("routing_version");
        assert!(matches!(
            RootHandle::from_json(&missing_routing),
            Err(RootHandleJsonError::InvalidField("routing_version"))
        ));

        assert!(RootHandle::from_json(&rezzy_json::json!([])).is_err());
    }

    #[test]
    fn root_handle_json_rejects_unknown_versions() {
        let mut unknown_codec = RootHandle {
            codec_version: 1,
            routing_version: 1,
            routing_params: [0; 4],
            structural_hash: [1; 32],
            state_group_id: [2; 32],
        }
        .to_json();
        unknown_codec["codec_version"] = rezzy_json::Value::from(u64::from(u8::MAX));
        assert!(matches!(
            RootHandle::from_json(&unknown_codec),
            Err(RootHandleJsonError::UnsupportedVersion {
                field: "codec_version",
                version: u8::MAX,
            })
        ));

        let mut unknown_routing = RootHandle {
            codec_version: 1,
            routing_version: 1,
            routing_params: [0; 4],
            structural_hash: [1; 32],
            state_group_id: [2; 32],
        }
        .to_json();
        unknown_routing["routing_version"] = rezzy_json::Value::from(u64::from(u8::MAX));
        assert!(matches!(
            RootHandle::from_json(&unknown_routing),
            Err(RootHandleJsonError::UnsupportedVersion {
                field: "routing_version",
                version: u8::MAX,
            })
        ));
    }

    #[test]
    fn root_handle_json_rejects_negative_versions() {
        let mut negative = RootHandle {
            codec_version: HAMT_CODEC_VERSION,
            routing_version: HAMT_ROUTING_VERSION,
            routing_params: [0; 4],
            structural_hash: [1; 32],
            state_group_id: [2; 32],
        }
        .to_json();
        negative["codec_version"] = rezzy_json::Value::from(-1_i64);
        assert!(matches!(
            RootHandle::from_json(&negative),
            Err(RootHandleJsonError::InvalidField("codec_version"))
        ));
    }
}
