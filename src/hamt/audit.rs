//! Reachability audit for content-addressed HAMT storage.
//!
//! This module answers exactly one question, in-memory and storage-agnostic:
//! given a set of live roots and the full universe of node hashes a storage
//! backend currently holds, which of those node hashes are *not* reachable
//! from any root?
//!
//! It deliberately does not decide what to do with the answer. Root-set
//! completeness (is the caller's root list actually every live root?),
//! scan/snapshot consistency (was `universe` collected consistently with the
//! roots?), and any notion of quarantine, age cutoffs, or hard deletion are
//! the storage backend's responsibility, not this module's. Treat the
//! `unreachable` side of a [`NodeReachabilityAudit`] as a candidate list for
//! further safety checks, never as a delete list on its own.

use crate::bitmap::dense_index::{DenseIndex, IndexTooLarge};
use crate::{HashMap, HashSet};
use alloc::{sync::Arc, vec::Vec};
use core::fmt;

use crate::bitmap::Bitmap;

use super::{
    delta::{walk_reachable_node_hashes_with_placements, HamtTraversalError},
    HamtNode, StructuralHash,
};

/// [`IndexedUniverse::try_build`] was given more than `u32::MAX` distinct
/// hashes, so no dense index could be assigned to all of them.
#[derive(Debug, Clone, Copy)]
pub struct UniverseTooLarge {
    /// The number of distinct hashes counted before construction stopped.
    /// When `allocation_failed` is false, this is the true total (which
    /// exceeds `u32::MAX`). When `allocation_failed` is true, this is a
    /// partial count — the builder stopped before scanning the whole universe.
    pub distinct_count: usize,
    /// True when construction stopped because memory allocation failed.
    /// In this case, `distinct_count` is a partial count, not the true total.
    pub allocation_failed: bool,
}

impl fmt::Display for UniverseTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.allocation_failed {
            write!(
                f,
                "universe has at least {} distinct hashes (allocation failed before scanning complete), more than u32::MAX can index",
                self.distinct_count
            )
        } else {
            write!(
                f,
                "universe has {} distinct hashes, more than u32::MAX can index",
                self.distinct_count
            )
        }
    }
}

impl core::error::Error for UniverseTooLarge {}

/// A `universe` of node hashes assigned dense `u32` indexes, in the order the
/// hashes were given.
///
/// This is the compaction step a `Bitmap`-backed audit needs:
/// `StructuralHash` (32 bytes, high-entropy, not locally dense) cannot be
/// used as a bitmap index directly, so every hash in `universe` is given a
/// stable position instead. Identity always resolves back through
/// [`Self::hash_at`]/`hashes` to the full hash — the dense index is a
/// local, single-call addressing scheme, not an identifier of its own.
///
/// Backed by the crate-wide generic [`DenseIndex`] primitive (indexed type
/// `StructuralHash`, `u32` width); this wrapper keeps the hash-specific
/// [`hash_at`](Self::hash_at) naming and the [`UniverseTooLarge`] error type.
pub struct IndexedUniverse(DenseIndex<StructuralHash>);

impl From<IndexTooLarge> for UniverseTooLarge {
    fn from(err: IndexTooLarge) -> Self {
        Self {
            distinct_count: err.distinct_count,
            allocation_failed: err.allocation_failed,
        }
    }
}

impl IndexedUniverse {
    /// Assigns each hash in `universe` a dense `u32` index, first-seen order.
    /// Duplicate hashes collapse onto the same index.
    ///
    /// # Errors
    /// Returns [`UniverseTooLarge`] if `universe` contains more than
    /// `u32::MAX` distinct hashes (the bitmap audit converts `len()` to
    /// `u32` for bitmap indexing; exactly `u32::MAX` succeeds).
    pub fn try_build(
        universe: impl IntoIterator<Item = StructuralHash>,
    ) -> Result<Self, UniverseTooLarge> {
        // `bitmap_node_reachability_audit` converts `universe.len()` to `u32`
        // for bitmap indexing, so cap at `u32::MAX` — one less than
        // the raw `DenseIndex<StructuralHash>` addressable slot count.
        DenseIndex::try_build_bounded(universe, (u32::MAX as usize).saturating_add(1))
            .map(Self)
            .map_err(Into::into)
    }

    /// The number of distinct hashes indexed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True if no hashes are indexed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The dense index assigned to `hash`, if it was part of `universe`.
    #[must_use]
    pub fn index_of(&self, hash: &StructuralHash) -> Option<u32> {
        self.0.index_of(hash)
    }

    /// The full hash assigned to dense index `idx`, if in range.
    #[must_use]
    pub fn hash_at(&self, idx: u32) -> Option<StructuralHash> {
        self.0.item_at(idx as usize).copied()
    }

    /// All indexed hashes, in dense-index order.
    #[must_use]
    pub fn hashes(&self) -> &[StructuralHash] {
        self.0.items()
    }
}

/// The result of a multi-root reachability audit, expressed as
/// [`Bitmap`]s over an [`IndexedUniverse`] rather than as
/// `StructuralHash` collections.
///
/// Use this instead of [`NodeReachabilityAudit`] when the caller needs to keep
/// many audits in memory, diff them, or intersect/union them repeatedly —
/// operations `Bitmap` is built for and a `HashSet<StructuralHash>`
/// is not. `universe` is the only place `StructuralHash` identity lives;
/// `reachable`/`unreachable` are addressed purely through its dense indexes.
pub struct BitmapNodeReachabilityAudit {
    pub universe: IndexedUniverse,
    pub reachable: Bitmap,
    pub unreachable: Bitmap,
}

/// Errors from [`bitmap_node_reachability_audit`]: either the traversal itself
/// failed, or `universe` could not be given a dense index.
#[derive(Debug)]
pub enum BitmapAuditError<E> {
    /// `universe` had more than `u32::MAX` distinct hashes.
    Universe(UniverseTooLarge),
    /// The reachability walk itself failed.
    Traversal(HamtTraversalError<E>),
}

impl<E: fmt::Display> fmt::Display for BitmapAuditError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Universe(err) => write!(f, "{err}"),
            Self::Traversal(err) => write!(f, "{err}"),
        }
    }
}

impl<E> core::error::Error for BitmapAuditError<E>
where
    E: core::error::Error + fmt::Debug + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Universe(err) => Some(err),
            Self::Traversal(err) => Some(err),
        }
    }
}

impl<E> From<UniverseTooLarge> for BitmapAuditError<E> {
    fn from(err: UniverseTooLarge) -> Self {
        Self::Universe(err)
    }
}

impl<E> From<HamtTraversalError<E>> for BitmapAuditError<E> {
    fn from(err: HamtTraversalError<E>) -> Self {
        Self::Traversal(err)
    }
}

/// Partitions `universe` into reachable/unreachable [`Bitmap`]s over a
/// freshly built [`IndexedUniverse`].
///
/// Same traversal and semantics as [`node_reachability_audit`], but marks
/// directly into a `Bitmap` via `universe`'s dense index instead of
/// accumulating a `HashSet<StructuralHash>` mark set first — this is the
/// version worth using when the caller actually wants the bitmap
/// representation, not `node_reachability_audit`'s result reshaped afterward.
/// Hashes the walk reaches that are outside `universe` are not marked and never
/// materialize a bitmap entry, matching `node_reachability_audit`'s handling of
/// the same case.
///
/// # Errors
/// Returns [`BitmapAuditError::Universe`] if `universe` has more than
/// `u32::MAX` distinct hashes, or [`BitmapAuditError::Traversal`] on the
/// same conditions as [`node_reachability_audit`].
///
/// # Panics
/// Does not panic on any caller-controlled input — an oversized `universe`
/// is reported as [`BitmapAuditError::Universe`], not a panic. The
/// `u32::try_from(universe.len())` fallback below re-derives that length,
/// which [`IndexedUniverse::try_build`] (called just above it, and
/// propagated with `?` on failure) already guarantees fits.
pub fn bitmap_node_reachability_audit<K, V, F, E>(
    roots: impl IntoIterator<Item = Arc<HamtNode<K, V>>>,
    universe: impl IntoIterator<Item = StructuralHash>,
    resolver: &mut F,
) -> Result<BitmapNodeReachabilityAudit, BitmapAuditError<E>>
where
    F: FnMut(&StructuralHash) -> Result<Arc<HamtNode<K, V>>, E>,
{
    // Unreachable in practice: `IndexedUniverse::try_build` above already
    // guarantees `universe.len()` fits `u32`. Local fn (not a closure) so
    // `coverage(off)` — item-only — can mark it dead without hiding the
    // reachable code around it.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn universe_overflow<E>(universe: &IndexedUniverse) -> BitmapAuditError<E> {
        BitmapAuditError::Universe(UniverseTooLarge {
            distinct_count: universe.len(),
            allocation_failed: false,
        })
    }

    let universe = IndexedUniverse::try_build(universe)?;

    let mut reachable = Bitmap::new();
    // The placement-aware walker dedups with `checked_placements`, so hashes
    // outside `universe` need no bookkeeping here: return false to leave them
    // out of the bitmap and ignore the (already unused) mark result.
    let mut checked_placements: HashMap<StructuralHash, u64> = HashMap::default();
    for root in roots {
        walk_reachable_node_hashes_with_placements(
            &root,
            resolver,
            &mut |hash| {
                if let Some(idx) = universe.index_of(&hash) {
                    reachable.insert(idx);
                    true
                } else {
                    false
                }
            },
            &mut checked_placements,
        )
        .map_err(BitmapAuditError::Traversal)?;
    }

    let universe_len = u32::try_from(universe.len()).map_err(|_| universe_overflow(&universe))?;
    // `unreachable` is the full index range minus `reachable`; build the full
    // range as a bitmap and subtract. Call `Sub::sub` by name to sidestep clippy's
    // `arithmetic_side_effects` (a false positive for set-difference).
    let full_range: Bitmap = (0..universe_len).collect();
    let unreachable: Bitmap = core::ops::Sub::sub(full_range, &reachable);

    Ok(BitmapNodeReachabilityAudit {
        universe,
        reachable,
        unreachable,
    })
}

/// The result of a multi-root reachability audit: `universe` partitioned
/// into hashes reachable from at least one of the audited roots and hashes
/// that are not.
///
/// `reachable` is exposed (not just `unreachable`) so a caller can reuse the
/// same mark set for a second-pass confirmation check right before acting
/// on `unreachable` (e.g. `audit.reachable.contains(&hash)`), instead of
/// re-deriving it downstream as `universe - unreachable` or re-walking the
/// roots a second time.
pub struct NodeReachabilityAudit {
    /// Hashes in `universe` reachable from at least one audited root.
    pub reachable: HashSet<StructuralHash>,
    /// Hashes in `universe` reachable from none of the audited roots.
    pub unreachable: Vec<StructuralHash>,
}

/// Partitions `universe` into hashes reachable from `roots` and hashes that
/// are not.
///
/// Walks every root through the placement-aware audit walker against one
/// shared mark set and depth map, so subtrees shared between roots are walked
/// once per distinct `(node hash, depth)` placement. A repeated hash at a
/// different depth is resolved again so its placement can be validated.
/// `resolver` is therefore called at most once per placement across the audit.
///
/// `reachable` is the full mark set intersected with `universe`; nodes the
/// walk reaches that are outside `universe` (e.g. a caller's scan missed
/// them) are not included in either field.
///
/// # Errors
/// Returns [`HamtTraversalError::Resolve`] if `resolver` fails, or
/// [`HamtTraversalError::MaxDepthExceeded`] if a walk recurses past the
/// deepest depth a legitimately-built HAMT can have.
///
/// On error, the in-progress mark set may be partially populated (see
/// [`walk_reachable_node_hashes`](crate::hamt::walk_reachable_node_hashes)'s error-recovery note); this function
/// discards it and returns the error rather than a partial answer, so a
/// caller never mistakes a partial reachable set for a complete one.
pub fn node_reachability_audit<K, V, F, E>(
    roots: impl IntoIterator<Item = Arc<HamtNode<K, V>>>,
    universe: impl IntoIterator<Item = StructuralHash>,
    resolver: &mut F,
) -> Result<NodeReachabilityAudit, HamtTraversalError<E>>
where
    F: FnMut(&StructuralHash) -> Result<Arc<HamtNode<K, V>>, E>,
{
    let mut marked: HashSet<StructuralHash> = HashSet::default();
    let mut checked_placements: HashMap<StructuralHash, u64> = HashMap::default();
    for root in roots {
        walk_reachable_node_hashes_with_placements(
            &root,
            resolver,
            &mut |hash| marked.insert(hash),
            &mut checked_placements,
        )?;
    }

    let mut reachable: HashSet<StructuralHash> = HashSet::default();
    // `unreachable` is a partition of `universe`, so a hash that appears
    // multiple times in `universe` must be emitted only once -- matching the
    // dedup that `IndexedUniverse` (and thus the bitmap variant) provides.
    let mut seen_unreachable: HashSet<StructuralHash> = HashSet::default();
    let mut unreachable: Vec<StructuralHash> = Vec::new();
    for hash in universe {
        if marked.contains(&hash) {
            reachable.insert(hash);
        } else if seen_unreachable.insert(hash) {
            unreachable.push(hash);
        }
    }

    Ok(NodeReachabilityAudit {
        reachable,
        unreachable,
    })
}

/// Computes the node hashes in `universe` that are not reachable from any of
/// `roots`.
///
/// Convenience wrapper over [`node_reachability_audit`] for callers that only
/// need the candidate list; see [`NodeReachabilityAudit`] if the reachable side
/// is also useful (e.g. for a second-pass confirmation check).
///
/// # Errors
/// See [`node_reachability_audit`].
pub fn unreachable_node_hashes<K, V, F, E>(
    roots: impl IntoIterator<Item = Arc<HamtNode<K, V>>>,
    universe: impl IntoIterator<Item = StructuralHash>,
    resolver: &mut F,
) -> Result<Vec<StructuralHash>, HamtTraversalError<E>>
where
    F: FnMut(&StructuralHash) -> Result<Arc<HamtNode<K, V>>, E>,
{
    node_reachability_audit(roots, universe, resolver).map(|audit| audit.unreachable)
}
