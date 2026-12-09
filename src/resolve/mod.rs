//! State resolution algorithms and pipeline primitives.

pub mod iterative;
pub mod multi;
pub mod reachability;
pub mod semilattice;
pub mod sorting;
pub mod subgraph;

// The retired CDO filter and the experimental V3 (`tk.nutra.cdo.12`) resolver
// live under `crate::unstable::v2_1_1::cdo`. They are deliberately not re-exported
// here: the `unstable` path is the contract.
pub use iterative::*;
pub use multi::*;
pub use reachability::*;
pub use semilattice::*;
pub use sorting::*;
pub use subgraph::*;
