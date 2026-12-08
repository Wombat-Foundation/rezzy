//! Experimental and non-spec code, separated by source location.
//!
//! These modules are intentionally outside the stable auth/state APIs until the
//! corresponding MSC is accepted and a room version opts in. Separation is
//! **physical, not feature-gated**: the directory is always compiled so the
//! code cannot silently drift away from the rest of the crate, and the
//! `rezzy::unstable::…` path is itself the stability marker.
//!
//! | Module | Room version / MSC | Status |
//! |---|---|---|
//! | [`cdo`] | `tk.nutra.cdo.12` (V3) | Experimental; the retired CDO filter is kept as design history. |
//! | [`msc4511`] | `tk.nutra.msc4511.12` (MSC4511C) | Experimental; base auth does not enforce it for other room versions. |
//!
//! The `V2.1.1` and `V2.2` resolver variants are still expressed as branches
//! inside the shared resolver rather than as separate modules; moving them here
//! is tracked in `docs/tech_debt.md`. See `docs/unstable_room_versions.md` for
//! the policy and the full room-version status table.

pub mod cdo;
pub mod msc4242;
pub mod msc4511;
pub mod room_versions;
pub mod v2_1_1;
