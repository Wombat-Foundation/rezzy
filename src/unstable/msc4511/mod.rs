//! MSC4511C helpers.
//!
//! The target profile is `tk.nutra.msc4511.12`: room v12 state resolution
//! (V2.1) plus the MSC4511 checkpoint/event-root layer, with no State DAGs.
//! A room version that adopts MSC4511C must call these explicitly; base auth
//! does not enforce MSC4511 rules for older room versions.
//!
//! The version string is not yet recognised by the crate's room-version
//! parser; callers select `V2_1` explicitly and opt in to the checkpoint
//! helpers. See `docs/unstable_room_versions.md`.

pub mod depth;
pub mod merkle;
#[cfg(feature = "signing-consensus")]
pub mod sign_attest;
pub mod state_merkle;
