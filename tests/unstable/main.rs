//! Integration tests for experimental room versions.
//!
//! These assert behavior that only exists under `rezzy::unstable`; stable
//! tests stay in `tests/unit`.

mod test_causal;
mod test_causal_vectors;
mod test_merkle;
mod test_state_dag;
