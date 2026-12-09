//! Integration tests for experimental room versions and APIs.
//!
//! These assert behavior that only exists under `rezzy::unstable`; stable
//! tests stay in `tests/unit`. Tests that compare stable and experimental
//! versions (parity) stay at the boundary in `tests/unit` because they
//! exercise both sides.
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

#[path = "../utils/mod.rs"]
mod utils;

/// Parameterized tests: `cases!(body_fn: name = arg, ...)` expands to
/// `mod body_fn { #[test] fn name() { super::body_fn(arg) } ... }`, so each
/// case is reported separately (`body_fn::name`) without a proc-macro crate.
macro_rules! cases {
    ($body:ident: $($name:ident = $arg:expr),+ $(,)?) => {
        mod $body {
            #[allow(unused_imports)]
            use super::*;
            $(
                #[test]
                fn $name() {
                    super::$body($arg)
                }
            )+
        }
    };
}

mod test_auth;
mod test_causal;
mod test_causal_vectors;
mod test_cdo;
mod test_merkle;
mod test_room_version_rules;
mod test_semilattice;
mod test_state_at;
mod test_state_dag;
mod test_traversal;
mod test_v2_1_1;
