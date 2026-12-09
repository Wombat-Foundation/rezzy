//! Experimental MSC4242 State DAG implementation (State Resolution V2.2).
//!
//! This API is deliberately exposed under `rezzy::unstable::v2_1_1::msc4242`; it is
//! not part of the stable `rezzy::state` module.

pub mod dag;

use crate::basespec::rezzy_types::{HardeningOverrides, StateResVersion};

/// The V2.2 (State DAG) resolver version: V2.1.1 plus State DAG authorization.
pub const VERSION: StateResVersion = crate::unstable::v2_1_1::VERSION.derive(
    "V2_2",
    HardeningOverrides {
        state_dag_auth: Some(true),
        ..HardeningOverrides::NONE
    },
);
