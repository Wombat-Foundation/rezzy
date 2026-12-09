//! Core types, constants, and event type definitions for Matrix state resolution.

#[cfg(feature = "std")]
pub mod event_report;
pub mod event_types;
pub mod warnings;
pub mod interned_key;
pub mod rezzy_types;
pub mod room_versions;
pub mod version_props;
