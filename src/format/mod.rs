//! Tool-facing output formats built on the core hashing rules.
//!
//! - [`event_report`]: per-event ID / content-hash reports for JSONL files,
//!   shared by the CLI and the C ABI.

#[cfg(feature = "std")]
pub mod event_report;
