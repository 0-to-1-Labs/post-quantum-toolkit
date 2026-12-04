//! The classical-fallback monitor (specs/06-fallback-monitor.md).
//!
//! It reads access log lines, counts TLS connections per key exchange class,
//! and reports which clients still use a classical group.

pub mod event;
pub mod ingest;
pub mod metrics;
pub mod privacy;
pub mod report;
pub mod store;
pub mod time;
pub mod zeek;
