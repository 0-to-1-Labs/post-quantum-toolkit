//! Every project name that a user can see. The prefix is `pqtk`: Post Quantum Toolkit.
//! Cargo package names and `PQTK_*` environment variable names in shell files
//! are the other places that hold the prefix.

/// The name prefix.
pub const PREFIX: &str = "pqtk";
/// The probe binary name.
pub const PROBE_BIN: &str = "pqtk-probe";
/// The monitor binary name.
pub const MONITOR_BIN: &str = "pqtk-monitor";
/// The prefix of every Prometheus metric name.
pub const METRIC_PREFIX: &str = "pqtk";
