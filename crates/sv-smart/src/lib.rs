//! The smart-routing model: what a domain's health means, and when to act on it.
//!
//! Everything here is pure. Time is passed in as milliseconds from a clock the
//! caller chooses, and nothing in this crate touches the filesystem, the
//! network or a Windows API. Probes and `smart.json` live in other crates; this
//! is the part that has to be exhaustively testable without a machine.

pub mod hosts;
mod model;
mod validate;

pub use hosts::{block, clear, conflicts, merge, validate_names, Entry, END_MARKER, START_MARKER};
pub use model::{
    classify, direct_failure_vote, Decision, Domain, Exits, Family, LastSamples, Method, Pin,
    Profile, ProfileSlot, Sample, Smart, SmartFile, State, Thresholds, TunnelSample,
    CONSECUTIVE_EVALS, DEFAULT_INTERVAL_S, FILE_VERSION, MAX_DOMAINS, MIN_INTERVAL_S,
    MIN_RESIDENCY_MS, METHOD_BUDGET_MS, TUNNEL_RETRY_S, VERSION,
};
pub use validate::{is_http_url, validate_http_request, DomainProblem, LoadError, RequestProblem};
