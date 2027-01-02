//! Local classification, JSON-safe redaction and optional loopback analysis.
//! This crate has no Nexus runtime dependency. Hosts own policy selection and I/O.

pub mod classifier;
pub mod combine;
pub mod credentials;
pub mod enforce;
mod json_layout;
pub mod personal;
#[cfg(feature = "presidio")]
pub mod presidio;
pub mod rules;

pub use classifier::{
    Classification, Confidence, EgressClassifier, EgressRequest, Finding, FindingKind,
};
pub use combine::AllOf;
pub use credentials::CredentialRules;
pub use enforce::{redact, Action, GatePolicy, Redacted};
pub use personal::PersonalIdentifiers;
pub use rules::DeterministicRules;
