//! Tunnello observability (Wave 3): metrics, health/readiness,
//! redacted structured logs and doctor checks.
//!
//! One contract across all four parts: **no tenant identity in any
//! output**. Metrics labels come from closed enums (cardinality is
//! bounded by [`metrics::MAX_SERIES`] regardless of tenant count),
//! health bodies contain only fixed check names and statuses, log
//! rendering redacts sensitive keys and scrubs secret/IP/hostname
//! shapes from free-form strings, and doctor quota input has no
//! identity field to leak.
//!
//! This crate is deliberately transport-free: broker and dashboard
//! mount `/metrics`, `/healthz` and `/readyz` on their admin surface
//! (loopback or authenticated — never public) and feed the registry
//! from their event paths. See `docs/observability.md` for the exact
//! integration contract and alert rules.

#![forbid(unsafe_code)]

pub mod doctor;
pub mod health;
pub mod logging;
pub mod metrics;

pub use doctor::{
    quota_counts, run_doctor, CertWindow, DiskSpace, DoctorCheck, DoctorInputs, DoctorReport,
    DoctorThresholds, HandshakePoolStatus, QuotaCounts, QuotaSource, QuotaUsage, StoreStatus,
};
pub use health::{CheckId, CheckStatus as HealthCheckStatus, Health, HealthBody, Lifecycle};
pub use logging::{is_sensitive_key, redact_json, redact_str, Level, LogEvent, REDACTED};
pub use metrics::{
    AuthFailureReason, CertSlotGeneration, CertSlotLabel, Component, Direction, Metrics,
    MetricsSnapshot, Protocol, QuotaState, SessionResult, StreamResult, MAX_CERT_CUSTOM_SLOTS,
    MAX_CERT_SLOT_SERIES, MAX_SERIES,
};
