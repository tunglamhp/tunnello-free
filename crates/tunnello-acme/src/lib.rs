//! Tunnello ACME DNS-01 wildcard certificate manager (Wave 2, Track A).
//!
//! This crate is a **separate-privilege** component: it is the only process
//! that ever sees the DNS API token, and it is never linked into the broker.
//! The broker only reads the installed `current/fullchain.pem` +
//! `current/privkey.pem` and reloads on the hook signal. See `docs/acme.md`
//! for the B3 token-scoping / delegation requirements and operator guide.
//!
//! Highlights:
//! - Order for `domain` + `*.domain` via DNS-01 (`instant-acme`, RFC 8555).
//! - Provider trait with Cloudflare / Porkbun adapters (plus a loopback-only
//!   Pebble challtestsrv mock for lab issuance), hard-guarded to a
//!   single TXT challenge name in a single zone.
//! - Atomic generation install (0600) + symlink swap, reload hook interface
//!   for zero-downtime broker reload, reload-pending retry marker.
//! - Renewal state machine: fail-closed when no usable certificate exists,
//!   keep serving the still-valid certificate when a renewal attempt fails,
//!   exponential backoff with full jitter, expiry warnings, `doctor` checks.
//! - Secrets only from env / 0600 files; never argv, logs, or `Debug`.

#![deny(unsafe_code)]

pub mod backoff;
mod capped_file;
pub mod cert;
pub mod config;
pub mod dns;
pub mod doctor;
pub mod driver;
pub mod error;
pub mod hook;
pub mod manager;
pub mod secret;
pub mod store;

pub use backoff::BackoffPolicy;
pub use cert::{CertInfo, ExpiryStatus};
pub use config::{AcmeConfig, Directory};
pub use dns::{
    ChallTestSrvProvider, ChallengeGuard, CloudflareProvider, DnsProvider, HyperTransport,
    PorkbunProvider, PresentedRecord,
};
pub use doctor::{doctor_check, Check, CheckStatus, DoctorInputs, DoctorReport};
pub use driver::{AcmeDriver, InstantAcmeDriver, IssuedCertificate};
pub use error::{AcmeError, Result};
pub use hook::{CommandHook, NoopHook, ReloadHook};
pub use manager::{CertManager, EnsureOutcome};
pub use secret::{SecretSource, SecretString};
pub use store::{CertPaths, CertStore};
