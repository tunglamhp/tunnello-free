//! Credit-based flow-control accounting. Pure arithmetic, no I/O.
//!
//! Each stream direction starts with [`crate::INITIAL_WINDOW`] bytes of
//! credit. Sending `Data` consumes credit; the receiver grants more with
//! `WindowUpdate` as it drains its buffers. This bounds the memory a slow
//! consumer can force on either peer and prevents one slow stream from
//! head-of-line blocking the session.
//!
//! Hard caps (violations are protocol errors, session must be closed):
//! per-stream window ≤ [`crate::MAX_WINDOW`] (16 MiB); aggregate granted
//! credit across a session ≤ [`crate::MAX_SESSION_WINDOW`] (64 MiB).

use crate::{ProtoError, MAX_SESSION_WINDOW, MAX_WINDOW};

/// Sender-side view of one stream direction: how many bytes we may still
/// send before the peer grants more credit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendWindow {
    available: u32,
}

impl SendWindow {
    pub fn new(initial: u32) -> Self {
        Self {
            available: initial.min(MAX_WINDOW),
        }
    }

    pub fn available(&self) -> u32 {
        self.available
    }

    pub fn can_send(&self, bytes: u32) -> bool {
        bytes <= self.available
    }

    /// Consume credit for a `Data` payload about to be sent. Fails without
    /// changing state when credit is insufficient — the caller must wait for
    /// a `WindowUpdate` (or split the write) instead of sending anyway.
    pub fn try_consume(&mut self, bytes: u32) -> Result<(), ProtoError> {
        if bytes > self.available {
            return Err(ProtoError::WindowExhausted {
                attempted: bytes,
                available: self.available,
            });
        }
        self.available -= bytes;
        Ok(())
    }

    /// Apply a peer's `WindowUpdate`. Zero credit and grants that would push
    /// the window past [`MAX_WINDOW`] are protocol errors.
    pub fn on_window_update(&mut self, credit: u32) -> Result<(), ProtoError> {
        if credit == 0 {
            return Err(ProtoError::WindowOverflow {
                current: self.available,
                credit,
                cap: MAX_WINDOW,
            });
        }
        match self.available.checked_add(credit) {
            Some(total) if total <= MAX_WINDOW => {
                self.available = total;
                Ok(())
            }
            _ => Err(ProtoError::WindowOverflow {
                current: self.available,
                credit,
                cap: MAX_WINDOW,
            }),
        }
    }
}

/// Receiver-side view of one stream direction: how many bytes the peer may
/// still send us before it must wait for our next `WindowUpdate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecvWindow {
    available: u32,
}

impl RecvWindow {
    pub fn new(initial: u32) -> Self {
        Self {
            available: initial.min(MAX_WINDOW),
        }
    }

    pub fn available(&self) -> u32 {
        self.available
    }

    /// Account for a received `Data` payload. A peer that sends beyond its
    /// granted credit commits a protocol error; state is unchanged so the
    /// caller can log the exact violation before closing the session.
    pub fn on_data(&mut self, bytes: u32) -> Result<(), ProtoError> {
        if bytes > self.available {
            return Err(ProtoError::CreditExceeded {
                attempted: bytes,
                available: self.available,
            });
        }
        self.available -= bytes;
        Ok(())
    }

    /// Grant the peer more credit (the caller then sends a `WindowUpdate`
    /// with the same amount). Same caps as [`SendWindow::on_window_update`].
    pub fn grant(&mut self, credit: u32) -> Result<(), ProtoError> {
        if credit == 0 {
            return Err(ProtoError::WindowOverflow {
                current: self.available,
                credit,
                cap: MAX_WINDOW,
            });
        }
        match self.available.checked_add(credit) {
            Some(total) if total <= MAX_WINDOW => {
                self.available = total;
                Ok(())
            }
            _ => Err(ProtoError::WindowOverflow {
                current: self.available,
                credit,
                cap: MAX_WINDOW,
            }),
        }
    }
}

/// Aggregate accounting for credit granted across all streams of a session.
/// The receiver calls [`SessionWindow::try_grant`] before issuing any
/// `WindowUpdate` (and for each stream's initial window) and
/// [`SessionWindow::release`] as bytes are consumed / streams close, so a
/// peer opening 2048 streams cannot force unbounded buffering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionWindow {
    granted: u32,
}

impl Default for SessionWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionWindow {
    pub fn new() -> Self {
        Self { granted: 0 }
    }

    pub fn granted(&self) -> u32 {
        self.granted
    }

    pub fn remaining(&self) -> u32 {
        MAX_SESSION_WINDOW - self.granted
    }

    pub fn try_grant(&mut self, credit: u32) -> Result<(), ProtoError> {
        match self.granted.checked_add(credit) {
            Some(total) if total <= MAX_SESSION_WINDOW => {
                self.granted = total;
                Ok(())
            }
            _ => Err(ProtoError::SessionWindowExceeded {
                current: self.granted,
                credit,
            }),
        }
    }

    /// Release previously granted credit. Saturates at zero: releasing more
    /// than granted is a local accounting bug, not a peer violation, and
    /// must never wrap the counter.
    pub fn release(&mut self, bytes: u32) {
        self.granted = self.granted.saturating_sub(bytes);
    }
}
