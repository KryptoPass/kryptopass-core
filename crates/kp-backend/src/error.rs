//! What can fail in the core, for the program that uses it.

use thiserror::Error;

use crate::process_security::ProcessSecurityError;

/// The error of each module. A program sees only this one.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error(transparent)]
    ProcessSecurity(#[from] ProcessSecurityError),
}

impl CoreError {
    /// Whether the program cannot be trusted after this, so it has to stop.
    pub fn is_critical(&self) -> bool {
        match self {
            Self::ProcessSecurity(_) => true,
        }
    }

    /// The exit code. The core has from 40 to 99; below are those of each program.
    pub fn code(&self) -> u8 {
        match self {
            // The program panics with it, and this is how Rust ends then.
            Self::ProcessSecurity(_) => 101,
        }
    }
}
