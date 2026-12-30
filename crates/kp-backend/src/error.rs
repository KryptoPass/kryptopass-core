//! What can fail in the core, for the program that uses it.

use thiserror::Error;

use crate::process_security::ProcessSecurityError;

/// How the program ends after an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// It ends with this code.
    Code(u8),
    /// The program cannot be trusted after this: it panics, and Rust ends with 101.
    Critical,
}

/// The error of each module. A program sees only this one.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error(transparent)]
    ProcessSecurity(#[from] ProcessSecurityError),
}

impl CoreError {
    /// The core has the codes from 40 to 99; below are those of each program.
    pub fn exit(&self) -> Exit {
        match self {
            Self::ProcessSecurity(_) => Exit::Critical,
        }
    }
}
