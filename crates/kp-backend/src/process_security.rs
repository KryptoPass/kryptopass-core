//! What keeps the memory of this process from others: no core files, and no other
//! program looking inside. It changes only this process, not GnuPG Agent nor the system.

mod error;

pub use error::{CoreFilesError, ProcessSecurityError};

#[cfg(target_os = "linux")]
use std::io;

use crate::CoreError;

/// Turns off core files. It goes before Qt, and also during the registration of the
/// desktop identity, which needs a process that others can read.
#[cfg(target_os = "linux")]
pub fn prepare() -> Result<(), CoreError> {
    turn_off_core_files().map_err(ProcessSecurityError::from)?;
    Ok(())
}

/// Also keeps other programs from reading this one. It goes before anything opens a secret.
#[cfg(target_os = "linux")]
pub fn initialize() -> Result<(), CoreError> {
    prepare()?;
    forbid_inspection()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn forbid_inspection() -> Result<(), ProcessSecurityError> {
    // SAFETY: PR_SET_DUMPABLE takes a scalar boolean and no pointer arguments.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(ProcessSecurityError::Inspection(io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn turn_off_core_files() -> Result<(), CoreFilesError> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a writable rlimit and remains alive for the call.
    if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) } != 0 {
        return Err(CoreFilesError::ReadLimit(io::Error::last_os_error()));
    }
    limit.rlim_cur = 0;
    // Preserve the administrator's hard limit; never raise any limit.
    // SAFETY: `limit` is initialized and remains alive for the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
        return Err(CoreFilesError::SetLimit(io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn prepare() -> Result<(), CoreError> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn initialize() -> Result<(), CoreError> {
    tracing::info!("Process dump restrictions are not implemented on this platform");
    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/process_security.rs"]
mod tests;
