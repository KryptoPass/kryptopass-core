use std::io;

use thiserror::Error;

/// Without one of these protections, a secret in memory could end up in a file or in
/// another program.
#[derive(Debug, Error)]
pub enum ProcessSecurityError {
    #[error(transparent)]
    CoreFiles(#[from] CoreFilesError),

    #[error("other programs cannot be kept from reading this one: {0}")]
    Inspection(#[source] io::Error),
}

/// Core files are the copies of the memory that the system saves when a program crashes.
#[derive(Debug, Error)]
pub enum CoreFilesError {
    #[error("the limit of core files cannot be read: {0}")]
    ReadLimit(#[source] io::Error),

    #[error("core files cannot be turned off: {0}")]
    SetLimit(#[source] io::Error),
}
