//! The core's `tracing` events in Logcat, with the same rule as Desktop:
//! never secrets, keys or frames, whatever the level.

/// Sends the core's logs to Logcat under the tag `KryptoPassCore`, at
/// `info` and above (`debug` with `verbose`). Only the first call counts.
#[uniffi::export]
pub fn init_logging(verbose: bool) {
    #[cfg(target_os = "android")]
    android::init(verbose);
    #[cfg(not(target_os = "android"))]
    let _ = verbose;
}

#[cfg(target_os = "android")]
mod android {
    use std::sync::Once;

    use tracing_subscriber::{EnvFilter, prelude::*};

    static INIT: Once = Once::new();

    pub(super) fn init(verbose: bool) {
        INIT.call_once(|| {
            let filter = EnvFilter::new(if verbose { "debug" } else { "info" });
            let installed = tracing_subscriber::registry()
                .with(filter)
                .with(paranoid_android::layer("KryptoPassCore"))
                .try_init();
            if installed.is_err() {
                tracing::warn!("Another tracing subscriber was already installed");
            }
        });
    }
}
