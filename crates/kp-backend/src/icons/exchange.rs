//! The icons of the active vault for the sessions with other devices.

use std::sync::Arc;

use kp_icons::{ExchangeError, Icons, KeyId, Sealed, Storage};
use kryptopass_devices::{IconExchange, IconFuture, SealedIcons};
use kryptopass_store::IconTable;
use kryptopass_sync::Fingerprint;
use tokio::sync::watch;

use crate::vault_access;

/// For [`kryptopass_devices::SyncSessionBinding::with_icons`].
pub fn exchange() -> Arc<dyn IconExchange> {
    Arc::new(VaultIcons)
}

/// Those of the vault that is open when each message comes. While it is locked
/// nothing is asked nor answered.
struct VaultIcons;

impl IconExchange for VaultIcons {
    fn asks(&self) -> watch::Receiver<u64> {
        super::asks().subscribe()
    }

    fn request(&self) -> IconFuture<Vec<SealedIcons>> {
        let icons = super::handle();
        Box::pin(async move {
            let Some(icons) = icons else {
                return Vec::new();
            };
            let requests = icons
                .request()
                .await
                .inspect_err(|error| failed("request", error))
                .unwrap_or_default();
            requests.into_iter().filter_map(outgoing).collect()
        })
    }

    fn answer(&self, request: SealedIcons) -> IconFuture<Option<SealedIcons>> {
        let icons = super::handle();
        Box::pin(async move {
            icons?
                .answer(incoming(request))
                .await
                .inspect_err(|error| failed("answer", error))
                .ok()
                .flatten()
                .and_then(outgoing)
        })
    }

    fn accept(&self, answer: SealedIcons) -> IconFuture<()> {
        let icons = super::handle();
        Box::pin(async move {
            let answer = incoming(answer);
            let accepted = match icons {
                Some(icons) => icons.accept(answer.clone()).await,
                None => Err(ExchangeError::Locked),
            };
            match accepted {
                Err(ExchangeError::Locked) => keep_for_later(answer).await,
                Err(error) => failed("accept", &error),
                Ok(()) => {}
            }
        })
    }
}

/// The vault locked before the answer came: it is read the next time it opens.
async fn keep_for_later(answer: Sealed) {
    let kept = tokio::task::spawn_blocking(move || {
        let vault = vault_access::vault_path()?;
        let table = IconTable::open(&vault)?;
        Icons::keep_for_later(&table as &dyn Storage, &answer)?;
        anyhow::Ok(())
    });
    if !matches!(kept.await, Ok(Ok(()))) {
        tracing::warn!("icons that came while the vault was locked were lost");
    }
}

fn failed(stage: &'static str, error: &ExchangeError) {
    tracing::warn!(stage, %error, "icons not exchanged");
}

fn incoming(icons: SealedIcons) -> Sealed {
    let key = icons.key.as_bytes().iter();
    Sealed {
        key: KeyId(key.map(|byte| format!("{byte:02X}")).collect()),
        message: icons.message,
    }
}

fn outgoing(sealed: Sealed) -> Option<SealedIcons> {
    let digits = sealed.key.0.as_bytes().chunks(2);
    let key: Option<Vec<u8>> = digits
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect();
    Some(SealedIcons {
        key: Fingerprint::new(key?).ok()?,
        message: sealed.message,
    })
}
