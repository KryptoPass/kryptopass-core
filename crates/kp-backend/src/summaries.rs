//! What the index does not have yet of the items, such as the ones just
//! received from another device: each has to be opened once.

use std::sync::{Mutex, PoisonError};

use kryptopass_app::AppVault;
use kryptopass_core::vault::ItemMeta;

use crate::{parallel, search};

/// Opens the items of `items` without a summary, only with keys gpg-agent has
/// open. Says whether the index has more than before.
///
/// Whoever comes meanwhile waits for the same round instead of opening them
/// all again: gpg-agent decrypts one at a time, so rounds only slow each other.
pub fn complete<'a>(vault: &AppVault, items: impl IntoIterator<Item = &'a ItemMeta>) -> bool {
    static ROUND: Mutex<()> = Mutex::new(());

    let is_missing = |meta: &&ItemMeta| vault.summary(meta.head).is_none();
    let mut missing: Vec<&ItemMeta> = items.into_iter().filter(is_missing).collect();
    if missing.is_empty() {
        return false;
    }
    let wanted = missing.len();
    let _round = ROUND.lock().unwrap_or_else(PoisonError::into_inner);
    missing.retain(is_missing);
    let opened = parallel::each(&missing, |vault, meta| {
        search::is_unlocked() && kryptopass_app::summary_of(vault, meta).is_ok()
    });
    let failed = opened
        .iter()
        .filter(|opened| **opened != Some(true))
        .count();
    tracing::info!(
        phase = "index",
        opened = missing.len() - failed,
        failed,
        "summaries completed"
    );
    missing.len() < wanted || failed < missing.len()
}
