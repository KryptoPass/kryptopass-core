//! Usernames and addresses of the logins already opened for the browser, while
//! the vault is open: opening one takes GnuPG about a tenth of a second, and a
//! site may have many. Passwords are never kept.
//!
//! They come from the signed versions, not from the index, and a version never
//! changes, so an entry is never out of date. Locking wipes them.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use kryptopass_app::{AppVault, Candidate};
use kryptopass_core::SensitiveText;
use kryptopass_core::vault::{ItemMeta, VersionId};

use crate::{search, vault_access};

/// GnuPG processes at once.
const WORKERS: usize = 4;

pub(crate) struct OpenedLogin {
    pub(crate) username: Option<SensitiveText>,
    pub(crate) urls: Vec<SensitiveText>,
}

type Opened = HashMap<VersionId, Arc<OpenedLogin>>;

static OPENED: Mutex<Option<Opened>> = Mutex::new(None);

fn opened() -> MutexGuard<'static, Option<Opened>> {
    OPENED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// On lock, once the vault already counts as locked.
pub(crate) fn forget() {
    *opened() = None;
}

/// Each login in the same order; `None` if it could not be opened.
pub(crate) fn open_all(
    vault: &AppVault,
    logins: &[(&ItemMeta, &Candidate)],
) -> Vec<Option<Arc<OpenedLogin>>> {
    let mut found: Vec<Option<Arc<OpenedLogin>>> = {
        let opened = opened();
        logins
            .iter()
            .map(|(meta, _)| opened.as_ref()?.get(&meta.head).cloned())
            .collect()
    };
    let missing: Vec<usize> = (0..logins.len())
        .filter(|at| found[*at].is_none())
        .collect();
    if let [only] = missing[..] {
        found[only] = open(vault, logins[only]);
        return found;
    }
    let next = AtomicUsize::new(0);
    let results = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS.min(missing.len()))
            .map(|_| {
                scope.spawn(|| {
                    // A connection belongs to one thread.
                    let vault = vault_access::open_background()
                        .inspect_err(|error| {
                            tracing::warn!(phase = "fill", %error, "vault not available");
                        })
                        .ok()?;
                    let mut done = Vec::new();
                    while let Some(at) = missing.get(next.fetch_add(1, Ordering::Relaxed)) {
                        done.push((*at, open(&vault, logins[*at])));
                    }
                    Some(done)
                })
            })
            .collect();
        workers
            .into_iter()
            .filter_map(|worker| worker.join().ok().flatten())
            .flatten()
            .collect::<Vec<_>>()
    });
    for (at, login) in results {
        found[at] = login;
    }
    found
}

fn open(vault: &AppVault, (meta, login): (&ItemMeta, &Candidate)) -> Option<Arc<OpenedLogin>> {
    let credentials = kryptopass_app::credentials(vault, login)
        .inspect_err(|error| tracing::warn!(phase = "fill", %error, "account not opened"))
        .ok()?;
    let login = Arc::new(OpenedLogin {
        username: credentials.username,
        urls: credentials.urls,
    });
    let mut opened = opened();
    // Checked while holding the entries: what a lock wipes does not return.
    if search::is_unlocked() {
        opened
            .get_or_insert_default()
            .insert(meta.head, Arc::clone(&login));
    }
    Some(login)
}
