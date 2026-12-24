//! Usernames and addresses of the logins already opened for the browser, while
//! the vault is open: opening one takes GnuPG about a tenth of a second, and a
//! site may have many. Passwords are never kept.
//!
//! They come from the signed versions, not from the index, and a version never
//! changes, so an entry is never out of date. Locking wipes them.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use kryptopass_app::{AppVault, Candidate};
use kryptopass_core::SensitiveText;
use kryptopass_core::vault::{ItemMeta, VersionId};

use crate::{search, vault_access};

/// GnuPG processes at once.
const WORKERS: usize = 4;

pub(crate) struct OpenedLogin {
    pub(crate) username: Option<SensitiveText>,
    pub(crate) email: Option<SensitiveText>,
    pub(crate) urls: Vec<SensitiveText>,
}

#[derive(Default)]
struct Opened {
    /// Grows on every lock, so what was being opened before it is not kept.
    session: u64,
    logins: HashMap<VersionId, Arc<OpenedLogin>>,
}

static OPENED: LazyLock<Mutex<Opened>> = LazyLock::new(Mutex::default);

fn opened() -> MutexGuard<'static, Opened> {
    OPENED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// On lock, once the vault already counts as locked.
pub(crate) fn forget() {
    let mut opened = opened();
    opened.session += 1;
    opened.logins.clear();
}

/// Each login in the same order; `None` if it could not be opened.
pub(crate) fn open_all(
    vault: &AppVault,
    logins: &[(&ItemMeta, &Candidate)],
) -> Vec<Option<Arc<OpenedLogin>>> {
    let (session, mut found): (u64, Vec<Option<Arc<OpenedLogin>>>) = {
        let opened = opened();
        let known = logins
            .iter()
            .map(|(meta, _)| opened.logins.get(&meta.head).cloned())
            .collect();
        (opened.session, known)
    };
    let missing: Vec<usize> = (0..logins.len())
        .filter(|at| found[*at].is_none())
        .collect();
    if let [only] = missing[..] {
        found[only] = open(vault, logins[only], session);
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
                        done.push((*at, open(&vault, logins[*at], session)));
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

fn open(
    vault: &AppVault,
    (meta, login): (&ItemMeta, &Candidate),
    session: u64,
) -> Option<Arc<OpenedLogin>> {
    let credentials = kryptopass_app::credentials(vault, login)
        .inspect_err(|error| tracing::warn!(phase = "fill", %error, "account not opened"))
        .ok()?;
    let login = Arc::new(OpenedLogin {
        username: credentials.username,
        email: credentials.email,
        urls: credentials.urls,
    });
    let mut opened = opened();
    // Checked while holding the entries: what a lock wipes does not return.
    if opened.session == session && search::is_unlocked() {
        opened.logins.insert(meta.head, Arc::clone(&login));
    }
    Some(login)
}
