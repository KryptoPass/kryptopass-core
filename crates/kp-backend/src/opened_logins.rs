//! Usernames and addresses of the logins already opened for the browser, while
//! the vault is open: opening one takes GnuPG about a tenth of a second, and a
//! site may have many. Passwords are never kept.
//!
//! They come from the signed versions, not from the index, and a version never
//! changes, so an entry is never out of date. Locking wipes them.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use kryptopass_app::{AppVault, Candidate};
use kryptopass_core::SensitiveText;
use kryptopass_core::vault::{ItemMeta, VersionId};

use crate::{parallel, search};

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
/// Held while opening. Taken before `OPENED`.
static ROUND: Mutex<()> = Mutex::new(());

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
    let known = || {
        let opened = opened();
        let found: Vec<Option<Arc<OpenedLogin>>> = logins
            .iter()
            .map(|(meta, _)| opened.logins.get(&meta.head).cloned())
            .collect();
        (opened.session, found)
    };
    let (_, found) = known();
    if found.iter().all(Option::is_some) {
        return found;
    }
    // Asked again meanwhile, the second one uses what the first opens.
    let _round = ROUND.lock().unwrap_or_else(PoisonError::into_inner);
    let (session, mut found) = known();
    let missing: Vec<usize> = (0..logins.len())
        .filter(|at| found[*at].is_none())
        .collect();
    if let [only] = missing[..] {
        found[only] = open(vault, logins[only], session);
        return found;
    }
    let results = parallel::each(&missing, |vault, at| open(vault, logins[*at], session));
    for (at, login) in missing.into_iter().zip(results) {
        found[at] = login.flatten();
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
