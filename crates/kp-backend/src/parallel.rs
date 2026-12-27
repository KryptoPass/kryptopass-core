//! Opening many items at once: GnuPG takes about a tenth of a second for each.

use std::sync::atomic::{AtomicUsize, Ordering};

use kryptopass_app::AppVault;

use crate::vault_access;

/// GnuPG processes at once.
const WORKERS: usize = 4;

/// Runs `work` on each item, with a vault of the thread it runs on. The answers
/// keep the order; `None` if the vault was not available.
pub(crate) fn each<T: Sync, R: Send>(
    items: &[T],
    work: impl Fn(&AppVault, &T) -> R + Sync,
) -> Vec<Option<R>> {
    let next = AtomicUsize::new(0);
    let done = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS.min(items.len()))
            .map(|_| {
                scope.spawn(|| {
                    // A connection belongs to one thread.
                    let vault = vault_access::open_background()
                        .inspect_err(|error| tracing::warn!(%error, "vault not available"))
                        .ok()?;
                    let mut done = Vec::new();
                    loop {
                        let at = next.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(at) else {
                            return Some(done);
                        };
                        done.push((at, work(&vault, item)));
                    }
                })
            })
            .collect();
        workers
            .into_iter()
            .filter_map(|worker| worker.join().ok().flatten())
            .flatten()
            .collect::<Vec<_>>()
    });
    let mut answers: Vec<Option<R>> = items.iter().map(|_| None).collect();
    for (at, answer) in done {
        answers[at] = Some(answer);
    }
    answers
}
