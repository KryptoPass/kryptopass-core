//! Search follows the Rust vault boundary, including when no QML observer runs.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Instant;

use anyhow::Result;
use kryptopass_app::{AppVault, VaultSearchSource};
use kryptopass_core::vault::ItemMeta;
use kryptopass_core::{Folder, FolderId, SecretId};
use kryptopass_search::{
    Limits, SearchError, SearchSession, TitleMatch, TitleRanker, query_words, sort_key,
};

use super::catalog::{self, Labels};

/// What the index was last given. Different contents mean it must be updated.
#[derive(Default, PartialEq, Eq)]
struct Catalog {
    items: Vec<(SecretId, u64)>,
    folders: Vec<(FolderId, Option<FolderId>, String)>,
}

impl Catalog {
    fn of(items: &[ItemMeta], folders: &[Folder]) -> Self {
        Self {
            items: items.iter().map(|meta| (meta.id, meta.revision)).collect(),
            folders: folders
                .iter()
                .map(|folder| (folder.id, folder.parent_id, folder.name.clone()))
                .collect(),
        }
    }
}

#[derive(Default)]
struct State {
    unlocked: bool,
    /// Grows on every lock and unlock, so a list read before one is dropped.
    epoch: u64,
    /// `None` until the index has the list of this unlock.
    catalog: Option<Catalog>,
    labels: HashMap<SecretId, Labels>,
    /// The last update failed: results may be missing.
    failed: bool,
}

/// The least specific thing a match needed, from best to worst.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MatchedBy {
    /// The title or a private field, such as the username or the address.
    Content,
    Folder,
    Kind,
}

/// Where a search looks besides the title and the private fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchScope {
    pub folders: bool,
    pub kinds: bool,
}

impl SearchScope {
    pub const ALL: Self = Self {
        folders: true,
        kinds: true,
    };
}

/// How complete the results are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SearchStatus {
    /// Private fields are still loading.
    pub building: bool,
    /// Some items cannot be searched in full.
    pub incomplete: bool,
}

/// The process's only index of the active vault. It reads the list itself;
/// the window and the bus just ask. Only the verified Rust lifecycle unlocks it.
pub struct VaultSearch {
    session: Option<SearchSession<VaultSearchSource>>,
    state: Mutex<State>,
    /// Held from reading the list to indexing it: an older list never
    /// replaces a newer one. Taken before `state`.
    refreshing: Mutex<()>,
}

pub fn vault_search() -> &'static VaultSearch {
    static SEARCH: OnceLock<VaultSearch> = OnceLock::new();
    SEARCH.get_or_init(|| VaultSearch {
        session: SearchSession::new(Limits::default())
            .inspect_err(|error| tracing::warn!(phase = "search", %error, "search not started"))
            .ok(),
        state: Mutex::new(State::default()),
        refreshing: Mutex::new(()),
    })
}

pub fn is_unlocked() -> bool {
    vault_search().state().unlocked
}

pub fn set_locked(locked: bool) {
    vault_search().set_locked(locked);
}

/// Updates the index apart from the calling thread, after the list changed.
pub fn refresh_in_background(reason: &'static str) {
    if !is_unlocked() {
        return;
    }
    let started = std::thread::Builder::new()
        .name("search-refresh".into())
        .spawn(move || {
            let refreshed = crate::vault_access::open_background()
                .and_then(|vault| vault_search().refresh(&vault, reason));
            if let Err(error) = refreshed {
                tracing::warn!(phase = "search", reason, error = %format!("{error:#}"), "search list not read");
                vault_search().state().failed = true;
            }
        });
    if let Err(error) = started {
        tracing::warn!(phase = "search", reason, %error, "search list not refreshed");
    }
}

impl VaultSearch {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_locked(&self, locked: bool) {
        if locked {
            crate::vault_access::close_index();
        }
        {
            let mut state = self.state();
            *state = State {
                unlocked: !locked,
                epoch: state.epoch.wrapping_add(1),
                ..State::default()
            };
            if let Some(session) = &self.session {
                session.lock();
                // Titles go too, not only the private fields.
                if let Err(error) = session.reconcile(Vec::new()) {
                    tracing::warn!(phase = "search", %error, "search list not cleared");
                }
                if !locked && let Some(source) = search_source() {
                    if let Err(error) = session.unlock(source) {
                        tracing::warn!(phase = "search", %error, "private search not started");
                    }
                }
            }
        }
        if locked {
            crate::opened_logins::forget();
        } else {
            crate::icons::open();
            refresh_in_background("unlock");
        }
    }

    /// Reads the vault's list and gives it to the index if it changed.
    /// Returns every item, the trash included.
    pub fn refresh(&self, vault: &AppVault, reason: &'static str) -> Result<Vec<ItemMeta>> {
        let started = Instant::now();
        let _refreshing = self
            .refreshing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let epoch = self.state().epoch;
        let items = vault.list_items()?;
        crate::icons::set_used(&items);
        let folders = vault.list_folders()?;
        let current = Catalog::of(&items, &folders);
        if self.state().catalog.as_ref() == Some(&current) {
            return Ok(items);
        }
        let records = kryptopass_app::catalog_records(&items, vault.templates());
        let labels = catalog::labels(
            &items,
            &folders,
            vault.templates(),
            &crate::vault_access::language(),
        );
        let Some(session) = &self.session else {
            return Ok(items);
        };
        let mut state = self.state();
        if !state.unlocked || state.epoch != epoch {
            tracing::info!(
                phase = "search",
                reason,
                "search list dropped: the vault was locked meanwhile"
            );
            return Ok(items);
        }
        match session.reconcile(records) {
            Ok(()) => {
                state.catalog = Some(current);
                state.labels = labels;
                state.failed = false;
                tracing::info!(
                    phase = "search",
                    reason,
                    items = items.len(),
                    folders = folders.len(),
                    elapsed_ms = started.elapsed().as_millis(),
                    "search list updated"
                );
            }
            Err(error) => {
                state.catalog = None;
                state.failed = true;
                tracing::warn!(phase = "search", reason, %error, "search list not updated");
            }
        }
        Ok(items)
    }

    /// Items matching every word of the query, each word in any place: title
    /// and private fields by any part, folder and type by the start of a word
    /// if `scope` includes them.
    pub fn matching(
        &self,
        query: &str,
        scope: SearchScope,
    ) -> Result<HashMap<SecretId, MatchedBy>, SearchError> {
        let mut found: HashMap<SecretId, MatchedBy> = self
            .indexed(query)?
            .into_iter()
            .map(|id| (id, MatchedBy::Content))
            .collect();
        let words = query_words(query);
        if words.is_empty() {
            return Ok(found);
        }
        // Words may be spread, one in the title and another in the folder.
        let by_word = words
            .iter()
            .map(|word| Ok((word.as_str(), self.indexed(word)?)))
            .collect::<Result<Vec<_>, SearchError>>()?;
        for (id, labels) in &self.state().labels {
            if found.contains_key(id) {
                continue;
            }
            let worst = by_word
                .iter()
                .try_fold(MatchedBy::Content, |worst, (word, indexed)| {
                    let place = if indexed.contains(id) {
                        MatchedBy::Content
                    } else if scope.folders && labels.folder_has(word) {
                        MatchedBy::Folder
                    } else if scope.kinds && labels.kind_has(word) {
                        MatchedBy::Kind
                    } else {
                        return None;
                    };
                    Some(worst.max(place))
                });
            if let Some(worst) = worst {
                found.insert(*id, worst);
            }
        }
        Ok(found)
    }

    fn indexed(&self, query: &str) -> Result<HashSet<SecretId>, SearchError> {
        let session = self.session.as_ref().ok_or(SearchError::Unavailable)?;
        Ok(session
            .search(query)?
            .into_iter()
            .map(|record| SecretId(uuid::Uuid::from_bytes(record)))
            .collect())
    }

    /// The `items` that match `query`: by title, best first, then by user or
    /// address, by folder and by type. Equal ones go by title, user, address
    /// and ID, so the same query always gives the same order, also after
    /// editing an item. An empty query keeps them all.
    pub fn ranked<'a>(
        &self,
        vault: &AppVault,
        query: &str,
        scope: SearchScope,
        items: impl IntoIterator<Item = &'a ItemMeta>,
    ) -> Vec<&'a ItemMeta> {
        let query = query.trim();
        let ranker = TitleRanker::new(query);
        let matching = if query.is_empty() {
            HashMap::new()
        } else {
            self.matching(query, scope).unwrap_or_else(|error| {
                tracing::warn!(phase = "search", %error, "only titles searched");
                HashMap::new()
            })
        };
        let mut chosen: Vec<((TitleMatch, MatchedBy, String), &ItemMeta)> = items
            .into_iter()
            .filter_map(|meta| {
                let title = ranker.rank(&meta.state.title);
                let place = if query.is_empty() || title != TitleMatch::Elsewhere {
                    MatchedBy::Content
                } else {
                    *matching.get(&meta.id)?
                };
                Some(((title, place, sort_key(&meta.state.title)), meta))
            })
            .collect();
        chosen.sort_by(|a, b| a.0.cmp(&b.0));
        // Only equal titles need the summary, which may open the item.
        for tied in chosen.chunk_by_mut(|a, b| a.0 == b.0) {
            if tied.len() > 1 {
                tied.sort_by_cached_key(|(_, meta)| {
                    let shown = kryptopass_app::summary_of(vault, meta).unwrap_or_default();
                    (
                        sort_key(shown.user.as_deref().unwrap_or_default()),
                        shown.domains.first().cloned().unwrap_or_default(),
                        meta.id.0,
                    )
                });
            }
        }
        chosen.into_iter().map(|(_, meta)| meta).collect()
    }

    pub fn status(&self) -> SearchStatus {
        let (unlocked, failed) = {
            let state = self.state();
            (state.unlocked, state.failed)
        };
        if !unlocked {
            return SearchStatus::default();
        }
        let coverage = self
            .session
            .as_ref()
            .and_then(|session| session.coverage().ok());
        SearchStatus {
            building: coverage.is_some_and(|coverage| coverage.active && coverage.pending > 0),
            incomplete: failed
                || coverage.is_none_or(|coverage| !coverage.active || coverage.unavailable > 0),
        }
    }

    /// Changes whenever the results of a query may have changed.
    pub fn version(&self) -> u64 {
        self.session.as_ref().map_or(0, SearchSession::version)
    }
}

/// Private values of the active vault, read only with cached passphrases.
fn search_source() -> Option<VaultSearchSource> {
    match crate::vault_access::open_session() {
        Ok(session) => Some(VaultSearchSource::new(&session)),
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "private search is unavailable");
            None
        }
    }
}
