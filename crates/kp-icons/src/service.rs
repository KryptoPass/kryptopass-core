//! The thread that joins the other parts. It lives as long as the vault is open.

mod queue;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

use thiserror::Error;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::{JoinSet, spawn_blocking};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::clean::{CleanError, CleanImage, Cleaner};
use crate::config::IconsConfig;
use crate::exchange::{ExchangeError, Request, Wanted};
use crate::fetch::{Candidate, FetchError, Fetcher};
use crate::freshness::Freshness;
use crate::icon::{
    CustomIcon, Host, Icon, IconRef, Image, ImageId, KeyId, Kind, SiteIcon, Timestamp, Usage,
};
use crate::memory::{Memory, Unsaved};
use crate::storage::message::{Packed, decode, encode};
use crate::storage::{BlobId, Seal, SealError, Sealed, Storage, StorageError};
use queue::{Priority, Queue};

/// What the application gives.
pub struct Parts {
    pub storage: Arc<dyn Storage>,
    pub seal: Arc<dyn Seal>,
    pub observer: Arc<dyn Observer>,
}

/// Told when an icon arrives, changes or goes.
pub trait Observer: Send + Sync {
    /// Called on the thread of the service: it must not wait.
    fn changed(&self, icons: &[IconRef]);
}

/// The icons of the open vault. Whoever opens the vault owns it.
///
/// Dropping it is locking: downloads stop, what is pending is saved and the memory
/// is wiped.
pub struct Icons {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

/// To use the icons without keeping them open: once locked, it gives nothing.
#[derive(Clone)]
pub struct IconsHandle {
    shared: Weak<Shared>,
}

struct Shared {
    /// Written by the service alone.
    memory: RwLock<Memory>,
    freshness: Freshness,
    orders: UnboundedSender<Order>,
}

#[derive(Debug, Error)]
pub enum AddError {
    #[error("the icons are locked")]
    Locked,
    #[error(transparent)]
    Image(#[from] CleanError),
    #[error(transparent)]
    Seal(#[from] SealError),
    #[error(transparent)]
    Storage(#[from] StorageError),
}

impl Icons {
    /// Starts at once. The packs are read meanwhile, and nothing is asked of a site
    /// or a device before that ends.
    pub fn open(config: IconsConfig, parts: Parts) -> Self {
        let (orders, inbox) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            memory: RwLock::new(Memory::new(config.memory.clone())),
            freshness: Freshness::new(config.freshness.clone()),
            orders,
        });
        let service = Service::new(config, parts, Arc::clone(&shared));
        let thread = std::thread::Builder::new()
            .name("icons".to_owned())
            .spawn(move || service.run(inbox))
            .inspect_err(|error| tracing::error!(%error, "no thread for the icons"))
            .ok();
        Self { shared, thread }
    }

    pub fn handle(&self) -> IconsHandle {
        IconsHandle {
            shared: Arc::downgrade(&self.shared),
        }
    }

    /// Reads the pack of a key the person just opened.
    pub fn open_key(&self, key: KeyId) {
        self.shared.order(Order::OpenKey(key));
    }

    /// Takes out what only that key may see.
    pub fn close_key(&self, key: &KeyId) {
        self.shared.order(Order::CloseKey(key.clone()));
    }

    /// Keeps what another device sent while the vault is locked.
    pub fn keep_for_later(storage: &dyn Storage, pack: &Sealed) -> Result<(), StorageError> {
        storage.add(pack).map(drop)
    }
}

impl Drop for Icons {
    fn drop(&mut self) {
        self.shared.order(Order::Close);
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                tracing::error!("the thread of the icons failed");
            }
        }
        self.shared.write().clear();
    }
}

impl IconsHandle {
    /// The image, from memory. If it is not there or it expired, it is brought in
    /// the background before the others, and [`Observer`] tells when it comes.
    pub fn get(&self, icon: &IconRef, kind: Kind) -> Option<CleanImage> {
        let shared = self.shared.upgrade()?;
        let (image, wanted) = {
            let memory = shared.read();
            let kept = memory.icon(icon);
            let wanted = match (icon, kept) {
                (IconRef::Site(_), None) => true,
                (_, Some(Icon::Site(site))) => shared.freshness.has_expired(site, Timestamp::now()),
                _ => false,
            };
            (memory.image(icon, kind), wanted)
        };
        if let (true, IconRef::Site(host)) = (wanted, icon) {
            shared.order(Order::Show(host.clone()));
        }
        image
    }

    /// Every icon the items use, after the vault opens and each time that changes.
    ///
    /// It decides what to bring, for which keys to encrypt it and what may go.
    pub fn set_used(&self, used: Vec<Usage>) {
        if let Some(shared) = self.shared.upgrade() {
            shared.order(Order::SetUsed(used));
        }
    }

    /// Any image that came in as a file. It is on disk when this ends.
    pub async fn add(&self, file: Vec<u8>, keys: Vec<KeyId>) -> Result<ImageId, AddError> {
        let file = Zeroizing::new(file);
        self.ask(|reply| Order::Add { file, keys, reply })
            .await
            .unwrap_or(Err(AddError::Locked))
    }

    /// What to ask another device for, one message per key. Empty if nothing is lacking.
    pub async fn request(&self) -> Result<Vec<Sealed>, ExchangeError> {
        self.ask(|reply| Order::Exchange(Exchange::Request { reply }))
            .await
            .unwrap_or(Err(ExchangeError::Locked))
    }

    /// Answers another device. `None` if this one has nothing of that.
    pub async fn answer(&self, request: Sealed) -> Result<Option<Sealed>, ExchangeError> {
        self.ask(|reply| Order::Exchange(Exchange::Answer { request, reply }))
            .await
            .unwrap_or(Err(ExchangeError::Locked))
    }

    /// Joins what another device answered and saves it.
    pub async fn accept(&self, pack: Sealed) -> Result<(), ExchangeError> {
        self.ask(|reply| Order::Exchange(Exchange::Accept { pack, reply }))
            .await
            .unwrap_or(Err(ExchangeError::Locked))
    }

    /// `None` if it locked before answering.
    async fn ask<T>(&self, order: impl FnOnce(oneshot::Sender<T>) -> Order) -> Option<T> {
        let (reply, answer) = oneshot::channel();
        self.shared.upgrade()?.order(order(reply));
        answer.await.ok()
    }
}

impl Shared {
    fn order(&self, order: Order) {
        // Nobody listens once it is closed, and then there is nothing to do.
        let _ = self.orders.send(order);
    }

    fn read(&self) -> RwLockReadGuard<'_, Memory> {
        self.memory.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Memory> {
        self.memory.write().unwrap_or_else(PoisonError::into_inner)
    }
}

enum Order {
    OpenKey(KeyId),
    CloseKey(KeyId),
    Show(Host),
    SetUsed(Vec<Usage>),
    Add {
        file: Zeroizing<Vec<u8>>,
        keys: Vec<KeyId>,
        reply: oneshot::Sender<Result<ImageId, AddError>>,
    },
    Exchange(Exchange),
    Close,
}

enum Exchange {
    Request {
        reply: oneshot::Sender<Result<Vec<Sealed>, ExchangeError>>,
    },
    Answer {
        request: Sealed,
        reply: oneshot::Sender<Result<Option<Sealed>, ExchangeError>>,
    },
    Accept {
        pack: Sealed,
        reply: oneshot::Sender<Result<(), ExchangeError>>,
    },
}

/// What a task brings back to the service.
enum Done {
    Loaded(KeyId, Result<Loaded, LoadError>),
    Fetched(Host, Result<Fetched, FetchError>),
    Saved {
        key: KeyId,
        joined: Vec<BlobId>,
        result: Result<BlobId, AddError>,
    },
    Cleaned {
        image: Result<Image, CleanError>,
        keys: Vec<KeyId>,
        reply: oneshot::Sender<Result<ImageId, AddError>>,
    },
    Added {
        image: Image,
        blobs: Result<Vec<(KeyId, BlobId)>, AddError>,
        reply: oneshot::Sender<Result<ImageId, AddError>>,
    },
    Asked {
        key: KeyId,
        request: Result<Request, ExchangeError>,
        reply: oneshot::Sender<Result<Option<Sealed>, ExchangeError>>,
    },
    Received {
        key: KeyId,
        icons: Result<Vec<Packed>, ExchangeError>,
        reply: oneshot::Sender<Result<(), ExchangeError>>,
    },
    Nothing,
}

struct Loaded {
    icons: Vec<Packed>,
    blobs: Vec<BlobId>,
}

#[derive(Debug, Error)]
enum LoadError {
    #[error(transparent)]
    Seal(#[from] SealError),
    #[error(transparent)]
    Storage(#[from] StorageError),
}

#[derive(Default)]
struct Fetched {
    normal: Option<Image>,
    touch: Option<Image>,
}

/// What was asked of another device.
struct Asked {
    hosts: HashSet<Host>,
    /// How long to wait for it.
    until: Instant,
    /// Those that were about to be fetched, in their order.
    line: Vec<Host>,
}

struct Service {
    config: IconsConfig,
    parts: Parts,
    shared: Arc<Shared>,
    fetcher: Fetcher,
    cleaner: Cleaner,
    queue: Queue,
    tasks: JoinSet<Done>,
    /// GnuPG attends to one at a time, so asking for more only makes a line.
    turn: Arc<Semaphore>,
    used: Vec<Usage>,
    /// The keys being read.
    loading: HashSet<KeyId>,
    /// The keys whose pack is in memory, and the blobs it is made of.
    loaded: HashMap<KeyId, Vec<BlobId>>,
    /// The keys whose pack is older than the memory.
    dirty: HashSet<KeyId>,
    saving: HashSet<KeyId>,
    save_at: Option<Instant>,
    /// The sites that did not answer: how many times in a row, and when to try again.
    failures: HashMap<Host, (u32, Timestamp)>,
    asked: Option<Asked>,
    /// What came before the memory was ready.
    waiting: Vec<Exchange>,
}

impl Service {
    fn new(config: IconsConfig, parts: Parts, shared: Arc<Shared>) -> Self {
        Self {
            fetcher: Fetcher::new(config.fetch.clone()),
            cleaner: Cleaner::new(config.clean.clone()),
            queue: Queue::new(config.service.downloads),
            config,
            parts,
            shared,
            tasks: JoinSet::new(),
            turn: Arc::new(Semaphore::new(1)),
            used: Vec::new(),
            loading: HashSet::new(),
            loaded: HashMap::new(),
            dirty: HashSet::new(),
            saving: HashSet::new(),
            save_at: None,
            failures: HashMap::new(),
            asked: None,
            waiting: Vec::new(),
        }
    }

    fn run(mut self, mut inbox: UnboundedReceiver<Order>) {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(error) => {
                tracing::error!(%error, "no runtime for the icons");
                return;
            }
        };
        runtime.block_on(async {
            self.attend(&mut inbox).await;
            self.close().await;
        });
        // A key may be waiting for its passphrase, and locking does not wait for it.
        runtime.shutdown_background();
    }

    async fn attend(&mut self, inbox: &mut UnboundedReceiver<Order>) {
        loop {
            // Orders given together are attended before starting any work.
            while let Ok(order) = inbox.try_recv() {
                if matches!(order, Order::Close) {
                    return;
                }
                self.obey(order);
            }
            self.work();
            let wake = self.wake_at();
            tokio::select! {
                order = inbox.recv() => match order {
                    None | Some(Order::Close) => return,
                    Some(order) => self.obey(order),
                },
                Some(done) = self.tasks.join_next() => match done {
                    Ok(done) => self.finish(done),
                    Err(error) => tracing::error!(panic = error.is_panic(), "an icon task failed"),
                },
                () = sleep_until(wake) => {}
            }
        }
    }

    fn obey(&mut self, order: Order) {
        match order {
            Order::OpenKey(key) => self.load(key),
            Order::CloseKey(key) => self.close_key(&key),
            Order::Show(host) => {
                if self.may_fetch(&host, Timestamp::now()) {
                    self.queue.push(host, Priority::Visible);
                }
            }
            Order::SetUsed(used) => {
                self.used = used;
                self.review();
            }
            Order::Add { file, keys, reply } => {
                let cleaner = self.cleaner.clone();
                self.tasks.spawn(async move {
                    let image = heavy(move || cleaner.custom(&file).map(Image::new)).await;
                    let image = image.unwrap_or(Err(CleanError::Damaged));
                    Done::Cleaned { image, keys, reply }
                });
            }
            Order::Exchange(exchange) => self.exchange(exchange),
            Order::Close => {}
        }
    }

    fn finish(&mut self, done: Done) {
        match done {
            Done::Loaded(key, result) => self.keep_loaded(key, result),
            Done::Fetched(host, result) => self.keep_fetched(host, result),
            Done::Saved {
                key,
                joined,
                result,
            } => self.keep_saved(key, &joined, result),
            Done::Cleaned { image, keys, reply } => self.store_custom(image, keys, reply),
            Done::Added {
                image,
                blobs,
                reply,
            } => {
                let _ = reply.send(self.keep_custom(image, blobs));
            }
            Done::Asked {
                key,
                request,
                reply,
            } => self.answer(key, request, reply),
            Done::Received { key, icons, reply } => {
                let _ = reply.send(icons.and_then(|icons| self.keep_received(&key, icons)));
            }
            Done::Nothing => {}
        }
    }

    /// Starts what is due.
    fn work(&mut self) {
        let now = Instant::now();
        if self.asked.as_ref().is_some_and(|asked| asked.until <= now) {
            self.stop_waiting();
        }
        let today = Timestamp::now();
        if self.failures.values().any(|(_, retry)| *retry <= today) {
            self.want_missing();
        }
        if self.loading.is_empty() {
            for exchange in std::mem::take(&mut self.waiting) {
                self.exchange(exchange);
            }
            while let Some(host) = self.queue.start() {
                // It was wanted before the packs were read, or another device sent it.
                if self.has_fresh(&host, today) {
                    self.queue.finish(&host);
                    continue;
                }
                tracing::debug!("a site is asked for its icon");
                let (fetcher, cleaner) = (self.fetcher.clone(), self.cleaner.clone());
                self.tasks.spawn(async move {
                    let result = fetch(&fetcher, &cleaner, &host).await;
                    Done::Fetched(host, result)
                });
            }
        }
        if self.save_at.is_some_and(|at| at <= now) {
            self.save_at = None;
            let due: Vec<_> = self.dirty.difference(&self.saving).cloned().collect();
            for key in due {
                self.save(key);
            }
        }
    }

    fn wake_at(&self) -> Option<Instant> {
        let today = Timestamp::now();
        let retry = self.failures.values().filter_map(|(_, retry)| {
            let wait = retry.0.checked_sub(today.0).filter(|wait| *wait > 0)?;
            Some(Instant::now() + Duration::from_secs(wait))
        });
        let asked = self.asked.as_ref().map(|asked| asked.until);
        retry.chain(asked).chain(self.save_at).min()
    }

    // Reading and saving

    fn load(&mut self, key: KeyId) {
        if self.loaded.contains_key(&key) || !self.loading.insert(key.clone()) {
            return;
        }
        let (storage, seal) = (
            Arc::clone(&self.parts.storage),
            Arc::clone(&self.parts.seal),
        );
        let turn = Arc::clone(&self.turn);
        self.tasks.spawn(async move {
            let of = key.clone();
            let loaded = alone(turn, move || load(&*storage, &*seal, &of)).await;
            Done::Loaded(key, loaded.unwrap_or(Err(StorageError.into())))
        });
    }

    fn keep_loaded(&mut self, key: KeyId, result: Result<Loaded, LoadError>) {
        if !self.loading.remove(&key) {
            return; // It was closed meanwhile.
        }
        let loaded = match result {
            Ok(loaded) => loaded,
            Err(error) => {
                // Without its pack nothing of this key is fetched nor saved.
                tracing::warn!(%error, "the icons of a key were not read");
                self.review(); // Those of the other keys were waiting for this one.
                return;
            }
        };
        tracing::info!(
            icons = loaded.icons.len(),
            blobs = loaded.blobs.len(),
            "icons read"
        );
        if loaded.blobs.len() > 1 {
            self.mark(HashSet::from([key.clone()]));
        }
        self.loaded.insert(key.clone(), loaded.blobs);
        let now = Timestamp::now();
        let mut changed = Vec::new();
        {
            let mut memory = self.shared.write();
            for (icon, mut keys) in loaded.icons {
                keys.push(key.clone());
                changed.extend(memory.merge([icon], &keys, now));
            }
        }
        self.tell(&changed);
        self.review();
    }

    /// The pack of `key` will be saved after a moment without changes.
    fn mark(&mut self, keys: HashSet<KeyId>) {
        if keys.is_empty() {
            return;
        }
        self.dirty.extend(keys);
        self.save_at = Some(Instant::now() + self.config.service.save_after);
    }

    fn save(&mut self, key: KeyId) {
        let Some((pack, joined)) = self.pack(&key) else {
            self.dirty.remove(&key);
            return;
        };
        self.dirty.remove(&key);
        self.saving.insert(key.clone());
        let (storage, seal) = (
            Arc::clone(&self.parts.storage),
            Arc::clone(&self.parts.seal),
        );
        let turn = Arc::clone(&self.turn);
        self.tasks.spawn(async move {
            let (of, blobs) = (key.clone(), joined.clone());
            let result = alone(turn, move || replace(&*storage, &*seal, &of, &pack, &blobs)).await;
            Done::Saved {
                key,
                joined,
                result: result.unwrap_or(Err(StorageError.into())),
            }
        });
    }

    /// The content of the pack of an open key, and the blobs it takes the place of.
    fn pack(&self, key: &KeyId) -> Option<(Zeroizing<Vec<u8>>, Vec<BlobId>)> {
        let joined = self.loaded.get(key)?.clone();
        Some((encode(&self.shared.read().visible_to(key)), joined))
    }

    fn keep_saved(&mut self, key: KeyId, joined: &[BlobId], result: Result<BlobId, AddError>) {
        self.saving.remove(&key);
        match result {
            Ok(pack) => {
                if let Some(blobs) = self.loaded.get_mut(&key) {
                    blobs.retain(|blob| !joined.contains(blob));
                    blobs.push(pack);
                }
                if self.dirty.contains(&key) && self.save_at.is_none() {
                    self.mark(HashSet::from([key]));
                }
            }
            Err(error) => {
                // The one before is still there. It goes with the next change.
                tracing::error!(%error, "the icons were not saved");
                self.dirty.insert(key);
            }
        }
    }

    /// Adds loose blobs for keys that are not open.
    fn send_loose(&mut self, loose: Vec<(KeyId, Icon)>) {
        let mut packs: HashMap<KeyId, Vec<Icon>> = HashMap::new();
        for (key, icon) in loose {
            packs.entry(key).or_default().push(icon);
        }
        for (key, icons) in packs {
            let keys = HashSet::from([key.clone()]);
            let content = encode(&icons.iter().map(|icon| (icon, &keys)).collect::<Vec<_>>());
            let (storage, seal) = (
                Arc::clone(&self.parts.storage),
                Arc::clone(&self.parts.seal),
            );
            let turn = Arc::clone(&self.turn);
            self.tasks.spawn(async move {
                let result = alone(turn, move || add(&*storage, &*seal, &key, &content)).await;
                if !matches!(result, Some(Ok(_))) {
                    tracing::error!("an icon did not reach another key");
                }
                Done::Nothing
            });
        }
    }

    fn close_key(&mut self, key: &KeyId) {
        self.loading.remove(key);
        if self.dirty.remove(key) || self.saving.contains(key) {
            self.save_now(key);
        }
        self.loaded.remove(key);
        let open = self.loaded.keys().cloned().collect();
        self.shared.write().close_key(&open);
    }

    /// On this very thread, for when what is in memory is about to go.
    fn save_now(&self, key: &KeyId) {
        let Some((pack, joined)) = self.pack(key) else {
            return;
        };
        let (storage, seal) = (&*self.parts.storage, &*self.parts.seal);
        if let Err(error) = replace(storage, seal, key, &pack, &joined) {
            tracing::error!(%error, "the last icons were not saved");
        }
    }

    async fn close(&mut self) {
        // One that is being written ends in a moment, unless a passphrase is ahead of it.
        let patience = Instant::now() + self.config.service.save_after;
        while !self.saving.is_empty() {
            match tokio::time::timeout_at(patience, self.tasks.join_next()).await {
                Ok(Some(Ok(done @ Done::Saved { .. }))) => self.finish(done),
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
        self.tasks.abort_all();
        for key in self.dirty.union(&self.saving) {
            self.save_now(key);
        }
        self.shared.write().clear();
        tracing::info!("icons closed");
    }

    // What is used and what is lacking

    /// Looks again at what the items use: whose it is, what is lacking and what may go.
    fn review(&mut self) {
        // Before the memory is ready everything would seem to be lacking.
        if !self.loading.is_empty() {
            return;
        }
        let now = Timestamp::now();
        let open = self.loaded.keys().cloned().collect();
        let used: HashSet<_> = self.used.iter().map(|usage| usage.icon.clone()).collect();
        let (Unsaved { mut packs, loose }, removed) = {
            let mut memory = self.shared.write();
            let unsaved = memory.set_used(&self.used, &open, now);
            let removed = memory.remove(|reference, icon| {
                !used.contains(reference) && self.shared.freshness.may_go(icon, now)
            });
            (unsaved, removed)
        };
        packs.extend(removed);
        packs.retain(|key| open.contains(key));
        self.mark(packs);
        self.send_loose(loose);
        self.want_missing();
    }

    fn want_missing(&mut self) {
        if !self.loading.is_empty() {
            return;
        }
        let now = Timestamp::now();
        let mut missing = Vec::new();
        let mut expired = HashSet::new();
        {
            let memory = self.shared.read();
            for usage in self.used_here() {
                match (&usage.icon, memory.icon(&usage.icon)) {
                    (IconRef::Site(host), None) => missing.push(host.clone()),
                    (IconRef::Site(host), Some(Icon::Site(site)))
                        if self.shared.freshness.has_expired(site, now) =>
                    {
                        expired.insert(host.clone());
                    }
                    _ => {}
                }
            }
        }
        // One that is no longer lacking has nothing to be tried again for.
        self.failures.retain(|host, (_, retry)| {
            *retry > now || missing.contains(host) || expired.contains(host)
        });
        for host in missing {
            if self.may_fetch(&host, now) {
                self.queue.push(host, Priority::Ahead);
            }
        }
    }

    /// The sites are asked for what the other device did not send.
    fn stop_waiting(&mut self) {
        let line = self.asked.take().map(|asked| asked.line);
        let now = Timestamp::now();
        for host in line.unwrap_or_default() {
            if self.may_fetch(&host, now) {
                self.queue.push(host, Priority::Ahead);
            }
        }
        self.want_missing();
    }

    fn has_fresh(&self, host: &Host, now: Timestamp) -> bool {
        match self.shared.read().icon(&IconRef::Site(host.clone())) {
            Some(Icon::Site(site)) => !self.shared.freshness.has_expired(site, now),
            _ => false,
        }
    }

    /// What is used by items that a key whose pack is here can open.
    fn used_here(&self) -> impl Iterator<Item = &Usage> {
        self.used
            .iter()
            .filter(|usage| usage.keys.iter().any(|key| self.loaded.contains_key(key)))
    }

    fn may_fetch(&self, host: &Host, now: Timestamp) -> bool {
        let failed = self
            .failures
            .get(host)
            .is_some_and(|(_, retry)| *retry > now);
        let asked = self
            .asked
            .as_ref()
            .is_some_and(|asked| asked.hosts.contains(host));
        !failed && !asked && !self.shared.read().is_full()
    }

    fn keep_fetched(&mut self, host: Host, result: Result<Fetched, FetchError>) {
        self.queue.finish(&host);
        let now = Timestamp::now();
        let fetched = match result {
            Ok(fetched) => fetched,
            // It may be the network of today and not the site, so it is not saved as none.
            Err(FetchError::Refused) => {
                let retry = self.shared.freshness.retry_refused_at(now);
                self.failures.insert(host, (1, retry));
                return;
            }
            Err(FetchError::Unreachable) => {
                let failures = self
                    .failures
                    .get(&host)
                    .map_or(0, |(failures, _)| *failures)
                    + 1;
                let retry = self.shared.freshness.retry_at(failures, now);
                self.failures.insert(host, (failures, retry));
                return;
            }
        };
        self.failures.remove(&host);
        let has_image = fetched.normal.is_some() || fetched.touch.is_some();
        let icon = Icon::Site(SiteIcon {
            host,
            normal: fetched.normal,
            touch: fetched.touch,
            fetched_at: now,
            ttl: self.shared.freshness.ttl(has_image),
        });
        self.keep(vec![icon]);
    }

    /// Joins icons that are not on disk yet.
    fn keep(&mut self, icons: Vec<Icon>) {
        let now = Timestamp::now();
        let mut changed = Vec::new();
        let mut packs = HashSet::new();
        for icon in icons {
            let reference = icon.reference();
            let keys: Vec<_> = self
                .used
                .iter()
                .find(|usage| usage.icon == reference)
                .map(|usage| usage.keys.iter())
                .into_iter()
                .flatten()
                .filter(|key| self.loaded.contains_key(*key))
                .cloned()
                .collect();
            changed.extend(self.shared.write().merge([icon], &keys, now));
            packs.extend(keys);
        }
        self.mark(packs);
        self.tell(&changed);
    }

    fn tell(&self, changed: &[IconRef]) {
        if !changed.is_empty() {
            self.parts.observer.changed(changed);
        }
    }

    // Images that came in as a file

    fn store_custom(
        &mut self,
        image: Result<Image, CleanError>,
        keys: Vec<KeyId>,
        reply: oneshot::Sender<Result<ImageId, AddError>>,
    ) {
        let image = match image {
            Ok(image) => image,
            Err(error) => {
                let _ = reply.send(Err(error.into()));
                return;
            }
        };
        let reference = IconRef::Custom(image.id);
        let lacking: Vec<_> = {
            let memory = self.shared.read();
            keys.into_iter()
                .filter(|key| !memory.has_key(&reference, key))
                .collect()
        };
        let (storage, seal) = (
            Arc::clone(&self.parts.storage),
            Arc::clone(&self.parts.seal),
        );
        let turn = Arc::clone(&self.turn);
        let icon = new_custom(image.clone());
        self.tasks.spawn(async move {
            let blobs = alone(turn, move || {
                let all = lacking.iter().cloned().collect();
                let content = encode(&[(&icon, &all)]);
                lacking
                    .into_iter()
                    .map(|key| {
                        let blob = add(&*storage, &*seal, &key, &content)?;
                        Ok((key, blob))
                    })
                    .collect()
            })
            .await;
            Done::Added {
                image,
                blobs: blobs.unwrap_or(Err(StorageError.into())),
                reply,
            }
        });
    }

    fn keep_custom(
        &mut self,
        image: Image,
        blobs: Result<Vec<(KeyId, BlobId)>, AddError>,
    ) -> Result<ImageId, AddError> {
        let id = image.id;
        let mut keys = Vec::new();
        for (key, blob) in blobs? {
            // The next pack of this key takes its place.
            if let Some(blobs) = self.loaded.get_mut(&key) {
                blobs.push(blob);
            }
            keys.push(key);
        }
        let changed = self
            .shared
            .write()
            .merge([new_custom(image)], &keys, Timestamp::now());
        self.tell(&changed);
        Ok(id)
    }

    // Other devices

    fn exchange(&mut self, exchange: Exchange) {
        if !self.loading.is_empty() {
            self.waiting.push(exchange);
            return;
        }
        let seal = Arc::clone(&self.parts.seal);
        let turn = Arc::clone(&self.turn);
        match exchange {
            Exchange::Request { reply } => {
                let requests = self.requests();
                self.tasks.spawn(async move {
                    let sealed = alone(turn, move || {
                        requests
                            .into_iter()
                            .map(|(key, request)| sealed(&*seal, key, &request.encode()))
                            .collect::<Result<Vec<_>, _>>()
                    });
                    let _ = reply.send(match sealed.await {
                        Some(result) => result.map_err(ExchangeError::from),
                        None => Err(ExchangeError::Locked),
                    });
                    Done::Nothing
                });
            }
            Exchange::Answer { request, reply } => {
                if !self.loaded.contains_key(&request.key) {
                    let _ = reply.send(Err(ExchangeError::Locked));
                    return;
                }
                self.tasks.spawn(async move {
                    let Sealed { key, message } = request;
                    let read = alone(turn, move || {
                        Request::decode(&Zeroizing::new(seal.open(&message)?))
                    });
                    let request = read.await.unwrap_or(Err(ExchangeError::Unreadable));
                    Done::Asked {
                        key,
                        request,
                        reply,
                    }
                });
            }
            Exchange::Accept { pack, reply } => {
                if !self.loaded.contains_key(&pack.key) {
                    let _ = reply.send(Err(ExchangeError::Locked));
                    return;
                }
                self.tasks.spawn(async move {
                    let Sealed { key, message } = pack;
                    let read = alone(turn, move || {
                        decode(&Zeroizing::new(seal.open(&message)?))
                            .map_err(|_| ExchangeError::Unreadable)
                    });
                    let icons = read.await.unwrap_or(Err(ExchangeError::Unreadable));
                    Done::Received { key, icons, reply }
                });
            }
        }
    }

    /// What is lacking or expired, each thing asked once, by one of its keys.
    fn requests(&mut self) -> Vec<(KeyId, Request)> {
        let now = Timestamp::now();
        let mut requests: HashMap<KeyId, Request> = HashMap::new();
        let mut hosts = HashSet::new();
        {
            let memory = self.shared.read();
            for usage in self.used_here() {
                let newer_than = match memory.icon(&usage.icon) {
                    None => None,
                    Some(Icon::Site(site)) if self.shared.freshness.has_expired(site, now) => {
                        Some(site.fetched_at)
                    }
                    Some(_) => continue,
                };
                if let IconRef::Site(host) = &usage.icon {
                    if self.queue.is_fetching(host) {
                        continue;
                    }
                    hosts.insert(host.clone());
                }
                let key = usage.keys.iter().find(|key| self.loaded.contains_key(*key));
                if let Some(key) = key {
                    let request = requests.entry(key.clone()).or_default();
                    request.wanted.push(Wanted {
                        icon: usage.icon.clone(),
                        newer_than,
                    });
                }
            }
        }
        // A device gets the time a site gets. Meanwhile the site is not asked.
        if !hosts.is_empty() {
            let mut line = self.asked.take().map_or_else(Vec::new, |asked| asked.line);
            line.extend(self.queue.forget(&hosts));
            let until = Instant::now() + self.config.fetch.site_timeout;
            self.asked = Some(Asked { hosts, until, line });
        }
        requests.into_iter().collect()
    }

    fn answer(
        &mut self,
        key: KeyId,
        request: Result<Request, ExchangeError>,
        reply: oneshot::Sender<Result<Option<Sealed>, ExchangeError>>,
    ) {
        let content = match request {
            Err(error) => {
                let _ = reply.send(Err(error));
                return;
            }
            Ok(request) => {
                let memory = self.shared.read();
                let icons = request.answer(&memory, &key);
                // The other device knows nothing of the other keys of an icon.
                let keys = HashSet::from([key.clone()]);
                let icons: Vec<_> = icons.into_iter().map(|icon| (icon, &keys)).collect();
                (!icons.is_empty()).then(|| encode(&icons))
            }
        };
        let Some(content) = content else {
            let _ = reply.send(Ok(None));
            return;
        };
        let (seal, turn) = (Arc::clone(&self.parts.seal), Arc::clone(&self.turn));
        self.tasks.spawn(async move {
            let pack = alone(turn, move || sealed(&*seal, key, &content)).await;
            let _ = reply.send(match pack {
                Some(pack) => pack.map(Some).map_err(ExchangeError::from),
                None => Err(ExchangeError::Locked),
            });
            Done::Nothing
        });
    }

    fn keep_received(&mut self, key: &KeyId, icons: Vec<Packed>) -> Result<(), ExchangeError> {
        if !self.loaded.contains_key(key) {
            return Err(ExchangeError::Locked);
        }
        let full = self.shared.read().is_full();
        let icons: Vec<_> = icons
            .into_iter()
            .map(|(icon, _)| icon)
            .filter(|icon| {
                let reference = icon.reference();
                let used = self
                    .used
                    .iter()
                    .any(|usage| usage.icon == reference && usage.keys.contains(key));
                used && (!full || matches!(icon, Icon::Custom(_)))
            })
            .collect();
        tracing::info!(icons = icons.len(), "icons from another device");
        self.keep(icons);
        self.stop_waiting();
        Ok(())
    }
}

fn new_custom(image: Image) -> Icon {
    Icon::Custom(CustomIcon {
        image,
        // Until the item that wants it is saved.
        unused_since: Some(Timestamp::now()),
    })
}

fn load(storage: &dyn Storage, seal: &dyn Seal, key: &KeyId) -> Result<Loaded, LoadError> {
    let mut loaded = Loaded {
        icons: Vec::new(),
        blobs: Vec::new(),
    };
    for blob in storage.read(key)? {
        let content = match seal.open(&blob.message) {
            Ok(content) => Zeroizing::new(content),
            Err(SealError::Unreadable) => {
                tracing::error!("a blob of icons cannot be read: it is left as it is");
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        match decode(&content) {
            Ok(icons) => {
                loaded.icons.extend(icons);
                loaded.blobs.push(blob.id);
            }
            Err(error) => tracing::error!(%error, "a blob of icons is left as it is"),
        }
    }
    Ok(loaded)
}

fn sealed(seal: &dyn Seal, key: KeyId, content: &[u8]) -> Result<Sealed, SealError> {
    let message = seal.seal(content, &key)?;
    Ok(Sealed { key, message })
}

fn add(
    storage: &dyn Storage,
    seal: &dyn Seal,
    key: &KeyId,
    content: &[u8],
) -> Result<BlobId, AddError> {
    Ok(storage.add(&sealed(seal, key.clone(), content)?)?)
}

fn replace(
    storage: &dyn Storage,
    seal: &dyn Seal,
    key: &KeyId,
    content: &[u8],
    joined: &[BlobId],
) -> Result<BlobId, AddError> {
    Ok(storage.replace(&sealed(seal, key.clone(), content)?, joined)?)
}

async fn fetch(fetcher: &Fetcher, cleaner: &Cleaner, host: &Host) -> Result<Fetched, FetchError> {
    let offer = fetcher.find(host).await?;
    let normal = first_good(fetcher, cleaner, &offer.normal).await;
    let touch = first_good(fetcher, cleaner, &offer.touch).await;
    // One of them is enough. Without any, what failed is worth another try.
    match (normal, touch) {
        (Ok(None), Err(error)) | (Err(error), Ok(None) | Err(_)) => Err(error),
        (normal, touch) => Ok(Fetched {
            normal: normal.unwrap_or_default(),
            touch: touch.unwrap_or_default(),
        }),
    }
}

/// The first one that turns out to be an image of use.
async fn first_good(
    fetcher: &Fetcher,
    cleaner: &Cleaner,
    candidates: &[Candidate],
) -> Result<Option<Image>, FetchError> {
    let mut unreachable = false;
    for candidate in candidates {
        match fetcher.download(candidate).await {
            Ok(Some(raw)) => {
                let cleaner = cleaner.clone();
                let image = heavy(move || cleaner.site(&raw).map(Image::new)).await;
                if let Some(Ok(image)) = image {
                    return Ok(Some(image));
                }
            }
            Ok(None) | Err(FetchError::Refused) => {}
            Err(FetchError::Unreachable) => unreachable = true,
        }
    }
    if unreachable {
        Err(FetchError::Unreachable)
    } else {
        Ok(None)
    }
}

/// Off the thread of the service. `None` if the work failed badly, as a library may
/// with a damaged image.
async fn heavy<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    spawn_blocking(work).await.ok()
}

/// The same, one at a time.
async fn alone<T: Send + 'static>(
    turn: Arc<Semaphore>,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let turn = turn.acquire_owned().await.ok()?;
    heavy(move || {
        let done = work();
        drop(turn);
        done
    })
    .await
}

async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}
