//! Reactive view of the gpg-agent passphrase cache.
//!
//! gpg-agent has no push events for cache expiry: it runs its own
//! housekeeping. This crate keeps one actor that owns the Assuan connection,
//! combines explicit nudges, filesystem watches and adaptive polling, and
//! publishes immutable snapshots through [`tokio::sync::watch`]. A snapshot is
//! fail-closed: when the agent cannot be reached every key is reported as
//! locked.

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use kryptopass_openpgp::{
    AgentCacheError, AgentCachePort, GpgAgentCache, KeyCacheSnapshot, KeyLockState, KeyStatus,
    Keygrip,
};
use tokio::sync::{Notify, mpsc, oneshot, watch};

/// How often to look while at least one key is cached.
const UNLOCKED_POLL: Duration = Duration::from_millis(2_500);
/// Relaxed polling when every key is locked but someone is subscribed.
const LOCKED_POLL: Duration = Duration::from_secs(12);
/// Commands waiting for the actor.
const COMMAND_CAPACITY: usize = 16;
/// Coalesce bursty inotify/nudge events before querying the agent again.
const NUDGE_DEBOUNCE: Duration = Duration::from_millis(75);

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeySyncError {
    #[error("the key state synchronizer is no longer running")]
    Closed,
    #[error(transparent)]
    Agent(#[from] AgentCacheError),
}

/// A clonable handle to the actor and its latest snapshot.
#[derive(Clone)]
pub struct KeyStateSync {
    inner: Arc<Inner>,
}

struct Inner {
    tx: watch::Sender<KeyCacheSnapshot>,
    commands: mpsc::Sender<Command>,
    nudge: Arc<Notify>,
    stop: Arc<StopSignal>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        // The watcher blocks in `poll(-1)`; the eventfd wakes it immediately.
        self.stop.signal();
        let _ = self.commands.try_send(Command::Shutdown);
        self.nudge.notify_one();
    }
}

/// Wakes the watcher without a periodic timeout. `eventfd` is Linux-only;
/// elsewhere a short poll timeout still notices the flag.
struct StopSignal {
    flag: AtomicBool,
    #[cfg(target_os = "linux")]
    event: Option<std::os::fd::OwnedFd>,
}

impl StopSignal {
    fn new() -> Self {
        #[cfg(target_os = "linux")]
        let event = {
            use std::os::fd::FromRawFd;
            // SAFETY: eventfd takes only scalars and has no preconditions.
            let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            // SAFETY: `fd` is a fresh descriptor from a successful eventfd that
            // nothing else owns; OwnedFd becomes its only owner and closes it.
            (fd >= 0).then(|| unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
        };
        Self {
            flag: AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            event,
        }
    }

    fn signal(&self) {
        self.flag.store(true, Ordering::Relaxed);
        #[cfg(target_os = "linux")]
        if let Some(event) = &self.event {
            use std::os::fd::AsRawFd;
            let value = 1_u64;
            // SAFETY: a valid eight-byte buffer for an eventfd write.
            let _ = unsafe {
                libc::write(
                    event.as_raw_fd(),
                    (&value as *const u64).cast(),
                    std::mem::size_of::<u64>(),
                )
            };
        }
    }

    fn is_stopped(&self) -> bool {
        self.flag.load(Ordering::Relaxed)
    }

    #[cfg(target_os = "linux")]
    fn event_fd(&self) -> Option<std::os::fd::RawFd> {
        use std::os::fd::AsRawFd;
        self.event.as_ref().map(AsRawFd::as_raw_fd)
    }
}

enum Command {
    LockKey(Keygrip, oneshot::Sender<Result<(), AgentCacheError>>),
    LockAll(oneshot::Sender<Result<(), AgentCacheError>>),
    Shutdown,
}

impl KeyStateSync {
    /// Starts on the current Tokio runtime. Panics outside a runtime; use
    /// [`Self::start_on`] from Qt/C++ threads that only hold a runtime handle.
    pub fn start<P>(port: P) -> Self
    where
        P: AgentCachePort + 'static,
    {
        Self::start_on(&tokio::runtime::Handle::current(), port)
    }

    /// Starts on an explicit runtime handle. The first snapshot is fail-closed
    /// and becomes accurate after the actor's first refresh.
    pub fn start_on<P>(handle: &tokio::runtime::Handle, port: P) -> Self
    where
        P: AgentCachePort + 'static,
    {
        let paths = port.watch_paths();
        let port = Arc::new(port);
        let initial = KeyCacheSnapshot::default();
        let (tx, _first_receiver) = watch::channel(initial);
        let (commands, command_rx) = mpsc::channel(COMMAND_CAPACITY);
        let nudge = Arc::new(Notify::new());
        let stop = Arc::new(StopSignal::new());
        let inner = Arc::new(Inner {
            tx: tx.clone(),
            commands,
            nudge: Arc::clone(&nudge),
            stop: Arc::clone(&stop),
        });
        handle.spawn(actor(port, tx, command_rx, Arc::clone(&nudge)));
        spawn_watcher(paths, nudge, stop);
        Self { inner }
    }

    /// Starts with the agent socket for this environment. The actor still
    /// starts when no agent is running; it reports the agent as unreachable.
    pub fn start_default() -> Result<Self, KeySyncError> {
        Self::start_default_on(&tokio::runtime::Handle::current())
    }

    /// [`Self::start_default`] on an explicit runtime handle.
    pub fn start_default_on(handle: &tokio::runtime::Handle) -> Result<Self, KeySyncError> {
        let port = GpgAgentCache::from_env()?;
        Ok(Self::start_on(handle, port))
    }

    /// Reads the latest snapshot without I/O or blocking. The map is cloned,
    /// but the key set is the vault's small subkey list.
    pub fn snapshot(&self) -> KeyCacheSnapshot {
        self.inner.tx.borrow().clone()
    }

    /// The state of one key; missing keys (including an unreachable agent)
    /// are reported as [`KeyLockState::Locked`].
    pub fn state(&self, keygrip: &Keygrip) -> KeyLockState {
        self.inner
            .tx
            .borrow()
            .keys
            .get(keygrip)
            .map_or(KeyLockState::Locked, |status| status.state)
    }

    /// Whether gpg-agent currently caches this key's passphrase. This is not
    /// `true` for [`KeyLockState::Unprotected`] or smartcards: those are
    /// reported by [`Self::state`] instead.
    pub fn is_unlocked(&self, keygrip: &Keygrip) -> bool {
        self.state(keygrip) == KeyLockState::Unlocked
    }

    pub fn any_unlocked(&self, keygrips: &[Keygrip]) -> bool {
        let snapshot = self.inner.tx.borrow();
        keygrips.iter().any(|keygrip| {
            snapshot
                .keys
                .get(keygrip)
                .is_some_and(|status| status.state == KeyLockState::Unlocked)
        })
    }

    /// Receives the current snapshot immediately and every real change after.
    pub fn subscribe(&self) -> KeyStateSubscription {
        let rx = self.inner.tx.subscribe();
        // A new subscriber changes the polling rate from "off" to adaptive.
        self.inner.nudge.notify_one();
        KeyStateSubscription { rx }
    }

    /// Wakes only when the state of one of `keygrips` really changes.
    pub fn subscribe_keys(&self, keygrips: Vec<Keygrip>) -> FilteredKeySubscription {
        let mut watched = keygrips;
        watched.sort_unstable();
        watched.dedup();
        let rx = self.inner.tx.subscribe();
        let last = watched_states(&rx.borrow(), &watched);
        self.inner.nudge.notify_one();
        FilteredKeySubscription { rx, watched, last }
    }

    /// A cheap nudge after an unlock, a pinentry answer, focus or wake-up.
    pub fn notify_activity(&self) {
        self.inner.nudge.notify_one();
    }

    /// Clears one key in gpg-agent, refreshes the snapshot, then returns.
    pub async fn lock_key(&self, keygrip: &Keygrip) -> Result<(), KeySyncError> {
        let (ack, result) = oneshot::channel();
        self.inner
            .commands
            .send(Command::LockKey(keygrip.clone(), ack))
            .await
            .map_err(|_| KeySyncError::Closed)?;
        match result.await {
            Ok(result) => result.map_err(KeySyncError::from),
            Err(_) => Err(KeySyncError::Closed),
        }
    }

    /// Reloads gpg-agent (clearing every cached passphrase), then refreshes.
    pub async fn lock_all(&self) -> Result<(), KeySyncError> {
        let (ack, result) = oneshot::channel();
        self.inner
            .commands
            .send(Command::LockAll(ack))
            .await
            .map_err(|_| KeySyncError::Closed)?;
        match result.await {
            Ok(result) => result.map_err(KeySyncError::from),
            Err(_) => Err(KeySyncError::Closed),
        }
    }
}

/// The full snapshot plus every real change.
pub struct KeyStateSubscription {
    rx: watch::Receiver<KeyCacheSnapshot>,
}

impl KeyStateSubscription {
    pub fn snapshot(&self) -> KeyCacheSnapshot {
        self.rx.borrow().clone()
    }

    /// Returns the new snapshot, or `None` once the synchronizer is gone.
    pub async fn changed(&mut self) -> Option<KeyCacheSnapshot> {
        self.rx.changed().await.ok()?;
        Some(self.rx.borrow_and_update().clone())
    }
}

/// Wakes only when a watched key changes state. Missing keys count as locked.
pub struct FilteredKeySubscription {
    rx: watch::Receiver<KeyCacheSnapshot>,
    watched: Vec<Keygrip>,
    last: BTreeMap<Keygrip, KeyLockState>,
}

impl FilteredKeySubscription {
    pub fn snapshot(&self) -> KeyCacheSnapshot {
        self.rx.borrow().clone()
    }

    /// Returns the new snapshot when a watched key changed, or `None` once
    /// the synchronizer is gone. The caller never sees a `watch` type.
    pub async fn changed(&mut self) -> Option<KeyCacheSnapshot> {
        loop {
            self.rx.changed().await.ok()?;
            let snapshot = self.rx.borrow_and_update();
            let current = watched_states(&snapshot, &self.watched);
            if current != self.last {
                let snapshot = snapshot.clone();
                self.last = current;
                return Some(snapshot);
            }
        }
    }
}

fn watched_states(
    snapshot: &KeyCacheSnapshot,
    watched: &[Keygrip],
) -> BTreeMap<Keygrip, KeyLockState> {
    watched
        .iter()
        .map(|keygrip| {
            (
                keygrip.clone(),
                snapshot
                    .keys
                    .get(keygrip)
                    .map_or(KeyLockState::Locked, |status| status.state),
            )
        })
        .collect()
}

async fn actor<P>(
    port: Arc<P>,
    tx: watch::Sender<KeyCacheSnapshot>,
    mut commands: mpsc::Receiver<Command>,
    nudge: Arc<Notify>,
) where
    P: AgentCachePort + 'static,
{
    refresh(Arc::clone(&port), &tx).await;
    loop {
        let delay = poll_delay(&tx);
        tokio::select! {
            _ = nudge.notified() => {
                settle(&nudge).await;
                refresh(Arc::clone(&port), &tx).await;
            }
            command = commands.recv() => match command {
                Some(Command::LockKey(keygrip, ack)) => {
                    let worker = Arc::clone(&port);
                    let result = tokio::task::spawn_blocking(move || worker.clear_key(&keygrip))
                        .await
                        .unwrap_or(Err(AgentCacheError::Protocol));
                    refresh(Arc::clone(&port), &tx).await;
                    let _ = ack.send(result);
                }
                Some(Command::LockAll(ack)) => {
                    let worker = Arc::clone(&port);
                    let result = tokio::task::spawn_blocking(move || worker.reload_agent())
                        .await
                        .unwrap_or(Err(AgentCacheError::Protocol));
                    refresh(Arc::clone(&port), &tx).await;
                    let _ = ack.send(result);
                }
                Some(Command::Shutdown) | None => break,
            },
            _ = sleep_optional(delay) => refresh(Arc::clone(&port), &tx).await,
        }
    }
}

async fn refresh<P>(port: Arc<P>, tx: &watch::Sender<KeyCacheSnapshot>)
where
    P: AgentCachePort + 'static,
{
    let outcome = tokio::task::spawn_blocking(move || port.query_keys()).await;
    match outcome {
        Ok(Ok(keys)) => publish(tx, true, keys),
        // Fail closed: a killed agent or a protocol error must never leave an
        // `Unlocked` snapshot behind.
        _ => publish(tx, false, Vec::new()),
    }
}

fn publish(tx: &watch::Sender<KeyCacheSnapshot>, reachable: bool, keys: Vec<KeyStatus>) {
    let keys: BTreeMap<Keygrip, KeyStatus> = keys
        .into_iter()
        .map(|status| (status.keygrip.clone(), status))
        .collect();
    let _ = tx.send_if_modified(|current| {
        if current.agent_reachable == reachable && current.keys == keys {
            return false;
        }
        let revision = current.revision.wrapping_add(1);
        *current = KeyCacheSnapshot {
            revision,
            agent_reachable: reachable,
            keys,
        };
        true
    });
}

/// Waits for a quiet period so one import does not trigger one query per
/// inotify event.
async fn settle(nudge: &Notify) {
    loop {
        let notified = nudge.notified();
        tokio::pin!(notified);
        tokio::select! {
            _ = &mut notified => {}
            _ = tokio::time::sleep(NUDGE_DEBOUNCE) => return,
        }
    }
}

/// While any key is cached the actor keeps polling even without subscribers:
/// gpg-agent expires passphrases on its own, and [`KeyStateSync::snapshot`]
/// and [`KeyStateSync::is_unlocked`] must not keep reporting `Unlocked` after
/// that. With every key locked, nobody needs the next lock to be noticed, so
/// polling stops until someone subscribes or nudges.
fn poll_delay(tx: &watch::Sender<KeyCacheSnapshot>) -> Option<Duration> {
    let any_unlocked = tx
        .borrow()
        .keys
        .values()
        .any(|status| status.state == KeyLockState::Unlocked);
    if any_unlocked {
        Some(UNLOCKED_POLL)
    } else if tx.receiver_count() == 0 {
        None
    } else {
        Some(LOCKED_POLL)
    }
}

async fn sleep_optional(delay: Option<Duration>) {
    match delay {
        Some(delay) => tokio::time::sleep(delay).await,
        None => std::future::pending::<()>().await,
    }
}

fn spawn_watcher(paths: Vec<PathBuf>, nudge: Arc<Notify>, stop: Arc<StopSignal>) {
    if paths.is_empty() {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        let _ = std::thread::Builder::new()
            .name("kp-keystate-watch".into())
            .spawn(move || watch_loop(paths, nudge, stop));
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (paths, nudge, stop);
    }
}

#[cfg(target_os = "linux")]
fn watch_loop(paths: Vec<PathBuf>, nudge: Arc<Notify>, stop: Arc<StopSignal>) {
    // SAFETY: inotify_init1 has no preconditions.
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if fd < 0 {
        return;
    }
    let stop_fd = stop.event_fd();
    let mut descriptors = vec![libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }];
    if let Some(stop_fd) = stop_fd {
        descriptors.push(libc::pollfd {
            fd: stop_fd,
            events: libc::POLLIN,
            revents: 0,
        });
    }
    add_watches(fd, &paths);
    while !stop.is_stopped() {
        // With an eventfd this blocks with no timeout: no idle wakeups and
        // an immediate shutdown. The fallback keeps a short timeout.
        let timeout = if stop_fd.is_some() { -1 } else { 500 };
        // SAFETY: the descriptor slice is valid for the call.
        let ready = unsafe {
            libc::poll(
                descriptors.as_mut_ptr(),
                descriptors.len() as libc::nfds_t,
                timeout,
            )
        };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if ready == 0 {
            continue;
        }
        if descriptors[0].revents != 0 {
            let mut buffer = [0_u8; 4096];
            loop {
                // SAFETY: a writable buffer of the given length.
                let read = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
                if read <= 0 {
                    break;
                }
            }
            // Re-add: this recovers a directory created after startup and a
            // watch removed with IN_IGNORED.
            add_watches(fd, &paths);
            nudge.notify_one();
        }
        if descriptors
            .get(1)
            .is_some_and(|descriptor| descriptor.revents != 0)
        {
            break;
        }
    }
    // SAFETY: fd was returned by inotify_init1 and is still open.
    unsafe { libc::close(fd) };
}

#[cfg(target_os = "linux")]
fn add_watches(fd: libc::c_int, paths: &[PathBuf]) {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};

    for path in paths {
        let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
            continue;
        };
        // SAFETY: a valid, NUL-terminated path; the watch is only a hint.
        unsafe {
            libc::inotify_add_watch(
                fd,
                path.as_ptr(),
                libc::IN_CREATE
                    | libc::IN_DELETE
                    | libc::IN_MOVED_FROM
                    | libc::IN_MOVED_TO
                    | libc::IN_ATTRIB
                    | libc::IN_CLOSE_WRITE,
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::time::Duration;

    use kryptopass_openpgp::{AgentCacheError, AgentCachePort, KeyLockState, KeyStatus, Keygrip};
    use tokio::time::timeout;

    use super::{KeyStateSync, UNLOCKED_POLL};

    #[derive(Default)]
    struct MockState {
        keys: Mutex<Vec<KeyStatus>>,
        cleared: Mutex<Vec<Keygrip>>,
        reloads: AtomicUsize,
        fail: AtomicBool,
    }

    struct MockPort {
        state: Arc<MockState>,
    }

    impl AgentCachePort for MockPort {
        fn query_keys(&self) -> Result<Vec<KeyStatus>, AgentCacheError> {
            if self.state.fail.load(Ordering::Relaxed) {
                return Err(AgentCacheError::Unreachable);
            }
            Ok(self.state.keys.lock().expect("keys").clone())
        }

        fn clear_key(&self, keygrip: &Keygrip) -> Result<(), AgentCacheError> {
            self.state
                .cleared
                .lock()
                .expect("cleared")
                .push(keygrip.clone());
            for status in self.state.keys.lock().expect("keys").iter_mut() {
                if status.keygrip == *keygrip {
                    status.state = KeyLockState::Locked;
                }
            }
            Ok(())
        }

        fn reload_agent(&self) -> Result<(), AgentCacheError> {
            self.state.reloads.fetch_add(1, Ordering::Relaxed);
            for status in self.state.keys.lock().expect("keys").iter_mut() {
                status.state = KeyLockState::Locked;
            }
            Ok(())
        }
    }

    fn grip(digit: char) -> Keygrip {
        Keygrip::parse(&digit.to_string().repeat(40)).expect("keygrip")
    }

    fn status(keygrip: &Keygrip, state: KeyLockState) -> KeyStatus {
        KeyStatus {
            keygrip: keygrip.clone(),
            state,
            is_ssh: false,
        }
    }

    fn start(keys: Vec<KeyStatus>) -> (KeyStateSync, Arc<MockState>) {
        let state = Arc::new(MockState {
            keys: Mutex::new(keys),
            ..MockState::default()
        });
        let sync = KeyStateSync::start(MockPort {
            state: Arc::clone(&state),
        });
        (sync, state)
    }

    async fn wait_until(mut condition: impl FnMut() -> bool) {
        timeout(Duration::from_secs(2), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("condition");
    }

    #[tokio::test]
    async fn publishes_cached_state_and_filters_wakeups() {
        let a = grip('a');
        let b = grip('b');
        let (sync, state) = start(vec![
            status(&a, KeyLockState::Unlocked),
            status(&b, KeyLockState::Locked),
        ]);
        wait_until(|| sync.snapshot().agent_reachable).await;
        assert!(sync.is_unlocked(&a));
        assert!(sync.any_unlocked(std::slice::from_ref(&a)));
        assert!(!sync.is_unlocked(&b));

        let mut subscription = sync.subscribe_keys(vec![a.clone()]);
        state.keys.lock().expect("keys")[1].state = KeyLockState::Unlocked;
        sync.notify_activity();
        assert!(
            timeout(Duration::from_millis(300), subscription.changed())
                .await
                .is_err()
        );

        state.keys.lock().expect("keys")[0].state = KeyLockState::Locked;
        sync.notify_activity();
        timeout(Duration::from_secs(1), subscription.changed())
            .await
            .expect("watched key changed")
            .expect("subscription open");
        assert!(!sync.is_unlocked(&a));
    }

    #[tokio::test]
    async fn lock_key_and_lock_all_go_through_the_port() {
        let a = grip('a');
        let b = grip('b');
        let (sync, state) = start(vec![
            status(&a, KeyLockState::Unlocked),
            status(&b, KeyLockState::Unlocked),
        ]);
        wait_until(|| sync.snapshot().agent_reachable).await;

        sync.lock_key(&a).await.expect("lock key");
        assert_eq!(
            state.cleared.lock().expect("cleared").as_slice(),
            std::slice::from_ref(&a)
        );
        assert!(!sync.is_unlocked(&a));

        sync.lock_all().await.expect("lock all");
        assert_eq!(state.reloads.load(Ordering::Relaxed), 1);
        assert!(!sync.is_unlocked(&b));
    }

    #[tokio::test]
    async fn identical_refresh_does_not_move_the_revision() {
        let a = grip('a');
        let (sync, _state) = start(vec![status(&a, KeyLockState::Unlocked)]);
        wait_until(|| sync.snapshot().agent_reachable).await;
        let revision = sync.snapshot().revision;
        sync.notify_activity();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(sync.snapshot().revision, revision);
    }

    #[tokio::test]
    async fn an_unreachable_agent_fails_closed() {
        let a = grip('a');
        let (sync, state) = start(vec![status(&a, KeyLockState::Unlocked)]);
        wait_until(|| sync.snapshot().agent_reachable).await;
        state.fail.store(true, Ordering::Relaxed);
        sync.notify_activity();
        wait_until(|| !sync.snapshot().agent_reachable).await;
        assert!(sync.snapshot().keys.is_empty());
        assert!(!sync.is_unlocked(&a));
    }

    #[test]
    fn explicit_runtime_handle_and_state_classification() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let a = grip('a');
        let state = Arc::new(MockState {
            keys: Mutex::new(vec![status(&a, KeyLockState::Unprotected)]),
            ..MockState::default()
        });
        let port = MockPort {
            state: Arc::clone(&state),
        };
        let sync = runtime
            .block_on(async { KeyStateSync::start_on(&tokio::runtime::Handle::current(), port) });
        runtime.block_on(wait_until(|| sync.snapshot().agent_reachable));
        assert_eq!(sync.state(&a), KeyLockState::Unprotected);
        assert!(!sync.is_unlocked(&a));
        assert_eq!(sync.state(&grip('b')), KeyLockState::Locked);
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_cache_is_noticed_without_subscribers() {
        let a = grip('a');
        let (sync, state) = start(vec![status(&a, KeyLockState::Unlocked)]);
        wait_until(|| sync.snapshot().agent_reachable).await;
        assert!(sync.is_unlocked(&a));
        // gpg-agent drops the passphrase on its own: no nudge, no subscriber.
        state.keys.lock().expect("keys")[0].state = KeyLockState::Locked;
        timeout(UNLOCKED_POLL * 3, async {
            while sync.is_unlocked(&a) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the expiry is published");
    }

    #[tokio::test]
    async fn subscription_starts_with_the_current_snapshot() {
        let a = grip('a');
        let (sync, _state) = start(vec![status(&a, KeyLockState::Unlocked)]);
        wait_until(|| sync.snapshot().agent_reachable).await;
        let subscription = sync.subscribe();
        assert_eq!(subscription.snapshot(), sync.snapshot());
    }
}
