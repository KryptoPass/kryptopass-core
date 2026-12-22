//! The count of each key, kept by KryptoPass because gpg-agent has a single
//! one for all of them.
//!
//! One thread sleeps until the next key is due or something happens; it never
//! asks gpg-agent what is cached. Passphrases typed outside KryptoPass's
//! pinentry are only noticed when KryptoPass itself uses a key.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use crate::{ForgetError, KeyCache, Retention};

/// One operation may decrypt several times, such as an export: "each use"
/// ends when nothing was decrypted for this long.
const USE_ENDS: Duration = Duration::from_secs(2);
/// A typed passphrase is used at once. This covers a use KryptoPass cannot
/// see, such as a signature by git.
const UNSEEN_USE: Duration = Duration::from_secs(10);
/// Waits after a failed attempt; the last one repeats.
const RETRIES: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(30),
];

/// A key whose passphrase KryptoPass forgets on its own schedule.
#[derive(Clone, Debug)]
pub struct TimedKey {
    /// The primary fingerprint, to tell keys apart and to report failures.
    pub fingerprint: String,
    /// Every subkey. Empty when they could not be read: the known ones stay.
    pub keygrips: Vec<String>,
    pub retention: Retention,
}

enum Event {
    Typed(String),
    Used,
    Lock,
    Reload,
    Flush(Sender<()>),
}

/// Forgets each key when it is due. Dropping it stops the count.
pub struct KeyTimer {
    events: Sender<Event>,
}

impl KeyTimer {
    /// Starts counting for what `keys` returns, as if every passphrase had
    /// been typed now: whether one is already cached is unknown.
    ///
    /// `keys` runs on the timer's thread, again after each [`Self::reload`];
    /// `None` keeps the previous keys. `failed` gets the fingerprint of a key
    /// gpg-agent does not forget after several attempts.
    pub fn start(
        home: Option<PathBuf>,
        keys: impl Fn() -> Option<Vec<TimedKey>> + Send + 'static,
        failed: impl Fn(&str) + Send + 'static,
    ) -> io::Result<Self> {
        let (events, inbox) = mpsc::channel();
        let worker = Worker {
            home,
            source: Box::new(keys),
            failed: Box::new(failed),
            keys: Vec::new(),
            stale: true,
        };
        std::thread::Builder::new()
            .name("kp-key-timer".into())
            .spawn(move || worker.run(&inbox))?;
        Ok(Self { events })
    }

    /// The passphrase of this subkey was just typed.
    pub fn typed(&self, keygrip: &str) {
        self.send(Event::Typed(keygrip.to_ascii_uppercase()));
    }

    /// KryptoPass just used a secret key. Which one does not matter: a key
    /// that is not cached has nothing to forget.
    pub fn used(&self) {
        self.send(Event::Used);
    }

    /// The vault locked: every key is forgotten now, whatever its count.
    pub fn lock(&self) {
        self.send(Event::Lock);
    }

    /// The settings or the subkeys of some key changed.
    pub fn reload(&self) {
        self.send(Event::Reload);
    }

    /// Waits until everything asked before is done, at most `timeout`.
    pub fn flush(&self, timeout: Duration) -> bool {
        let (done, wait) = mpsc::channel();
        self.send(Event::Flush(done));
        wait.recv_timeout(timeout).is_ok()
    }

    fn send(&self, event: Event) {
        if self.events.send(event).is_err() {
            tracing::error!(phase = "key_timer", "the key timer is not running");
        }
    }
}

/// One key and when each of its subkeys is due.
struct Counted {
    key: TimedKey,
    due: HashMap<String, Instant>,
    failures: usize,
}

impl Counted {
    /// The first subkey due takes the others with it: gpg-agent would try the
    /// passphrase of one on the rest.
    fn due(&self) -> Option<Instant> {
        self.due.values().min().copied()
    }

    fn set_all(&mut self, due: Instant) {
        self.due = self
            .key
            .keygrips
            .iter()
            .map(|keygrip| (keygrip.clone(), due))
            .collect();
    }

    fn typed(&mut self, keygrip: &str, now: Instant) {
        // After a failure the pending attempt goes first.
        if self.failures > 0 {
            return;
        }
        let wait = match self.key.retention {
            Retention::EachUse => UNSEEN_USE,
            retention => match retention.period() {
                Some(period) => period,
                None => return,
            },
        };
        self.due.insert(keygrip.to_owned(), now + wait);
    }

    fn used(&mut self, now: Instant) {
        if self.failures > 0 {
            return;
        }
        match self.key.retention {
            Retention::EachUse => self.set_all(now + USE_ENDS),
            // Using it does not extend a count under way.
            retention => {
                if let Some(period) = retention.period()
                    && self.due.is_empty()
                {
                    self.set_all(now + period);
                }
            }
        }
    }
}

struct Worker {
    home: Option<PathBuf>,
    source: Box<dyn Fn() -> Option<Vec<TimedKey>> + Send>,
    failed: Box<dyn Fn(&str) + Send>,
    keys: Vec<Counted>,
    /// The last read of the keys failed.
    stale: bool,
}

impl Worker {
    fn run(mut self, inbox: &Receiver<Event>) {
        self.reload();
        loop {
            self.forget_due();
            let next = self.keys.iter().filter_map(Counted::due).min();
            let event = match next {
                Some(due) => inbox.recv_timeout(due.saturating_duration_since(Instant::now())),
                None => inbox.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            match event {
                Ok(event) => self.handle(event),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    fn handle(&mut self, event: Event) {
        match event {
            Event::Typed(keygrip) => self.typed(&keygrip),
            Event::Used => {
                let now = Instant::now();
                self.keys.iter_mut().for_each(|key| key.used(now));
            }
            Event::Lock => {
                if self.stale {
                    self.reload();
                }
                tracing::info!(phase = "key_timer", keys = self.keys.len(), "vault locked");
                for index in 0..self.keys.len() {
                    self.forget(index);
                }
            }
            Event::Reload => self.reload(),
            Event::Flush(done) => {
                let _ = done.send(());
            }
        }
    }

    fn typed(&mut self, keygrip: &str) {
        // An unknown subkey may be new, or belong to a key left to GnuPG.
        if self.owner(keygrip).is_none() {
            self.reload();
        }
        let Some(index) = self.owner(keygrip) else {
            tracing::debug!(phase = "key_timer", "typed for a key left to GnuPG");
            return;
        };
        let key = &mut self.keys[index];
        key.typed(keygrip, Instant::now());
        tracing::info!(
            phase = "key_timer",
            key = short(&key.key.fingerprint),
            retention = %key.key.retention,
            "passphrase typed"
        );
    }

    fn owner(&self, keygrip: &str) -> Option<usize> {
        self.keys
            .iter()
            .position(|key| key.key.keygrips.iter().any(|known| known == keygrip))
    }

    fn reload(&mut self) {
        let Some(keys) = (self.source)() else {
            self.stale = true;
            tracing::warn!(phase = "key_timer", "keeping the previous key times");
            return;
        };
        self.stale = false;
        let now = Instant::now();
        let mut previous: HashMap<String, Counted> = std::mem::take(&mut self.keys)
            .into_iter()
            .map(|key| (key.key.fingerprint.clone(), key))
            .collect();
        for mut key in keys {
            if key.retention == Retention::GnuPg {
                continue;
            }
            for keygrip in &mut key.keygrips {
                keygrip.make_ascii_uppercase();
            }
            let known = previous.remove(&key.fingerprint);
            if key.keygrips.is_empty() {
                match &known {
                    Some(known) => key.keygrips.clone_from(&known.key.keygrips),
                    None => {
                        // Read again before the next lock.
                        self.stale = true;
                        continue;
                    }
                }
            }
            let mut counted = Counted {
                key,
                due: HashMap::new(),
                failures: 0,
            };
            match known {
                Some(known) if known.key.retention == counted.key.retention => {
                    counted.due = known.due;
                    counted.failures = known.failures;
                }
                // New, or with another count: it starts now.
                _ => counted.used(now),
            }
            self.keys.push(counted);
        }
        tracing::info!(
            phase = "key_timer",
            keys = self.keys.len(),
            "key times loaded"
        );
    }

    fn forget_due(&mut self) {
        let now = Instant::now();
        for index in 0..self.keys.len() {
            if self.keys[index].due().is_some_and(|due| due <= now) {
                self.forget(index);
            }
        }
    }

    fn forget(&mut self, index: usize) {
        let counted = &mut self.keys[index];
        let forgotten = KeyCache::open(self.home.as_deref())
            .map_err(ForgetError::from)
            .and_then(|cache| cache.forget(&counted.key.keygrips));
        let key = short(&counted.key.fingerprint).to_owned();
        match forgotten {
            Ok(()) => {
                counted.due.clear();
                counted.failures = 0;
                tracing::info!(phase = "key_timer", key, "key forgotten");
            }
            Err(error) => {
                let wait = RETRIES[counted.failures.min(RETRIES.len() - 1)];
                counted.failures += 1;
                counted.set_all(Instant::now() + wait);
                tracing::warn!(
                    phase = "key_timer",
                    key,
                    %error,
                    attempt = counted.failures,
                    retry_seconds = wait.as_secs(),
                    "key not forgotten"
                );
                if counted.failures == RETRIES.len() {
                    (self.failed)(&counted.key.fingerprint);
                }
            }
        }
    }
}

/// The last 16 digits of a fingerprint: enough to tell keys apart in a log.
fn short(fingerprint: &str) -> &str {
    fingerprint
        .get(fingerprint.len().saturating_sub(16)..)
        .unwrap_or(fingerprint)
}
