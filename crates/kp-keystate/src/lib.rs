//! The passphrases gpg-agent keeps, and the only way KryptoPass touches them.
//!
//! gpg-agent caches a passphrase per keygrip, that is, per subkey, with times
//! that are the same for every key. Nothing announces when one expires and
//! asking restarts its idle time, so this crate never polls: it only looks
//! right after forgetting, when there is nothing left to renew.
//!
//! gpg-agent also tries the last passphrase it used on any other key. A key is
//! therefore forgotten with all its subkeys at once, and another cached key
//! with the same passphrase can still open it.
//!
//! [`KeyTimer`] keeps the count of each key and forgets it when it is due.

#![cfg(unix)]

mod agent;
mod retention;
mod timer;

use std::path::Path;

pub use agent::AgentCacheError;
use agent::{Agent, Keygrip};
pub use retention::{Retention, UnknownRetention};
pub use timer::{KeyTimer, TimedKey};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ForgetError {
    #[error("the key has no keygrip to forget")]
    NoKeygrips,
    #[error(transparent)]
    Agent(#[from] AgentCacheError),
    #[error("gpg-agent still caches the passphrase of {0} subkeys")]
    StillCached(usize),
}

/// The passphrase cache of the agent that serves one GnuPG home.
#[derive(Debug)]
pub struct KeyCache {
    agent: Agent,
}

impl KeyCache {
    /// The cache for `home`, or for the default GnuPG home.
    pub fn open(home: Option<&Path>) -> Result<Self, AgentCacheError> {
        Ok(Self {
            agent: Agent::of(home)?,
        })
    }

    /// Makes gpg-agent forget one key, given the keygrips of all its subkeys,
    /// and checks that it did. Every application using the key is affected.
    ///
    /// One subkey that fails does not keep the others cached. An agent that is
    /// not running caches nothing.
    pub fn forget<S: AsRef<str>>(&self, keygrips: &[S]) -> Result<(), ForgetError> {
        if keygrips.is_empty() {
            return Err(ForgetError::NoKeygrips);
        }
        let keygrips = keygrips
            .iter()
            .map(|keygrip| Keygrip::parse(keygrip.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;
        let mut failure = None;
        let mut still_cached = 0;
        for keygrip in &keygrips {
            match self.forget_one(keygrip) {
                Ok(true) | Err(AgentCacheError::NotRunning) => {}
                Ok(false) => still_cached += 1,
                Err(error) => {
                    tracing::warn!(phase = "key_cache", %error, "a subkey may still be cached");
                    failure.get_or_insert(error);
                }
            }
        }
        tracing::info!(
            phase = "key_cache",
            subkeys = keygrips.len(),
            still_cached,
            failed = failure.is_some(),
            "forget finished"
        );
        if still_cached > 0 {
            return Err(ForgetError::StillCached(still_cached));
        }
        failure.map_or(Ok(()), |error| Err(error.into()))
    }

    /// Makes gpg-agent forget every key, SSH ones included, so that no other
    /// passphrase can open the one asked for next.
    pub fn forget_all(&self) -> Result<(), ForgetError> {
        let cached = match self.agent.all_cached() {
            Ok(cached) => cached,
            Err(AgentCacheError::NotRunning) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        if cached.is_empty() {
            return Ok(());
        }
        let cached: Vec<&str> = cached.iter().map(Keygrip::as_str).collect();
        self.forget(&cached)
    }

    /// Whether every one of these keys that gpg-agent has needs a passphrase.
    /// A card asks for its PIN by its own rules and does not count.
    pub fn need_passphrase<S: AsRef<str>>(&self, keygrips: &[S]) -> Result<bool, AgentCacheError> {
        for keygrip in keygrips {
            let keygrip = Keygrip::parse(keygrip.as_ref())?;
            if self.agent.needs_passphrase(&keygrip)? == Some(false) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether the passphrase is gone, trying twice: another program may use
    /// the key in between.
    fn forget_one(&self, keygrip: &Keygrip) -> Result<bool, AgentCacheError> {
        for _ in 0..2 {
            self.agent.clear(keygrip)?;
            if !self.agent.is_cached(keygrip)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
