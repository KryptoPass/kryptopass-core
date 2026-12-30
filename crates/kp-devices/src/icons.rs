//! What a session needs of the icons of the vault: messages that it carries
//! between two devices and cannot read.
//!
//! What to ask, what to answer and when an icon is worth keeping are decided by
//! who implements [`IconExchange`]; this crate only takes the bytes.

use std::future::Future;
use std::pin::Pin;

use kryptopass_sync::Fingerprint;
use tokio::sync::watch;

/// Session capability: the peer exchanges icons for the keys both sync.
pub(crate) const ICONS_VERSION: u32 = 1;

pub type IconFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// An OpenPGP message to `key`, with icons or with the names of the lacking ones.
#[derive(Clone)]
pub struct SealedIcons {
    pub key: Fingerprint,
    pub message: Vec<u8>,
}

/// The icons of the vault, for its sessions. Whatever fails is logged by who
/// implements it and gives nothing: without icons the session goes on.
pub trait IconExchange: Send + Sync {
    /// Changes when it is worth asking the other device again.
    fn asks(&self) -> watch::Receiver<u64>;

    /// What this device lacks, one message per key.
    fn request(&self) -> IconFuture<Vec<SealedIcons>>;

    /// What this device has of what the other one lacks.
    fn answer(&self, request: SealedIcons) -> IconFuture<Option<SealedIcons>>;

    /// Keeps what the other device answered.
    fn accept(&self, answer: SealedIcons) -> IconFuture<()>;
}
