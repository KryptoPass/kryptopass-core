//! How long the passphrase of one key may stay in gpg-agent.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

/// The longest count, GnuPG's own default maximum: it forgets by then anyway.
const MAX_MINUTES: u16 = 120;

/// When KryptoPass makes gpg-agent forget a key. It can only forget earlier
/// than GnuPG would, never later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retention {
    /// Right after each use.
    EachUse,
    /// This many minutes after it was typed, however much it is used.
    Minutes(u16),
    /// When the vault locks.
    OnLock,
    /// KryptoPass leaves the key alone, also when the vault locks.
    GnuPg,
}

impl Retention {
    /// The count from the moment it is typed, if there is one of its own.
    pub(crate) fn period(self) -> Option<Duration> {
        match self {
            Self::Minutes(minutes) => Some(Duration::from_secs(u64::from(minutes) * 60)),
            Self::EachUse | Self::OnLock | Self::GnuPg => None,
        }
    }
}

impl fmt::Display for Retention {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EachUse => formatter.write_str("each-use"),
            Self::Minutes(minutes) => write!(formatter, "minutes-{minutes}"),
            Self::OnLock => formatter.write_str("on-lock"),
            Self::GnuPg => formatter.write_str("gnupg"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unknown passphrase retention")]
pub struct UnknownRetention;

impl FromStr for Retention {
    type Err = UnknownRetention;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "each-use" => Ok(Self::EachUse),
            "on-lock" => Ok(Self::OnLock),
            "gnupg" => Ok(Self::GnuPg),
            _ => text
                .strip_prefix("minutes-")
                .and_then(|minutes| minutes.parse().ok())
                .filter(|minutes| (1..=MAX_MINUTES).contains(minutes))
                .map(Self::Minutes)
                .ok_or(UnknownRetention),
        }
    }
}
