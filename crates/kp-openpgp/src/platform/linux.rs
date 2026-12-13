//! Linux: GnuPG is the native OpenPGP of the desktop (gpg-agent, Kleopatra,
//! kryptopass-pinentry), and the vault keys live in `~/.gnupg`.

use crate::EngineKind;

/// The engine KryptoPass uses on this system.
#[must_use]
pub const fn default_engine() -> EngineKind {
    EngineKind::Gpgme
}
