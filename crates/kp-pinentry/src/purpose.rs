//! What a prompt is for, and the window title and accept button that say it.
//!
//! English source texts, translated with the app's catalog where shown.

use kryptopass_approval::caller::CallerAction;
use kryptopass_i18n::{Message, ki18nc};

/// Why the dialog is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// KryptoPass itself, verified by its one-shot nonce, unlocks the vault.
    Vault,
    /// Another program, with the operation read from its process chain.
    Caller(CallerAction),
    /// Nothing is known about the requester.
    Unknown,
}

/// Title used when nothing better is known, so pinentry does not invent
/// `[pid]@host (command...)`.
pub const FALLBACK_TITLE: &str = APP_NAME;

/// The app's display name, also the user ID of the vault key its setup creates.
pub const APP_NAME: &str = "KryptoPass";

impl Purpose {
    /// Window title: the action, not the application. `None` when the action
    /// is unknown.
    pub fn title(self) -> Option<Message> {
        let title = match self {
            Purpose::Vault => ki18nc!("@title:window", "Unlock vault"),
            Purpose::Caller(action) => match action {
                CallerAction::GitCommitSign => ki18nc!("@title:window", "Sign commit"),
                CallerAction::GitTagSign => ki18nc!("@title:window", "Sign tag"),
                CallerAction::GpgSign => ki18nc!("@title:window", "Sign data"),
                CallerAction::GpgDecrypt => ki18nc!("@title:window", "Decrypt data"),
                CallerAction::GpgEncrypt => ki18nc!("@title:window", "Encrypt data"),
                CallerAction::GpgExportSecretKey => ki18nc!("@title:window", "Export private key"),
                CallerAction::GpgDeleteSecretKey => ki18nc!("@title:window", "Delete private key"),
                CallerAction::GpgChangePassphrase => ki18nc!("@title:window", "Change passphrase"),
                CallerAction::GpgGenerateKey => ki18nc!("@title:window", "Create passphrase"),
                CallerAction::GpgAddSubkey => ki18nc!("@title:window", "Prepare key"),
                CallerAction::SshAuth => ki18nc!("@title:window", "SSH authentication"),
                CallerAction::GitPush => ki18nc!("@title:window", "Push changes"),
                CallerAction::GitFetch => ki18nc!("@title:window", "Download changes"),
                CallerAction::RemoteRequest => ki18nc!("@title:window", "Remote request"),
                CallerAction::Unknown => return None,
            },
            Purpose::Unknown => return None,
        };
        Some(title)
    }

    /// Accept button while a passphrase is asked for: the verb of the action.
    pub fn accept_button(self) -> Message {
        match self {
            Purpose::Caller(
                CallerAction::GitCommitSign | CallerAction::GitTagSign | CallerAction::GpgSign,
            ) => ki18nc!("@action:button", "Sign"),
            Purpose::Caller(CallerAction::GpgDecrypt) => ki18nc!("@action:button", "Decrypt"),
            Purpose::Caller(CallerAction::GpgExportSecretKey) => {
                ki18nc!("@action:button", "Export")
            }
            Purpose::Caller(CallerAction::GpgDeleteSecretKey) => {
                ki18nc!("@action:button", "Delete")
            }
            Purpose::Caller(CallerAction::GpgAddSubkey) => ki18nc!("@action:button", "Continue"),
            _ => ki18nc!("@action:button", "Unlock"),
        }
    }
}
