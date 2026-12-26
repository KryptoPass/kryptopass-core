//! What to tell the person while a key is being created or its passphrase
//! changed. gpg-agent's own sentence says neither what the passphrase is for
//! nor what a good one looks like.

use kryptopass_approval::caller::{CallerAction, CallerContext};
use kryptopass_i18n::{Message, ki18nc};

use crate::purpose::APP_NAME;

/// How to choose it, then how to keep it. One line each, a blank line between.
pub(crate) const ADVICE: [[Message; 2]; 2] = [
    [
        ki18nc!(
            "@info choosing a passphrase",
            "Use 4 or 5 unrelated words that you can remember."
        ),
        ki18nc!(
            "@info choosing a passphrase",
            "Separate them with spaces or hyphens."
        ),
    ],
    [
        ki18nc!(
            "@info choosing a passphrase",
            "Write it down on paper and keep it somewhere safe."
        ),
        ki18nc!(
            "@info choosing a passphrase",
            "If you forget it, nobody can recover it."
        ),
    ],
];

/// What the dialog says while a new passphrase is chosen.
pub(crate) struct NewPassphrase {
    pub(crate) heading: Message,
    pub(crate) accept_button: Message,
}

/// `None` when the operation is not known, so gpg-agent's text stays.
pub(crate) fn new_passphrase(context: &CallerContext) -> Option<NewPassphrase> {
    let (heading, accept_button) = match context.action {
        // The setup names the vault key after the app. The name proves nothing,
        // but here it only picks the words. More steps follow this one.
        CallerAction::GpgGenerateKey if context.target.as_deref() == Some(APP_NAME) => (
            ki18nc!("@info", "Create the passphrase for your vault"),
            ki18nc!("@action:button", "Continue"),
        ),
        CallerAction::GpgGenerateKey => (
            ki18nc!("@info", "Create the passphrase for your new key"),
            ki18nc!("@action:button", "Create Key"),
        ),
        CallerAction::GpgChangePassphrase => (
            ki18nc!("@info", "Choose the new passphrase for your key"),
            ki18nc!("@action:button", "Change"),
        ),
        _ => return None,
    };
    Some(NewPassphrase {
        heading,
        accept_button,
    })
}

/// The first line when an existing passphrase is asked for. A key is created
/// in several steps and GnuPG asks again in each one, which reads as an error
/// unless it is explained. Another program that asks is still named.
pub(crate) fn existing_passphrase(context: &CallerContext) -> Message {
    if context.action == CallerAction::GpgAddSubkey && context.asked_by_gnupg() {
        ki18nc!("@info", "Enter your passphrase to finish preparing the key")
    } else {
        context.message()
    }
}
