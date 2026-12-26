//! Who an encrypted message is for, read from its header.

use tracing::{debug, instrument};

use crate::{error::Result, keyring::Keyring};

/// Key IDs GnuPG reports for a recipient that the message keeps anonymous.
const HIDDEN: &str = "0000000000000000";

/// The keys a message was encrypted to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recipients {
    /// Key IDs of the encryption subkeys, 16 uppercase hex digits each.
    /// `hidden` tells that there are others the message does not name.
    Keys { ids: Vec<String>, hidden: bool },
    /// It is not a message encrypted to a key.
    None,
}

impl Keyring {
    /// Reads who `header`, the start of an OpenPGP message, was encrypted to.
    /// Nothing is decrypted, so no passphrase is asked for.
    #[instrument(level = "debug", skip_all, fields(bytes = header.len()))]
    pub fn message_recipients(&self, header: &[u8]) -> Result<Recipients> {
        let session = self.session()?;
        let status = self.gpg(&session).list_message(header)?;
        let recipients = parse(&status);
        debug!(?recipients, "Keyring: read message recipients");
        Ok(recipients)
    }
}

/// Reads the `[GNUPG:] ENC_TO <key ID> <algorithm> <length>` status lines.
fn parse(status: &str) -> Recipients {
    let mut ids: Vec<String> = Vec::new();
    let mut hidden = false;
    for id in status
        .lines()
        .filter_map(|line| line.strip_prefix("[GNUPG:] ENC_TO "))
        .filter_map(|line| line.split_whitespace().next())
    {
        if id == HIDDEN {
            hidden = true;
        } else if !ids.iter().any(|known| known == id) {
            ids.push(id.to_owned());
        }
    }
    if ids.is_empty() && !hidden {
        Recipients::None
    } else {
        Recipients::Keys { ids, hidden }
    }
}
