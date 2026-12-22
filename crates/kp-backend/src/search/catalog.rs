//! What search knows of each item besides its title and private fields: its
//! folder and its type, in the person's language.

use std::collections::HashMap;

use kryptopass_core::vault::{ItemMeta, TemplateRegistry};
use kryptopass_core::{Folder, FolderId, SecretId};
use kryptopass_i18n::i18nc;
use kryptopass_search::Label;

/// Public names an item can also be found by. They are kept apart from the
/// index because so many items share them that they must rank last.
pub(super) struct Labels {
    /// Its folder path; `None` outside any folder.
    folder: Option<Label>,
    /// Its type, as the window and as the template name it.
    kinds: Vec<Label>,
}

impl Labels {
    pub(super) fn folder_has(&self, word: &str) -> bool {
        self.folder
            .as_ref()
            .is_some_and(|folder| folder.has_word(word))
    }

    pub(super) fn kind_has(&self, word: &str) -> bool {
        self.kinds.iter().any(|kind| kind.has_word(word))
    }
}

/// `Parent/Child` for every folder.
pub(crate) fn folder_paths(folders: &[Folder]) -> HashMap<FolderId, String> {
    let by_id: HashMap<FolderId, &Folder> =
        folders.iter().map(|folder| (folder.id, folder)).collect();
    folders
        .iter()
        .map(|folder| {
            let mut names = vec![folder.name.as_str()];
            let mut parent = folder.parent_id;
            // Bounded: a corrupt cycle cannot loop forever.
            for _ in 0..32 {
                let Some(next) = parent.and_then(|id| by_id.get(&id)) else {
                    break;
                };
                names.push(next.name.as_str());
                parent = next.parent_id;
            }
            names.reverse();
            (folder.id, names.join("/"))
        })
        .collect()
}

pub(super) fn labels(
    items: &[ItemMeta],
    folders: &[Folder],
    templates: &TemplateRegistry,
    language: &str,
) -> HashMap<SecretId, Labels> {
    let paths = folder_paths(folders);
    let folders: HashMap<FolderId, Label> = folders
        .iter()
        .filter_map(|folder| {
            // A path too long to search still answers to the folder's name.
            let label = paths
                .get(&folder.id)
                .and_then(|path| Label::new(path))
                .or_else(|| Label::new(&folder.name))?;
            Some((folder.id, label))
        })
        .collect();
    items
        .iter()
        .map(|meta| {
            let template = meta.state.template.as_str();
            let own_name = templates
                .template(template)
                .ok()
                .and_then(|found| templates.library().text(&found.meta.name, language));
            let labels = Labels {
                folder: meta.state.folder.and_then(|id| folders.get(&id).cloned()),
                kinds: [Some(kind_name(template).as_str()), own_name]
                    .into_iter()
                    .flatten()
                    .filter_map(Label::new)
                    .collect(),
            };
            (meta.id, labels)
        })
        .collect()
}

/// The type name the window shows (`EntryTypes.qml`), with the same texts so
/// both share one translation.
fn kind_name(template: &str) -> String {
    match template {
        "login" => i18nc!("@item item type", "Login"),
        "note" => i18nc!("@item item type", "Note"),
        "card" => i18nc!("@item item type", "Payment Card"),
        "totp" => i18nc!("@item item type", "TOTP Authenticator"),
        "identity" => i18nc!("@title", "Identity"),
        "wifi" => i18nc!("@item item type", "Wi-Fi Network"),
        "license" => i18nc!("@item item type", "Software License"),
        "ssh-key" => i18nc!("@item item type", "SSH Key"),
        _ => i18nc!("@item item type", "Custom Secret"),
    }
}
