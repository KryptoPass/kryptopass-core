//! The index as JSON, the plaintext of each OpenPGP message.

use std::collections::HashMap;

use kryptopass_core::SensitiveBytes;
use kryptopass_core::util::MAX_INDEX_BYTES;
use kryptopass_core::vault::{Summary, VersionId};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::memory::Texts;
use crate::{FolderText, IconText, ItemText};

const FORMAT: u32 = 1;

#[derive(Debug, Error)]
pub enum FormatError {
    #[error("the index exceeds its size limit")]
    TooLarge,
    #[error("the index is malformed or from another version")]
    Malformed,
}

#[derive(Serialize)]
struct Written<'a> {
    format: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    icon_cache: Option<&'a [u8; 32]>,
    items: Vec<WrittenItem<'a>>,
    folders: Vec<WrittenFolder<'a>>,
}

#[derive(Serialize)]
struct WrittenItem<'a> {
    version: Uuid,
    title: &'a str,
    template: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    icon: Option<WrittenIcon<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    summary: Option<&'a Summary>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum WrittenIcon<'a> {
    Theme(&'a str),
    Favicon(&'a str),
    Image(&'a str),
}

#[derive(Serialize)]
struct WrittenFolder<'a> {
    version: Uuid,
    name: &'a str,
    icon: &'a str,
    color: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Read {
    format: u32,
    #[serde(default)]
    icon_cache: Option<Zeroizing<[u8; 32]>>,
    items: Vec<ReadItem>,
    folders: Vec<ReadFolder>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadItem {
    version: Uuid,
    title: String,
    template: String,
    #[serde(default)]
    icon: Option<ReadIcon>,
    #[serde(default)]
    summary: Option<Summary>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum ReadIcon {
    Theme(String),
    Favicon(String),
    Image(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadFolder {
    version: Uuid,
    name: String,
    icon: String,
    color: String,
}

/// Encodes the entries of `versions`, in that order; the ones without an
/// entry are left out.
pub(crate) fn encode(texts: &Texts, versions: &[VersionId]) -> Result<SensitiveBytes, FormatError> {
    let document = Written {
        format: FORMAT,
        icon_cache: texts.icon_cache.as_deref(),
        items: versions
            .iter()
            .filter_map(|version| {
                let item = texts.items.get(version)?;
                Some(WrittenItem {
                    version: version.0,
                    title: &item.title,
                    template: &item.template,
                    icon: item.icon.as_ref().map(|icon| match icon {
                        IconText::Theme(name) => WrittenIcon::Theme(name),
                        IconText::Favicon(host) => WrittenIcon::Favicon(host),
                        IconText::Image(id) => WrittenIcon::Image(id),
                    }),
                    summary: item.summary.as_ref(),
                })
            })
            .collect(),
        folders: versions
            .iter()
            .filter_map(|version| {
                let folder = texts.folders.get(version)?;
                Some(WrittenFolder {
                    version: version.0,
                    name: &folder.name,
                    icon: &folder.icon,
                    color: &folder.color,
                })
            })
            .collect(),
    };
    let mut bytes = SensitiveBytes::new();
    serde_json::to_writer(bytes.bounded_writer(MAX_INDEX_BYTES), &document)
        .map_err(|_| FormatError::TooLarge)?;
    Ok(bytes)
}

pub(crate) fn decode(plaintext: &[u8]) -> Result<Texts, FormatError> {
    if plaintext.len() > MAX_INDEX_BYTES {
        return Err(FormatError::TooLarge);
    }
    let document: Read = serde_json::from_slice(plaintext).map_err(|_| FormatError::Malformed)?;
    if document.format != FORMAT {
        return Err(FormatError::Malformed);
    }
    let items: HashMap<_, _> = document
        .items
        .into_iter()
        .map(|item| {
            let text = ItemText {
                title: item.title,
                template: item.template,
                icon: item.icon.map(|icon| match icon {
                    ReadIcon::Theme(name) => IconText::Theme(name),
                    ReadIcon::Favicon(host) => IconText::Favicon(host),
                    ReadIcon::Image(id) => IconText::Image(id),
                }),
                summary: item.summary,
            };
            (VersionId(item.version), text)
        })
        .collect();
    let folders: HashMap<_, _> = document
        .folders
        .into_iter()
        .map(|folder| {
            let text = FolderText {
                name: folder.name,
                icon: folder.icon,
                color: folder.color,
            };
            (VersionId(folder.version), text)
        })
        .collect();
    Ok(Texts {
        items,
        folders,
        icon_cache: document.icon_cache,
    })
}
