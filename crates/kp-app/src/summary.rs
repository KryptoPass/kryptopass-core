//! What the encrypted index keeps of an item's content: enough to list and
//! find it, never a value its template conceals.

use kp_template::{FieldType, Template};
use kryptopass_core::ItemContent;
use kryptopass_core::vault::{ItemMeta, Summary, VaultError};
use url::Url;

use crate::error::AppError;
use crate::login;
use crate::search::indexed_fields;
use crate::session::AppVault;

/// What an item shows, from the index or, the first time, by opening it.
pub fn summary_of(vault: &AppVault, meta: &ItemMeta) -> Result<Summary, AppError> {
    if let Some(summary) = vault.summary(meta.head) {
        return Ok(summary);
    }
    let item = vault.open_item(meta.id)?;
    let template = vault
        .templates()
        .template(item.meta.state.template.as_str())?;
    let summary = summarize(&item.content, template);
    vault.put_summary(item.meta.head, summary.clone());
    if item.meta.head != meta.head {
        return Err(VaultError::StaleRevision.into());
    }
    Ok(summary)
}

pub(crate) fn summarize(content: &ItemContent, template: &Template) -> Summary {
    let mut summary = Summary::default();
    if login::is_fillable(template) {
        summary.user = login::username(content, template).map(|text| text.as_str().to_owned());
        summary.password = login::password(content, template).is_some();
        summary.totp = login::totp(content, template).is_some();
    }
    for field in indexed_fields(template) {
        let Some(value) = content.value(field.id.as_str()) else {
            continue;
        };
        for text in value.texts() {
            let text = text.as_str();
            if text.is_empty() || summary.user.as_deref() == Some(text) {
                continue;
            }
            let (list, text) = if field.field_type == FieldType::Url {
                match host(text) {
                    Some(host) => (&mut summary.domains, host),
                    None => continue,
                }
            } else {
                (&mut summary.terms, text.to_owned())
            };
            if !list.contains(&text) {
                list.push(text);
            }
        }
    }
    summary
}

/// The host of an address, written with a scheme or without.
fn host(address: &str) -> Option<String> {
    let parse = |address: &str| Url::parse(address).ok()?.host_str().map(str::to_owned);
    parse(address).or_else(|| parse(&format!("https://{address}")))
}
