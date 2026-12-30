//! Which items are logins and what they fill, decided by templates.
//!
//! An item is fillable when its template has a field that matches
//! sites (`browser-match`) and a password field. Which value is the
//! username, the password or the one-time code comes from the fields'
//! `autocomplete` tokens and types, never from the item's kind.

use kp_template::{Autocomplete, FieldType, Template};
use kryptopass_core::vault::{
    IconChoice, ItemEdit, NewItem, Recipients, TemplateRegistry, VaultError,
};
use kryptopass_core::{FieldValue, ItemContent, SecretId, SensitiveText};

use crate::draft::Draft;
use crate::error::AppError;
use crate::session::AppVault;

/// A login that may be offered, without its values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub id: SecretId,
    pub title: String,
    pub revision: u64,
}

/// The values to fill. Every text is zeroized on drop.
pub struct Credentials {
    pub username: Option<SensitiveText>,
    /// Also in `username` when the item has no other.
    pub email: Option<SensitiveText>,
    pub password: Option<SensitiveText>,
    /// `otpauth://` URI; the caller computes the current code.
    pub totp: Option<SensitiveText>,
    pub urls: Vec<SensitiveText>,
}

/// The template saved logins use.
const LOGIN: &str = "login";

/// A new login as typed in a site, without a folder and for the vault's usual
/// recipients.
pub fn new_login(
    vault: &AppVault,
    title: &str,
    username: SensitiveText,
    password: SensitiveText,
    url: &str,
) -> Result<NewItem, AppError> {
    let template = vault.templates().template(LOGIN)?;
    let mut draft = Draft::new(template);
    draft.set_title(title);
    draft.set_text(template, "username", username)?;
    draft.set_text(template, "password", password)?;
    draft.set_list(template, "urls", vec![SensitiveText::from(url.to_owned())])?;
    draft
        .into_new(None, Recipients::Default, IconChoice::Automatic)
        .ok_or(AppError::NotFillable)
}

/// The edit that changes only the password [`credentials`] returned.
pub fn with_password(
    vault: &AppVault,
    candidate: &Candidate,
    password: SensitiveText,
) -> Result<ItemEdit, AppError> {
    let item = vault.open_item(candidate.id)?;
    if item.meta.revision != candidate.revision || item.meta.state.trashed {
        return Err(VaultError::StaleRevision.into());
    }
    let template = vault
        .templates()
        .template(item.meta.state.template.as_str())?;
    let field = PASSWORDS
        .iter()
        .find_map(|token| {
            template.fields().find(|field| {
                field.autocomplete == Some(*token)
                    && first(&item.content, field.id.as_str()).is_some()
            })
        })
        .ok_or(AppError::NotFillable)?;
    let mut draft = Draft::edit(&item);
    draft.set_text(template, field.id.as_str(), password)?;
    draft.into_edit().ok_or(AppError::NotFillable)
}

/// The edit that changes only the username or the password that are given. Each
/// goes to the field that holds it now, or to the first one made for it.
pub fn with_credentials(
    vault: &AppVault,
    id: SecretId,
    username: Option<SensitiveText>,
    password: Option<SensitiveText>,
) -> Result<ItemEdit, AppError> {
    let item = vault.open_item(id)?;
    if item.meta.state.trashed {
        return Err(VaultError::StaleRevision.into());
    }
    let template = vault
        .templates()
        .template(item.meta.state.template.as_str())?;
    let mut draft = Draft::edit(&item);
    for (value, tokens) in [(username, USERNAMES), (password, PASSWORDS)] {
        let Some(value) = value else { continue };
        let fields = || {
            tokens.iter().flat_map(|token| {
                template
                    .fields()
                    .filter(move |field| field.autocomplete == Some(*token))
            })
        };
        let field = fields()
            .find(|field| first(&item.content, field.id.as_str()).is_some())
            .or_else(|| fields().next())
            .ok_or(AppError::NotFillable)?;
        draft.set_text(template, field.id.as_str(), value)?;
    }
    draft.into_edit().ok_or(AppError::NotFillable)
}

/// Items that are not in the trash and whose template is fillable.
pub fn candidates(vault: &AppVault) -> Result<Vec<Candidate>, AppError> {
    let templates = vault.templates();
    Ok(vault
        .list_items()?
        .into_iter()
        .filter(|meta| !meta.state.trashed && fillable(templates, meta.state.template.as_str()))
        .map(|meta| Candidate {
            id: meta.id,
            title: meta.state.title,
            revision: meta.revision,
        })
        .collect())
}

/// The values of a candidate, only if it is still the revision offered.
pub fn credentials(vault: &AppVault, candidate: &Candidate) -> Result<Credentials, AppError> {
    let item = vault.open_item(candidate.id)?;
    if item.meta.revision != candidate.revision || item.meta.state.trashed {
        return Err(VaultError::StaleRevision.into());
    }
    let template = vault
        .templates()
        .template(item.meta.state.template.as_str())?;
    if !is_fillable(template) {
        return Err(AppError::NotFillable);
    }
    let content = &item.content;
    Ok(Credentials {
        username: username(content, template),
        email: by_token(content, template, &[Autocomplete::Email]),
        password: password(content, template),
        totp: totp(content, template),
        urls: template
            .fields()
            .filter(|field| field.browser_match)
            .filter_map(|field| content.value(field.id.as_str()))
            .flat_map(|value| value.texts().iter().cloned())
            .collect(),
    })
}

pub(crate) fn username(content: &ItemContent, template: &Template) -> Option<SensitiveText> {
    by_token(content, template, USERNAMES)
}

/// Fields a username comes from, the usual one first.
const USERNAMES: &[Autocomplete] = &[Autocomplete::Username, Autocomplete::Email];

/// Fields a password comes from, the usual one first.
const PASSWORDS: &[Autocomplete] = &[Autocomplete::CurrentPassword, Autocomplete::NewPassword];

pub(crate) fn password(content: &ItemContent, template: &Template) -> Option<SensitiveText> {
    by_token(content, template, PASSWORDS)
}

pub(crate) fn totp(content: &ItemContent, template: &Template) -> Option<SensitiveText> {
    template
        .fields()
        .filter(|field| field.field_type == FieldType::Totp)
        .find_map(|field| first(content, field.id.as_str()))
}

/// The first value of the first of `tokens` the item has.
fn by_token(
    content: &ItemContent,
    template: &Template,
    tokens: &[Autocomplete],
) -> Option<SensitiveText> {
    tokens.iter().find_map(|token| {
        template
            .fields()
            .filter(|field| field.autocomplete == Some(*token))
            .find_map(|field| first(content, field.id.as_str()))
    })
}

fn fillable(templates: &TemplateRegistry, id: &str) -> bool {
    templates.template(id).is_ok_and(is_fillable)
}

pub(crate) fn is_fillable(template: &Template) -> bool {
    let matches_sites = template.fields().any(|field| field.browser_match);
    let has_password = template.fields().any(|field| {
        matches!(
            field.autocomplete,
            Some(Autocomplete::CurrentPassword | Autocomplete::NewPassword)
        )
    });
    matches_sites && has_password
}

pub(crate) fn first(content: &ItemContent, field: &str) -> Option<SensitiveText> {
    content
        .value(field)
        .and_then(FieldValue::first)
        .filter(|text| !text.is_empty())
        .cloned()
}
