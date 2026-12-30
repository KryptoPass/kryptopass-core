//! Which icon an item gets after a write.

use kp_template::Template;

use super::error::VaultError;
use super::item::IconChoice;
use crate::domain::entry_icon::EntryIcon;
use crate::domain::item::ItemContent;

/// The icon to store.
///
/// With no choice an image the person picked stays; an automatic icon is
/// derived again when the content changed. `automatic` is only called when
/// needed, since without new content it means decrypting.
pub(super) fn resolve(
    choice: Option<IconChoice>,
    current: Option<&EntryIcon>,
    content_changed: bool,
    automatic: impl FnOnce() -> Result<Option<EntryIcon>, VaultError>,
) -> Result<Option<EntryIcon>, VaultError> {
    match choice {
        Some(IconChoice::Automatic) => automatic(),
        Some(IconChoice::Custom(image)) => {
            let icon = EntryIcon::Custom { image };
            icon.validate().map_err(|_| VaultError::InvalidIcon)?;
            Ok(Some(icon))
        }
        None => match current {
            Some(icon @ EntryIcon::Custom { .. }) => Ok(Some(icon.clone())),
            _ if content_changed => automatic(),
            _ => Ok(current.cloned()),
        },
    }
}

/// Icon from the first website of the first field the browser may match.
pub(super) fn automatic(content: &ItemContent, template: &Template) -> Option<EntryIcon> {
    template
        .fields()
        .filter(|field| field.browser_match)
        .find_map(|field| content.value(field.id.as_str())?.first())
        .and_then(|address| EntryIcon::of_address(address))
}
