//! Which icon an item shows. Only a reference: the images are kept and
//! fetched by `kp-icons`, which knows nothing of items.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

/// Bytes of the SHA-256 that names an image, as hexadecimal.
const IMAGE_DIGITS: usize = 64;

/// None of these means the default icon of the item's type, which the
/// interface puts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum EntryIcon {
    /// The icon of a public site. It follows the item's address.
    Site { host: String },
    /// An image the person chose, by the SHA-256 that `kp-icons` gives it:
    /// 64 lowercase hexadecimal digits.
    Custom { image: String },
}

impl EntryIcon {
    pub fn custom(image: [u8; 32]) -> Self {
        Self::Custom {
            image: image.iter().map(|byte| format!("{byte:02x}")).collect(),
        }
    }

    /// The SHA-256 of an image the person chose.
    pub fn image(&self) -> Option<[u8; 32]> {
        let Self::Custom { image } = self else {
            return None;
        };
        self.validate().ok()?;
        let mut bytes = [0; 32];
        for (byte, digits) in bytes.iter_mut().zip(image.as_bytes().chunks_exact(2)) {
            *byte = u8::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()?;
        }
        Some(bytes)
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Site { host } => ensure!(is_public_host(host), "invalid icon host"),
            Self::Custom { image } => ensure!(
                image.len() == IMAGE_DIGITS
                    && image
                        .bytes()
                        .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f')),
                "invalid icon image"
            ),
        }
        Ok(())
    }

    /// The icon of the site at a web address. `None` for an address without a
    /// public name, such as an IP, or with a port.
    pub fn of_address(address: &str) -> Option<Self> {
        let url = url::Url::parse(address).ok()?;
        if !matches!(url.scheme(), "http" | "https") || url.port().is_some() {
            return None;
        }
        let host = url.host_str()?.trim_end_matches('.').to_owned();
        is_public_host(&host).then_some(Self::Site { host })
    }
}

/// The same rule as `kp_icons::Host`, which has the last word before asking a
/// site. Here it keeps private names out of the item.
fn is_public_host(host: &str) -> bool {
    let Some((_, last)) = host.rsplit_once('.') else {
        return false;
    };
    // An encoded ending such as `xn--p1ai` has digits; no other public one does.
    let public = last.len() >= 2
        && (last.starts_with("xn--") || last.bytes().all(|byte| byte.is_ascii_lowercase()))
        && !matches!(
            last,
            "localhost" | "local" | "internal" | "test" | "invalid" | "example" | "onion"
        )
        && !matches!(host, "example.com" | "example.net" | "example.org")
        && !host.ends_with(".home.arpa");
    let well_written = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    });
    public && well_written && host.len() <= 253
}
