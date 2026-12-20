//! Short lines for the key gpg-agent describes: user ID, algorithm and
//! creation date, and the key IDs in groups of four.
//!
//! gpg-agent writes the key as a localized sentence. Only the parts every
//! language shares are read: the quoted user ID, `<bits>-bit <algorithm>`,
//! 16-digit hex key IDs and the ISO creation date. When any of them is
//! missing the caller keeps the original text.

/// Assuan line break.
const BREAK: &str = "%0A";

/// The key parts found in a gpg-agent description. Borrowed text is still
/// Assuan-escaped, as it arrived.
#[derive(Debug, PartialEq, Eq)]
pub struct KeySummary<'a> {
    user_id: &'a str,
    /// `(bits, algorithm)`, such as `("255", "ECDH")`.
    algorithm: Option<(&'a str, &'a str)>,
    key_id: &'a str,
    /// Absent when it is the key itself.
    primary_id: Option<&'a str>,
    created: (i32, u32, u32),
}

/// Reads the key parts of `description`, or `None` when it does not look
/// like a key description.
pub fn parse(description: &str) -> Option<KeySummary<'_>> {
    let user_id = quoted(description)?;
    let mut ids = hex_ids(description);
    let key_id = ids.next()?;
    let primary_id = ids.next().filter(|primary| *primary != key_id);
    Some(KeySummary {
        user_id,
        algorithm: algorithm(description),
        key_id,
        primary_id,
        created: iso_date(description)?,
    })
}

impl KeySummary<'_> {
    /// The user ID, still Assuan-escaped.
    pub fn user_id(&self) -> &str {
        self.user_id
    }

    /// Assuan-escaped lines: user ID; `OpenPGP · ALGO · N bits · date`; the
    /// key ID; the primary key ID when different. `date` formats the
    /// creation date; the labels are already translated.
    pub fn render(
        &self,
        date: impl Fn(i32, u32, u32) -> String,
        key_label: &str,
        primary_label: &str,
        with_user_id: bool,
    ) -> String {
        let (year, month, day) = self.created;
        let mut facts = vec!["OpenPGP".to_owned()];
        if let Some((bits, name)) = self.algorithm {
            facts.push(name.to_owned());
            facts.push(format!("{bits} bits"));
        }
        facts.push(date(year, month, day));
        let mut lines = Vec::new();
        if with_user_id {
            lines.push(self.user_id.to_owned());
        }
        lines.extend([
            kryptopass_approval::escape(&facts.join(" · ")),
            kryptopass_approval::escape(&format!("{key_label}: {}", grouped(self.key_id))),
        ]);
        if let Some(primary) = self.primary_id {
            lines.push(kryptopass_approval::escape(&format!(
                "{primary_label}: {}",
                grouped(primary)
            )));
        }
        lines.join(BREAK)
    }
}

/// The first text between escaped double quotes (`%22`).
fn quoted(text: &str) -> Option<&str> {
    let start = text.find("%22")? + 3;
    let length = text[start..].find("%22")?;
    let inside = &text[start..start + length];
    (!inside.trim().is_empty()).then_some(inside)
}

/// Words of exactly 16 uppercase hex digits, in order.
fn hex_ids(text: &str) -> impl Iterator<Item = &str> {
    text.split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|word| {
            word.len() == 16
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte))
        })
}

/// `<bits>-bit <algorithm>`, the part gpg does not translate.
fn algorithm(text: &str) -> Option<(&str, &str)> {
    let marker = text.find("-bit ")?;
    let before = &text[..marker];
    let bits_start = before
        .rfind(|character: char| !character.is_ascii_digit())
        .map_or(0, |index| index + 1);
    let bits = &before[bits_start..];
    let after = &text[marker + "-bit ".len()..];
    let name_end = after
        .find(|character: char| !character.is_ascii_alphanumeric())
        .unwrap_or(after.len());
    let name = &after[..name_end];
    (!bits.is_empty() && !name.is_empty()).then_some((bits, name))
}

/// The first `YYYY-MM-DD` with a plausible month and day.
fn iso_date(text: &str) -> Option<(i32, u32, u32)> {
    let bytes = text.as_bytes();
    (0..bytes.len().saturating_sub(9)).find_map(|start| {
        let window = bytes.get(start..start + 10)?;
        let shape = window.iter().enumerate().all(|(index, byte)| match index {
            4 | 7 => *byte == b'-',
            _ => byte.is_ascii_digit(),
        });
        if !shape {
            return None;
        }
        let text = std::str::from_utf8(window).ok()?;
        let year = text[0..4].parse().ok()?;
        let month = text[5..7].parse().ok()?;
        let day = text[8..10].parse().ok()?;
        ((1..=12).contains(&month) && (1..=31).contains(&day)).then_some((year, month, day))
    })
}

/// `5579362681C7BFCB` as `5579 3626 81C7 BFCB`.
fn grouped(id: &str) -> String {
    id.as_bytes()
        .chunks(4)
        .filter_map(|chunk| std::str::from_utf8(chunk).ok())
        .collect::<Vec<_>>()
        .join(" ")
}
