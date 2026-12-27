//! The BIP-0039 word lists.

use crate::profile::ParseErrorKind;

/// The words of a language, one per line, in NFC.
pub(crate) fn dictionary(language: &str) -> Result<&'static str, ParseErrorKind> {
    Ok(match language {
        "cs" => include_str!("../../data/words/cs.txt"),
        "en" => include_str!("../../data/words/en.txt"),
        "es" => include_str!("../../data/words/es.txt"),
        "fr" => include_str!("../../data/words/fr.txt"),
        "it" => include_str!("../../data/words/it.txt"),
        "pt" => include_str!("../../data/words/pt.txt"),
        // The format reserves these, but their lists are not here yet.
        "ja" | "ko" | "zh-Hans" | "zh-Hant" => return Err(ParseErrorKind::DictionaryUnavailable),
        _ => return Err(ParseErrorKind::UnknownLanguage),
    })
}
