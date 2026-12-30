//! The icons a page declares, read without building the page.

use html5gum::{HtmlString, StartTag, Token, Tokenizer};
use url::Url;

use crate::icon::Kind;

#[derive(Debug)]
pub(super) struct Declared {
    pub(super) url: Url,
    pub(super) kind: Kind,
    // What it says may be false: the content decides later.
    pub(super) svg: bool,
    /// The largest side.
    pub(super) side: Option<u32>,
}

/// `page` is where the HTML was, for the relative addresses.
pub(super) fn declared(html: &[u8], page: &Url) -> Vec<Declared> {
    let mut base = None;
    let mut icons = Vec::new();
    for token in Tokenizer::new(html) {
        let Ok(Token::StartTag(tag)) = token else {
            continue;
        };
        match tag.name.as_slice() {
            // Only the first one counts.
            b"base" if base.is_none() => {
                base = attribute(&tag, b"href").and_then(|href| page.join(&href).ok());
            }
            b"link" => icons.extend(icon(&tag, base.as_ref().unwrap_or(page))),
            b"body" => break,
            _ => {}
        }
    }
    icons
}

fn icon(tag: &StartTag<()>, base: &Url) -> Option<Declared> {
    let rel = attribute(tag, b"rel")?.to_ascii_lowercase();
    let kind = rel.split_ascii_whitespace().find_map(|word| match word {
        "icon" => Some(Kind::Normal),
        "apple-touch-icon" | "apple-touch-icon-precomposed" => Some(Kind::Touch),
        _ => None,
    })?;
    let url = base.join(attribute(tag, b"href")?.trim()).ok()?;
    let sizes = attribute(tag, b"sizes")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let svg = attribute(tag, b"type").is_some_and(|kind| kind.trim() == "image/svg+xml")
        || url.path().to_ascii_lowercase().ends_with(".svg");
    let side = sizes
        .split_ascii_whitespace()
        .filter_map(|size| size.split_once('x')?.0.parse().ok())
        .max();
    Some(Declared {
        url,
        kind,
        svg,
        side,
    })
}

fn attribute(tag: &StartTag<()>, name: &[u8]) -> Option<String> {
    let value: &HtmlString = tag.attributes.get(name)?;
    Some(String::from_utf8_lossy(value).into_owned())
}
