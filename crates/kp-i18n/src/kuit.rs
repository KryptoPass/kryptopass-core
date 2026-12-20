//! KUIT (KDE User Interface Text) markup reduced to plain text, for engines
//! without Qt nor KI18n. Only the semantic tags and the XML entities are
//! handled; the text keeps its words and loses the markup. Arguments are
//! inserted after this, so a `<` in a file name stays as it is.

/// KUIT's semantic tags.
const TAGS: &[&str] = &[
    "title",
    "subtitle",
    "para",
    "list",
    "item",
    "filename",
    "application",
    "command",
    "option",
    "interface",
    "envar",
    "resource",
    "emphasis",
    "note",
    "warning",
    "link",
];

/// `template` as plain text: KUIT tags removed (`<filename>`, `<emphasis>`…,
/// opening, closing or self-closing, with attributes on `<link>`), entities
/// `&lt; &gt; &amp; &quot; &apos;` decoded. Anything else, including unknown
/// tags, is kept literally.
pub(crate) fn plain(template: &str) -> String {
    let mut output = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(index) = rest.find(['<', '&']) {
        output.push_str(&rest[..index]);
        let tail = &rest[index..];
        if let Some(after) = tail.strip_prefix('<') {
            match tag_end(tail) {
                Some(end) if is_kuit_tag(&tail[..=end]) => {
                    rest = tail.get(end + 1..).unwrap_or("");
                    continue;
                }
                _ => {
                    output.push('<');
                    rest = after;
                }
            }
        } else if let Some((decoded, length)) = entity(tail) {
            output.push(decoded);
            rest = &tail[length..];
        } else {
            output.push('&');
            rest = tail.strip_prefix('&').unwrap_or(tail);
        }
    }
    output.push_str(rest);
    output
}

/// Index of the `>` that closes the tag starting at `tag[0] == '<'`,
/// skipping quoted attribute values.
fn tag_end(tag: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (index, character) in tag.char_indices().skip(1) {
        match (quote, character) {
            (Some(open), _) if character == open => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(character),
            (None, '>') => return Some(index),
            _ => {}
        }
    }
    None
}

fn is_kuit_tag(tag: &str) -> bool {
    let inner = tag
        .strip_prefix('<')
        .and_then(|tag| tag.strip_suffix('>'))
        .unwrap_or_default();
    let inner = inner.strip_prefix('/').unwrap_or(inner);
    let name: String = inner
        .chars()
        .take_while(|character| character.is_ascii_alphanumeric() || *character == '_')
        .collect();
    if !TAGS.contains(&name.as_str()) {
        return false;
    }
    // After the name: end, `/`, whitespace (attributes) or nothing else.
    let rest = &inner[name.len()..];
    rest.is_empty() || rest.starts_with('/') || rest.chars().next().is_some_and(char::is_whitespace)
}

fn entity(text: &str) -> Option<(char, usize)> {
    for (name, decoded, length) in [
        ("&lt;", '<', 4),
        ("&gt;", '>', 4),
        ("&amp;", '&', 5),
        ("&quot;", '"', 6),
        ("&apos;", '\'', 6),
    ] {
        if text.starts_with(name) {
            return Some((decoded, length));
        }
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::plain;

    #[test]
    fn semantic_tags_vanish_and_words_stay() {
        assert_eq!(
            plain("Open <filename>notes.txt</filename>"),
            "Open notes.txt"
        );
        assert_eq!(
            plain("<emphasis strong=\"true\">Really</emphasis> delete?"),
            "Really delete?"
        );
        assert_eq!(
            plain("<title>Keys</title><para>One <application>GnuPG</application></para>"),
            "KeysOne GnuPG"
        );
        assert_eq!(
            plain("<link url=\"https://example.org\">Site</link>"),
            "Site"
        );
        assert_eq!(plain("line<br/>"), "line<br/>");
    }

    #[test]
    fn entities_are_decoded() {
        assert_eq!(
            plain("&lt;b&gt;not a tag&lt;/b&gt; &amp; &quot;q&quot; &apos;s&apos;"),
            "<b>not a tag</b> & \"q\" 's'"
        );
        assert_eq!(plain("a & b"), "a & b");
        assert_eq!(plain("&unknown;"), "&unknown;");
    }

    #[test]
    fn unknown_or_unclosed_tags_stay_literal() {
        assert_eq!(plain("<b>bold</b>"), "<b>bold</b>");
        assert_eq!(plain("a < b > c"), "a < b > c");
        assert_eq!(plain("<filename>unclosed"), "unclosed");
        assert_eq!(plain("<filename no end"), "<filename no end");
        assert_eq!(
            plain("<filenameX>no</filenameX>"),
            "<filenameX>no</filenameX>"
        );
    }

    #[test]
    fn a_quoted_angle_bracket_does_not_end_a_tag() {
        assert_eq!(plain("<link url=\"a>b\">x</link>"), "x");
    }

    #[test]
    fn nesting_is_removed_from_inside_out() {
        assert_eq!(
            plain("<para>See <filename><emphasis>%1</emphasis></filename>.</para>"),
            "See %1."
        );
    }
}
