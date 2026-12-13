//! Text read from `/proc` or from another process, made safe to show.

/// Removes ASCII and Unicode control characters and the bidi controls that can
/// reorder what a person reads (`U+061C`, `U+200E`, `U+200F`, `U+202A`–`U+202E`,
/// `U+2066`–`U+2069`).
pub fn sanitize(input: &str) -> String {
    input
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    *c,
                    '\u{061C}'
                        | '\u{200E}'
                        | '\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
        .collect()
}

/// At most `max_bytes` of `s`, cut at a UTF-8 boundary, never inside a character.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}
