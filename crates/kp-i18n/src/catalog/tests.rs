use std::path::PathBuf;

use super::{GettextCatalog, MAGIC, candidates, parse_catalog};
use crate::{Message, Translator};

/// A `.mo` file with `entries` (original, translation), in either byte order.
fn mo(entries: &[(&[u8], &[u8])], big: bool) -> Vec<u8> {
    let word = |value: usize| -> [u8; 4] {
        let value = u32::try_from(value).expect("fits");
        if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    };
    let count = entries.len();
    let originals = 28;
    let translations = originals + 8 * count;
    let mut data_offset = translations + 8 * count;
    let mut tables = Vec::new();
    let mut data = Vec::new();
    for column in 0..2 {
        for (original, translation) in entries {
            let text = if column == 0 { original } else { translation };
            tables.extend(word(text.len()));
            tables.extend(word(data_offset));
            data.extend_from_slice(text);
            data.push(0);
            data_offset += text.len() + 1;
        }
    }
    let mut bytes = Vec::new();
    bytes.extend(word(usize::try_from(MAGIC).expect("fits")));
    bytes.extend(word(0));
    bytes.extend(word(count));
    bytes.extend(word(originals));
    bytes.extend(word(translations));
    bytes.extend(word(0));
    bytes.extend(word(0));
    bytes.extend(tables);
    bytes.extend(data);
    bytes
}

const HEADER: (&[u8], &[u8]) = (
    b"",
    b"Content-Type: text/plain; charset=UTF-8\nPlural-Forms: nplurals=3; plural=(n==1 ? 0 : n==2 ? 1 : 2);\n",
);

fn sample() -> Vec<(&'static [u8], &'static [u8])> {
    vec![
        HEADER,
        (b"Unlock", b"Desbloquear"),
        (b"@action:button\x04Sign", b"Firmar"),
        (b"@title:window\x04Sign", b"Firma"),
        (b"%1 key\0%1 keys", b"%1 clave\0%1 claves dos\0%1 claves"),
        (b"Empty", b""),
    ]
}

#[test]
fn both_byte_orders_read_the_same() {
    for big in [false, true] {
        let loaded = parse_catalog(&mo(&sample(), big)).expect("valid catalog");
        assert_eq!(loaded.messages["Unlock"], ["Desbloquear"]);
        assert_eq!(loaded.messages["@action:button\u{4}Sign"], ["Firmar"]);
        assert_eq!(
            loaded.messages["%1 key"],
            ["%1 clave", "%1 claves dos", "%1 claves"]
        );
        assert!(loaded.plural.is_some(), "big endian: {big}");
    }
}

#[test]
fn corrupt_files_are_refused_without_panicking() {
    let good = mo(&sample(), false);
    assert!(parse_catalog(&[]).is_none());
    assert!(parse_catalog(b"not a catalog at all").is_none());
    let mut bad_magic = good.clone();
    bad_magic[0] ^= 0xff;
    assert!(parse_catalog(&bad_magic).is_none());
    // Every truncation either fails cleanly or still parses.
    for length in 0..good.len() {
        let _ = parse_catalog(&good[..length]);
    }
    assert!(parse_catalog(&good[..good.len() - 5]).is_none());

    // Offsets and lengths pointing outside the file.
    let mut far_offset = good.clone();
    far_offset[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(parse_catalog(&far_offset).is_none());
    let mut huge_length = good.clone();
    huge_length[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(parse_catalog(&huge_length).is_none());
    let mut huge_count = good;
    huge_count[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(parse_catalog(&huge_count).is_none());
}

#[test]
fn a_header_without_plural_forms_keeps_the_default() {
    let loaded = parse_catalog(&mo(&[(b"", b"Language: es\n"), (b"A", b"B")], false))
        .expect("valid catalog");
    assert!(loaded.plural.is_none());
}

#[test]
fn locale_candidates_go_from_specific_to_general() {
    assert_eq!(
        candidates("es_ES.UTF-8@euro"),
        ["es_ES@euro", "es_ES", "es@euro", "es"]
    );
    assert_eq!(candidates("pt_BR.UTF-8"), ["pt_BR", "pt"]);
    assert_eq!(candidates("de"), ["de"]);
    assert!(candidates("C").is_empty());
    assert!(candidates("POSIX").is_empty());
    assert!(candidates("C.UTF-8").is_empty());
}

/// A catalog on disk under a fresh directory, in language `es`.
struct Installed {
    directory: PathBuf,
    catalog: GettextCatalog,
}

impl Installed {
    fn new(name: &str, bytes: &[u8]) -> Self {
        let directory =
            std::env::temp_dir().join(format!("kp-i18n-test-{name}-{}", std::process::id()));
        let messages = directory.join("es").join("LC_MESSAGES");
        std::fs::create_dir_all(&messages).expect("create directory");
        std::fs::write(messages.join("test.mo"), bytes).expect("write catalog");
        let catalog = GettextCatalog::new("test", vec![directory.clone()]);
        catalog.set_language("es_ES.UTF-8");
        Self { directory, catalog }
    }
}

impl Drop for Installed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn messages_are_found_by_context_and_plural() {
    let installed = Installed::new("lookup", &mo(&sample(), true));
    let catalog = &installed.catalog;
    assert_eq!(catalog.translate(&Message::new("Unlock")), "Desbloquear");
    assert_eq!(
        catalog.translate(&Message::with_context("@action:button", "Sign")),
        "Firmar"
    );
    assert_eq!(
        catalog.translate(&Message::with_context("@title:window", "Sign")),
        "Firma"
    );
    // Without its context the entry is another message.
    assert_eq!(catalog.translate(&Message::new("Sign")), "Sign");
    let keys = Message::plural("%1 key", "%1 keys");
    assert_eq!(catalog.translate(&keys.clone().arg(1_u32)), "1 clave");
    assert_eq!(catalog.translate(&keys.clone().arg(2_u32)), "2 claves dos");
    assert_eq!(catalog.translate(&keys.arg(7_u32)), "7 claves");
}

#[test]
fn missing_or_empty_translations_fall_back_to_english() {
    let installed = Installed::new("fallback", &mo(&sample(), false));
    let catalog = &installed.catalog;
    assert_eq!(catalog.translate(&Message::new("Empty")), "Empty");
    assert_eq!(
        catalog.translate(&Message::new("Not in the catalog %1").arg("x")),
        "Not in the catalog x"
    );
}

#[test]
fn a_corrupt_catalog_on_disk_translates_nothing() {
    let installed = Installed::new("corrupt", b"\xde\x12\x04\x95garbage");
    assert_eq!(
        installed.catalog.translate(&Message::new("Unlock")),
        "Unlock"
    );
}

#[test]
fn kuit_markup_is_plain_text_and_arguments_keep_their_characters() {
    let entries: Vec<(&[u8], &[u8])> = vec![
        (
            b"Open %1",
            "<filename>%1</filename> &amp; <emphasis>more</emphasis>".as_bytes(),
        ),
        (b"One <b>file</b>", b"One <b>archivo</b>"),
    ];
    let installed = Installed::new("kuit", &mo(&entries, false));
    let catalog = &installed.catalog;
    assert_eq!(
        catalog.translate(&Message::new("Open %1").arg("<b>&x</b>")),
        "<b>&x</b> & more"
    );
    assert_eq!(
        catalog.translate(&Message::new("One <b>file</b>")),
        "One <b>archivo</b>"
    );
}

#[test]
fn malformed_language_names_are_ignored() {
    let installed = Installed::new("language", &mo(&sample(), false));
    installed.catalog.set_language("es; rm -rf /");
    installed.catalog.set_language(&"e".repeat(200));
    assert_eq!(
        installed.catalog.translate(&Message::new("Unlock")),
        "Desbloquear"
    );
}

#[test]
fn integers_follow_the_locale_grouping() {
    use super::group_digits;
    assert_eq!(group_digits("1234567", ".", &[3]), "1.234.567");
    assert_eq!(group_digits("1234567", ",", &[3, 2]), "12,34,567");
    assert_eq!(group_digits("1234567", " ", &[3, 0]), "1 234 567");
    assert_eq!(group_digits("1234567", ".", &[3, 255]), "1234.567");
    assert_eq!(group_digits("1234", ".", &[3, 255]), "1.234");
    assert_eq!(group_digits("12", ".", &[3]), "12");
    assert_eq!(group_digits("1234567", "", &[3]), "1234567");
    assert_eq!(group_digits("1234567", ".", &[]), "1234567");
}
