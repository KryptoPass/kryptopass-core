use crate::{Argument, Message, format_date};

#[test]
fn placeholders_are_filled_in_one_pass() {
    let message = Message::new("%1 wants %2 in %1").arg("Git").arg("commit");
    assert_eq!(message.source(), "Git wants commit in Git");
}

#[test]
fn arguments_are_never_interpreted() {
    let message = Message::new("%1 and %2").arg("100%2").arg("%1");
    assert_eq!(message.source(), "100%2 and %1");
}

#[test]
fn multi_digit_and_missing_placeholders() {
    let arguments: Vec<Argument> = (1..=10).map(Argument::Unsigned).collect();
    let mut message = Message::new("%10 %1 %11 %0 %");
    for argument in arguments {
        message = message.arg(argument);
    }
    assert_eq!(message.source(), "10 1 %11 %0 %");
    assert_eq!(Message::new("%3").arg("a").source(), "%3");
}

#[test]
fn bare_percent_stays_literal() {
    assert_eq!(Message::new("100% ready").source(), "100% ready");
    assert_eq!(Message::new("%x").arg("a").source(), "%x");
}

#[test]
fn plural_form_comes_from_the_first_integer_argument() {
    let message = Message::plural("One key", "%1 keys");
    assert_eq!(message.clone().arg(1_u32).source(), "One key");
    assert_eq!(message.clone().arg(2_u32).source(), "2 keys");
    assert_eq!(message.clone().arg(0_u32).source(), "0 keys");
    assert_eq!(message.clone().arg(-2_i32).source(), "-2 keys");
    // A text argument does not choose the form; the first integer does.
    // The plural form is chosen even when a text comes before the count.
    assert_eq!(message.clone().arg("name").arg(3_u32).source(), "name keys");
    // Without a number, the singular.
    assert_eq!(message.source(), "One key");
}

#[test]
fn fill_uses_the_translation_template() {
    let message = Message::new("%1 wants %2").arg("Git").arg("100%2");
    assert_eq!(message.fill("%1 quiere %2"), "Git quiere 100%2");
}

#[test]
fn no_translator_gives_the_english_source() {
    // No translator is installed in this test binary.
    assert_eq!(Message::new("Hello").translate(), "Hello");
    assert_eq!(format_date(2026, 8, 30), "2026-08-30");
}

#[test]
fn macros_build_the_same_messages() {
    assert_eq!(crate::ki18n!("Hello").text(), "Hello");
    assert_eq!(crate::ki18nc!("@info", "Hi").context(), Some("@info"));
    assert_eq!(crate::ki18np!("a", "b").plural_text(), Some("b"));
    assert_eq!(crate::ki18ncp!("@info", "a", "b").context(), Some("@info"));
    assert_eq!(crate::i18n!("Hi %1", "x"), "Hi x");
    assert_eq!(crate::i18nc!("@info", "Hi"), "Hi");
    assert_eq!(crate::i18np!("One", "%1 many", 2_u32), "2 many");
    assert_eq!(crate::i18ncp!("@info", "One", "%1 many", 1_u32), "One");
}
