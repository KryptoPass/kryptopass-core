//! Translation with KDE's conventions, from any Rust crate.
//!
//! Texts are English and marked with the same names KDE uses in C++ and QML,
//! so `Messages.sh` extracts them into the one catalog with the same rules:
//!
//! ```ignore
//! use kryptopass_i18n::{i18n, i18nc, i18np, ki18nc, Message};
//!
//! let title = i18nc!("@title:window", "Sign commit");
//! let line = i18n!("%1 wants to sign a commit in %2", actor, project);
//! let count = i18np!("One key", "%1 keys", keys.len());
//! // Translated later, where it is shown (KDE's ki18n):
//! const SIGN: Message = ki18nc!("@action:button", "Sign");
//! let label = SIGN.to_string();
//! ```
//!
//! - `i18n!`, `i18nc!`, `i18np!`, `i18ncp!` translate now and return a `String`.
//! - `ki18n!`, `ki18nc!`, `ki18np!`, `ki18ncp!` build a [`Message`] that is
//!   translated when it is turned into text; arguments are added with
//!   [`Message::arg`].
//! - `%1`, `%2`… are replaced in one pass; an argument is never interpreted,
//!   so a `%` inside a name stays literal. In a plural message the first
//!   integer argument chooses the form.
//!
//! Who translates is the [`Translator`] installed with [`set_translator`]: KI18n
//! in the Qt application, [`GettextCatalog`] where there is no Qt (pinentry,
//! command-line tools). Both read the same compiled catalog. Until one is
//! installed, texts come out in English.

mod catalog;
mod kuit;
mod plural;

use std::borrow::Cow;
use std::fmt;
use std::sync::{Arc, RwLock};

pub use catalog::GettextCatalog;

/// A text to translate: source, optional context and plural form, and the
/// arguments for its placeholders. KDE's `KLocalizedString`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    context: Option<Cow<'static, str>>,
    text: Cow<'static, str>,
    plural: Option<Cow<'static, str>>,
    arguments: Vec<Argument>,
}

/// A value for a `%N` placeholder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Argument {
    Text(String),
    Integer(i64),
    Unsigned(u64),
}

impl Argument {
    fn count(&self) -> Option<u64> {
        match self {
            Argument::Text(_) => None,
            Argument::Integer(value) => Some(value.unsigned_abs()),
            Argument::Unsigned(value) => Some(*value),
        }
    }
}

impl fmt::Display for Argument {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Argument::Text(text) => formatter.write_str(text),
            Argument::Integer(value) => write!(formatter, "{value}"),
            Argument::Unsigned(value) => write!(formatter, "{value}"),
        }
    }
}

impl From<&str> for Argument {
    fn from(value: &str) -> Self {
        Argument::Text(value.to_owned())
    }
}

impl From<String> for Argument {
    fn from(value: String) -> Self {
        Argument::Text(value)
    }
}

impl From<&String> for Argument {
    fn from(value: &String) -> Self {
        Argument::Text(value.clone())
    }
}

impl From<Message> for Argument {
    fn from(value: Message) -> Self {
        Argument::Text(value.to_string())
    }
}

macro_rules! signed_argument {
    ($($kind:ty),*) => {$(
        impl From<$kind> for Argument {
            fn from(value: $kind) -> Self {
                Argument::Integer(i64::from(value))
            }
        }
    )*};
}
signed_argument!(i8, i16, i32, i64);

macro_rules! unsigned_argument {
    ($($kind:ty),*) => {$(
        impl From<$kind> for Argument {
            fn from(value: $kind) -> Self {
                Argument::Unsigned(u64::from(value))
            }
        }
    )*};
}
unsigned_argument!(u8, u16, u32, u64);

impl From<usize> for Argument {
    fn from(value: usize) -> Self {
        Argument::Unsigned(u64::try_from(value).unwrap_or(u64::MAX))
    }
}

impl Message {
    /// `ki18n`: a text without context.
    pub const fn new(text: &'static str) -> Self {
        Self {
            context: None,
            text: Cow::Borrowed(text),
            plural: None,
            arguments: Vec::new(),
        }
    }

    /// `ki18nc`: a text with a context that tells translators how it is used.
    pub const fn with_context(context: &'static str, text: &'static str) -> Self {
        Self {
            context: Some(Cow::Borrowed(context)),
            text: Cow::Borrowed(text),
            plural: None,
            arguments: Vec::new(),
        }
    }

    /// `ki18np`: a text with singular and plural forms.
    pub const fn plural(singular: &'static str, plural: &'static str) -> Self {
        Self {
            context: None,
            text: Cow::Borrowed(singular),
            plural: Some(Cow::Borrowed(plural)),
            arguments: Vec::new(),
        }
    }

    /// `ki18ncp`: context, singular and plural.
    pub const fn with_context_plural(
        context: &'static str,
        singular: &'static str,
        plural: &'static str,
    ) -> Self {
        Self {
            context: Some(Cow::Borrowed(context)),
            text: Cow::Borrowed(singular),
            plural: Some(Cow::Borrowed(plural)),
            arguments: Vec::new(),
        }
    }

    /// The message with `value` for its next placeholder.
    #[must_use]
    pub fn arg(mut self, value: impl Into<Argument>) -> Self {
        self.arguments.push(value.into());
        self
    }

    /// The message with `arguments` for its placeholders, in order.
    #[must_use]
    pub fn args<I>(mut self, arguments: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<Argument>,
    {
        self.arguments.extend(arguments.into_iter().map(Into::into));
        self
    }

    pub fn context(&self) -> Option<&str> {
        self.context.as_deref()
    }

    /// The source text, or its singular form.
    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn plural_text(&self) -> Option<&str> {
        self.plural.as_deref()
    }

    pub fn arguments(&self) -> &[Argument] {
        &self.arguments
    }

    /// The number that chooses the plural form: the first integer argument.
    pub fn count(&self) -> Option<u64> {
        self.plural.as_ref()?;
        self.arguments.iter().find_map(Argument::count)
    }

    /// The English source template for the number of arguments (the plural
    /// form when the first integer is not 1), before arguments are filled.
    pub(crate) fn template(&self) -> &str {
        match (&self.plural, self.count()) {
            (Some(plural), Some(count)) if count != 1 => plural.as_ref(),
            _ => self.text.as_ref(),
        }
    }

    /// The English source with its arguments, as shown without a translation.
    pub fn source(&self) -> String {
        let template = self.template();
        self.fill(template)
    }

    /// `template` (a translation of this message) with the arguments in its
    /// placeholders. For engines that translate the template themselves.
    pub fn fill(&self, template: &str) -> String {
        self.fill_with(template, |argument| argument.to_string())
    }

    /// Like [`Self::fill`], formatting each argument with `format`; engines
    /// without a locale-aware number formatter use it to localize digits.
    pub fn fill_with(&self, template: &str, format: impl Fn(&Argument) -> String) -> String {
        let mut output = String::with_capacity(template.len());
        let mut rest = template;
        while let Some(start) = rest.find('%') {
            output.push_str(&rest[..start]);
            rest = &rest[start + 1..];
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            let argument = rest[..digits]
                .parse::<usize>()
                .ok()
                .and_then(|number| number.checked_sub(1))
                .and_then(|index| self.arguments.get(index));
            match argument {
                Some(argument) => {
                    output.push_str(&format(argument));
                    rest = &rest[digits..];
                }
                None => output.push('%'),
            }
        }
        output.push_str(rest);
        output
    }

    /// The message in the person's language, arguments in place.
    pub fn translate(&self) -> String {
        match current() {
            Some(translator) => translator.translate(self),
            None => self.source(),
        }
    }
}

impl fmt::Display for Message {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.translate())
    }
}

/// Turns messages into the person's language.
pub trait Translator: Send + Sync {
    /// `message` translated, with its arguments in place. Untranslated
    /// messages come out as [`Message::source`].
    fn translate(&self, message: &Message) -> String;

    /// A calendar date as people read it in this language. ISO by default.
    fn format_date(&self, year: i32, month: u32, day: u32) -> String {
        format!("{year:04}-{month:02}-{day:02}")
    }
}

static TRANSLATOR: RwLock<Option<Arc<dyn Translator>>> = RwLock::new(None);

/// Makes `translator` the one every message uses from now on.
pub fn set_translator(translator: Arc<dyn Translator>) {
    if let Ok(mut current) = TRANSLATOR.write() {
        *current = Some(translator);
    }
}

fn current() -> Option<Arc<dyn Translator>> {
    TRANSLATOR.read().ok().and_then(|current| current.clone())
}

/// A date in the person's language, or ISO without a translator.
pub fn format_date(year: i32, month: u32, day: u32) -> String {
    match current() {
        Some(translator) => translator.format_date(year, month, day),
        None => format!("{year:04}-{month:02}-{day:02}"),
    }
}

/// `ki18n`: a [`Message`] translated later.
#[macro_export]
macro_rules! ki18n {
    ($text:literal) => {
        $crate::Message::new($text)
    };
}

/// `ki18nc`: a [`Message`] with context, translated later.
#[macro_export]
macro_rules! ki18nc {
    ($context:literal, $text:literal) => {
        $crate::Message::with_context($context, $text)
    };
}

/// `ki18np`: a plural [`Message`], translated later.
#[macro_export]
macro_rules! ki18np {
    ($singular:literal, $plural:literal) => {
        $crate::Message::plural($singular, $plural)
    };
}

/// `ki18ncp`: a plural [`Message`] with context, translated later.
#[macro_export]
macro_rules! ki18ncp {
    ($context:literal, $singular:literal, $plural:literal) => {
        $crate::Message::with_context_plural($context, $singular, $plural)
    };
}

/// `i18n`: the text translated now, with its arguments.
#[macro_export]
macro_rules! i18n {
    ($text:literal $(, $argument:expr)* $(,)?) => {
        $crate::Message::new($text)$(.arg($argument))*.translate()
    };
}

/// `i18nc`: the text with context translated now, with its arguments.
#[macro_export]
macro_rules! i18nc {
    ($context:literal, $text:literal $(, $argument:expr)* $(,)?) => {
        $crate::Message::with_context($context, $text)$(.arg($argument))*.translate()
    };
}

/// `i18np`: the form for `count` translated now; `count` is `%1`.
#[macro_export]
macro_rules! i18np {
    ($singular:literal, $plural:literal, $count:expr $(, $argument:expr)* $(,)?) => {
        $crate::Message::plural($singular, $plural)
            .arg($count)$(.arg($argument))*.translate()
    };
}

/// `i18ncp`: with context, the form for `count` translated now.
#[macro_export]
macro_rules! i18ncp {
    ($context:literal, $singular:literal, $plural:literal, $count:expr $(, $argument:expr)* $(,)?) => {
        $crate::Message::with_context_plural($context, $singular, $plural)
            .arg($count)$(.arg($argument))*.translate()
    };
}

#[cfg(test)]
#[path = "lib_tests.rs"]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
