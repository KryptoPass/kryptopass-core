//! Builds the tables of `kp-unicode` from the files Unicode publishes.
//!
//! A Rust rewrite of [`vscode-unicode-data`], the project behind the
//! suspicious characters VS Code highlights. It runs while `kp-unicode`
//! compiles and is never part of an app.
//!
//! | Module | Replaces | Reads |
//! |---|---|---|
//! | [`confusables`] | `getAmbiguousData` | `confusables.txt`, `corrections.txt`, `locales.txt` |
//! | [`invisible`] | the browser that drew every character | `DerivedCoreProperties.txt`, `PropList.txt` |
//! | [`ucd`] | the `ucd-full` package | `Scripts.txt`, `Blocks.txt` |
//! | [`locales`] | `rust-unicode-histogram` | the VS Code language packs |
//!
//! [`repertoire`] is ours: it reads [`files::v17`] for the password generator,
//! which fixes its own Unicode version.
//!
//! [`vscode-unicode-data`]: https://github.com/hediet/vscode-unicode-data

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod confusables;
pub mod invisible;
pub mod locales;
pub mod repertoire;
pub mod ucd;

/// The files this crate ships, as published, except for the last two.
pub mod files {
    /// Which characters look alike (UTS #39).
    pub const CONFUSABLES: &str = include_str!("../data/ucd/confusables.txt");
    /// The script of each character.
    pub const SCRIPTS: &str = include_str!("../data/ucd/Scripts.txt");
    /// The named blocks of code points.
    pub const BLOCKS: &str = include_str!("../data/ucd/Blocks.txt");
    /// Has `Default_Ignorable_Code_Point`.
    pub const DERIVED_CORE_PROPERTIES: &str = include_str!("../data/ucd/DerivedCoreProperties.txt");
    /// Has `White_Space`.
    pub const PROP_LIST: &str = include_str!("../data/ucd/PropList.txt");
    /// Our changes to `confusables.txt`.
    pub const CORRECTIONS: &str = include_str!("../data/corrections.txt");
    /// Look-alikes that are ordinary characters in each language.
    pub const LOCALES: &str = include_str!("../data/locales.txt");

    /// Unicode 17.0, apart from the files above so that updating one version
    /// never changes the other.
    pub mod v17 {
        /// The named blocks of code points.
        pub const BLOCKS: &str = include_str!("../data/ucd17/Blocks.txt");
        /// The script of each character.
        pub const SCRIPTS: &str = include_str!("../data/ucd17/Scripts.txt");
        /// The general category of each code point, assigned or not.
        pub const DERIVED_GENERAL_CATEGORY: &str =
            include_str!("../data/ucd17/DerivedGeneralCategory.txt");
        /// How marks are ordered when text is normalized.
        pub const DERIVED_COMBINING_CLASS: &str =
            include_str!("../data/ucd17/DerivedCombiningClass.txt");
        /// Has `NFC_Quick_Check`.
        pub const DERIVED_NORMALIZATION_PROPS: &str =
            include_str!("../data/ucd17/DerivedNormalizationProps.txt");
        /// Has `Default_Ignorable_Code_Point`.
        pub const DERIVED_CORE_PROPERTIES: &str =
            include_str!("../data/ucd17/DerivedCoreProperties.txt");
        /// Which characters look alike (UTS #39).
        pub const CONFUSABLES: &str = include_str!("../data/ucd17/confusables.txt");
    }
}

/// Why a data file could not be used.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum DataError {
    /// A line does not have the expected format.
    #[error("cannot read the line {0:?}")]
    Line(String),
    /// Following look-alikes from this character never ends.
    #[error("the look-alikes of {0:?} form a cycle")]
    Cycle(char),
}
