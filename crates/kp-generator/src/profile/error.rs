use thiserror::Error;

/// Why a file is not a valid profile, and where.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("{kind} (at `{path}`)")]
pub struct ParseError {
    pub kind: ParseErrorKind,
    /// The key in the file, such as `sets.kana.include[1]`. Empty for the
    /// file as a whole.
    pub path: String,
    /// Both from one, when the place in the file is known.
    pub line: Option<u32>,
    pub column: Option<u32>,
}

impl ParseError {
    /// An error of the file as a whole.
    pub(super) fn of_file(kind: ParseErrorKind) -> Self {
        Self {
            kind,
            path: String::new(),
            line: None,
            column: None,
        }
    }
}

/// What is wrong in a profile. Characters are given as code points because
/// some of them cannot be shown.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseErrorKind {
    #[error("invalid TOML: {message}")]
    Syntax { message: String },
    #[error("a required key is missing")]
    MissingKey,
    #[error("this key does not belong here")]
    UnknownKey,
    #[error("the value has the wrong type")]
    WrongType,
    #[error("this version of the format is not supported")]
    UnsupportedVersion,
    #[error("unknown type of profile")]
    UnknownType,
    #[error("the name has no visible character")]
    EmptyName,
    #[error("the number is outside its range")]
    NumberOutOfRange,
    #[error("the minimum is greater than the maximum")]
    DescendingRange,
    #[error("only one of `length` and `entropy` can be the goal")]
    TwoGoals,
    #[error("the quota limits nothing")]
    EmptyQuota,
    #[error("with an entropy goal, a quota can only have a minimum")]
    QuotaNeedsLength,
    #[error("the list needs at least one element")]
    EmptyList,
    #[error("the name of the set is reserved or malformed")]
    InvalidSetName,
    #[error("there is no set called `{name}`")]
    UnknownSet { name: String },
    #[error("the definition of `{name}` depends on itself")]
    CircularSet { name: String },
    #[error("the selector is empty")]
    EmptySelector,
    #[error("unknown prefix `{prefix}:`; `text:` takes characters literally")]
    UnknownPrefix { prefix: String },
    #[error("malformed code point; `text:` takes characters literally")]
    MalformedCodePoint,
    #[error("unknown Unicode block")]
    UnknownBlock,
    #[error("unknown Unicode script")]
    UnknownScript,
    #[error("unknown Unicode category")]
    UnknownCategory,
    #[error("unknown language")]
    UnknownLanguage,
    #[error("the word list for this language is not included")]
    DictionaryUnavailable,
    #[error("U+{code_point:04X} cannot be part of a secret")]
    ForbiddenCharacter { code_point: u32 },
    #[error("U+{code_point:04X} could change when the text is normalized")]
    UnstableCharacter { code_point: u32 },
    #[error("the separator is empty")]
    EmptySeparator,
    #[error("the separator does not always tell the words apart")]
    AmbiguousSeparator,
}
