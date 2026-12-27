//! Reads the rules of Apple's [Password Manager Resources] and of the
//! `passwordrules` attribute of web pages.
//!
//! Nothing else in this crate knows about this format.
//!
//! [Password Manager Resources]: https://github.com/apple/password-manager-resources

use thiserror::Error;

use crate::charset::CharSet;
use crate::site::{SitePolicy, SiteQuota};

/// Why some rules cannot be used. Ignoring what is not understood would give
/// passwords that the site refuses.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum RulesError {
    /// The text stops making sense at this character, counting from zero.
    #[error("malformed rules at character {position}")]
    Malformed { position: u32 },
    #[error("unknown rule `{name}`")]
    UnknownRule { name: String },
    #[error("unknown class of characters `{name}`")]
    UnknownClass { name: String },
    /// A known rule that [`SitePolicy`] cannot express.
    #[error("the rule `{name}` is not supported")]
    UnsupportedRule { name: String },
}

/// Characters as the format groups them.
enum Class {
    Characters(CharSet),
    /// `unicode`: anything.
    Any,
}

const PRINTABLE: (u32, u32) = (0x20, 0x7E);

/// Translates rules such as
/// `minlength: 8; required: lower; required: digit, [-_]; max-consecutive: 2`.
///
/// Each `required` is a quota of at least one character, named as it is
/// written; the same one twice asks for two. What is neither required nor
/// allowed is refused, unless the rules mention no characters at all: then
/// printable ASCII is allowed.
pub fn parse_rules(rules: &str) -> Result<SitePolicy, RulesError> {
    let mut reader = Reader {
        characters: rules.chars().collect(),
        position: 0,
    };
    let mut policy = SitePolicy::default();
    let mut accepted = Some(CharSet::default());
    let mut accept = |class: &Class| match class {
        Class::Characters(characters) => {
            accepted = accepted.take().map(|accepted| accepted.union(characters));
        }
        Class::Any => accepted = None,
    };
    let mut quotas: Vec<(CharSet, SiteQuota)> = Vec::new();

    loop {
        reader.skip_spaces();
        if reader.take(';') {
            continue;
        }
        if reader.peek().is_none() {
            break;
        }
        let name = reader.identifier()?;
        if !reader.take(':') {
            return Err(reader.malformed());
        }
        reader.skip_spaces();
        match name.as_str() {
            "allowed" => {
                for class in reader.classes()?.0 {
                    accept(&class);
                }
            }
            "required" => {
                let (classes, id) = reader.classes()?;
                classes.iter().for_each(&mut accept);
                if let Some(characters) = union(&classes) {
                    match quotas.iter_mut().find(|(known, _)| *known == characters) {
                        Some((_, quota)) => quota.min += 1,
                        None => {
                            let quota = SiteQuota {
                                id,
                                characters: characters.iter().collect(),
                                min: 1,
                                max: None,
                            };
                            quotas.push((characters, quota));
                        }
                    }
                }
            }
            "minlength" => raise(&mut policy.min_length, reader.number()?, u32::max),
            "maxlength" => raise(&mut policy.max_length, reader.number()?, u32::min),
            "max-consecutive" => raise(&mut policy.max_consecutive, reader.number()?, u32::min),
            "max-repeating" | "max-sequential" => {
                return Err(RulesError::UnsupportedRule { name });
            }
            _ => return Err(RulesError::UnknownRule { name }),
        }
        reader.skip_spaces();
        if reader.peek().is_some_and(|next| next != ';') {
            return Err(reader.malformed());
        }
    }
    policy.quotas = quotas.into_iter().map(|(_, quota)| quota).collect();
    policy.allowed = accepted
        .map(|accepted| {
            if accepted.is_empty() {
                CharSet::from_ranges([PRINTABLE])
            } else {
                accepted
            }
        })
        .map(|accepted| accepted.iter().collect());
    Ok(policy)
}

/// Keeps the stricter of two limits. A rule without a value, or with zero,
/// says nothing.
fn raise(limit: &mut Option<u32>, value: Option<u32>, stricter: fn(u32, u32) -> u32) {
    if let Some(value) = value.filter(|value| *value > 0) {
        *limit = Some(limit.map_or(value, |limit| stricter(limit, value)));
    }
}

/// The characters that satisfy a requirement, or `None` if there is nothing
/// to require: any character does, or none was given.
fn union(classes: &[Class]) -> Option<CharSet> {
    let characters = classes
        .iter()
        .try_fold(CharSet::default(), |union, class| match class {
            Class::Characters(characters) => Some(union.union(characters)),
            Class::Any => None,
        })?;
    (!characters.is_empty()).then_some(characters)
}

fn named(name: &str) -> Option<Class> {
    let ranges: &[(u32, u32)] = match name.to_ascii_lowercase().as_str() {
        "lower" => &[(0x61, 0x7A)],
        "upper" => &[(0x41, 0x5A)],
        "digit" => &[(0x30, 0x39)],
        "special" => &[(0x20, 0x2F), (0x3A, 0x40), (0x5B, 0x60), (0x7B, 0x7E)],
        "ascii-printable" => &[PRINTABLE],
        "unicode" => return Some(Class::Any),
        _ => return None,
    };
    Some(Class::Characters(CharSet::from_ranges(
        ranges.iter().copied(),
    )))
}

struct Reader {
    characters: Vec<char>,
    position: usize,
}

impl Reader {
    fn peek(&self) -> Option<char> {
        self.characters.get(self.position).copied()
    }

    fn take(&mut self, expected: char) -> bool {
        let found = self.peek() == Some(expected);
        self.position += usize::from(found);
        found
    }

    fn take_while(&mut self, matches: impl Fn(char) -> bool) -> String {
        let taken: String = self.characters[self.position..]
            .iter()
            .take_while(|character| matches(**character))
            .collect();
        self.position += taken.chars().count();
        taken
    }

    fn skip_spaces(&mut self) {
        self.take_while(|character| character.is_ascii_whitespace());
    }

    fn malformed(&self) -> RulesError {
        RulesError::Malformed {
            position: u32::try_from(self.position).unwrap_or(u32::MAX),
        }
    }

    fn identifier(&mut self) -> Result<String, RulesError> {
        let name = self.take_while(|character| character.is_ascii_alphabetic() || character == '-');
        if name.is_empty() {
            return Err(self.malformed());
        }
        Ok(name)
    }

    fn number(&mut self) -> Result<Option<u32>, RulesError> {
        let start = self.position;
        let digits = self.take_while(|character| character.is_ascii_digit());
        if digits.is_empty() {
            return Ok(None);
        }
        digits.parse().map(Some).map_err(|_| {
            self.position = start;
            self.malformed()
        })
    }

    /// Classes separated by commas, and how they are written.
    fn classes(&mut self) -> Result<(Vec<Class>, String), RulesError> {
        let start = self.position;
        let mut classes = Vec::new();
        let mut end = start;
        while self.peek().is_some_and(|next| next != ';') {
            if self.take('[') {
                classes.push(Class::Characters(self.custom()?));
            } else {
                let name = self.identifier()?;
                classes.push(named(&name).ok_or(RulesError::UnknownClass { name })?);
            }
            end = self.position;
            self.skip_spaces();
            if !self.take(',') {
                break;
            }
            self.skip_spaces();
            if self.peek().is_none_or(|next| next == ';') {
                return Err(self.malformed());
            }
        }
        Ok((classes, self.characters[start..end].iter().collect()))
    }

    /// The characters up to the closing bracket. Like Apple's own parser, `]`
    /// only counts right before it, `-` only at the start, and characters
    /// outside printable ASCII are left out.
    fn custom(&mut self) -> Result<CharSet, RulesError> {
        let start = self.position;
        let mut inside = self.take_while(|character| character != ']');
        if !self.take(']') {
            return Err(self.malformed());
        }
        if self.take(']') {
            inside.push(']');
        }
        let printable = CharSet::from_ranges([PRINTABLE]);
        let characters = inside
            .chars()
            .enumerate()
            .filter(|(index, character)| *character != '-' || *index == 0)
            .map(|(_, character)| character)
            .filter(|character| printable.contains(*character))
            .collect::<CharSet>();
        if inside.is_empty() {
            self.position = start;
            return Err(self.malformed());
        }
        Ok(characters)
    }
}
