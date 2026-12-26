//! How strong a new passphrase looks, for the bar of the dialog.
//!
//! gpg-agent's own estimate is little more than the length, so ten characters
//! would fill the bar. This one counts what a guesser has to try, in powers of
//! ten, and gives a word the weight of one drawn from a list, in any language.
//! It knows no dictionary: a famous quote still looks strong.

use std::collections::HashSet;

use zeroize::Zeroizing;

/// Guesses for one word drawn from a list of 7776 (Diceware).
const WORD: f64 = 3.9;
/// Letters after which a run counts as more than one word.
const WORD_LETTERS: f64 = 6.0;
const LETTER: f64 = 1.4;
/// A letter where upper and lower case alternate, as in a generated password.
const MIXED_LETTER: f64 = 1.7;
const DIGIT: f64 = 1.0;
const SYMBOL: f64 = 1.5;
/// Five words fill the bar.
const FULL: f64 = WORD * 5.0;
/// Under this percentage the bar is red. Four words are over it, three are not.
const ENOUGH: i32 = 70;

/// The answer to `INQUIRE QUALITY`: 0 to 100, negative while it is weak,
/// which pinentry paints red. `escaped` is the passphrase as pinentry sends it.
pub(crate) fn bar_value(escaped: &[u8]) -> i32 {
    let bytes = unescape(escaped);
    let text = Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned());
    let percent = (guesses(&text) / FULL * 100.0).min(100.0) as i32;
    if percent < ENOUGH { -percent } else { percent }
}

/// Powers of ten a guesser has to try. Repeated words, repeated symbols and
/// digits in sequence add nothing.
fn guesses(text: &str) -> f64 {
    let mut words = HashSet::new();
    let letters: f64 = text
        .split(|character: char| !character.is_alphabetic())
        .filter(|word| !word.is_empty() && words.insert(*word))
        .map(word_guesses)
        .sum();
    let mut symbols = HashSet::new();
    let mut previous: Option<char> = None;
    let mut others = 0.0;
    for character in text.chars() {
        if let Some(digit) = character.to_digit(10) {
            let follows = previous
                .and_then(|previous| previous.to_digit(10))
                .is_some_and(|previous| previous.abs_diff(digit) <= 1);
            if !follows {
                others += DIGIT;
            }
        } else if !character.is_alphabetic()
            && !character.is_whitespace()
            && symbols.insert(character)
        {
            others += SYMBOL;
        }
        previous = Some(character);
    }
    letters + others
}

fn word_guesses(word: &str) -> f64 {
    let length = word.chars().count() as f64;
    let distinct = word.chars().collect::<HashSet<_>>().len() as f64;
    let inner_uppercase = word.chars().skip(1).any(char::is_uppercase);
    let lowercase = word.chars().any(char::is_lowercase);
    if inner_uppercase && lowercase {
        return distinct * MIXED_LETTER;
    }
    (distinct * LETTER).min(WORD * (length / WORD_LETTERS).max(1.0))
}

/// Undoes pinentry's escaping: `+` is a space and `%XX` a byte.
fn unescape(escaped: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(escaped.len()));
    let mut rest = escaped;
    while let [first, tail @ ..] = rest {
        rest = tail;
        match (first, tail) {
            (b'+', _) => bytes.push(b' '),
            (b'%', [high, low, after @ ..]) => match (hex(*high), hex(*low)) {
                (Some(high), Some(low)) => {
                    bytes.push(high << 4 | low);
                    rest = after;
                }
                _ => bytes.push(b'%'),
            },
            (byte, _) => bytes.push(*byte),
        }
    }
    bytes
}

fn hex(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}
