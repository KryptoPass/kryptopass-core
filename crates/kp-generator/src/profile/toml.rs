//! Reading TOML values with their place in the file. Keys are taken one by
//! one, so those left at the end are the ones that do not belong.

use toml::Spanned;
use toml::de::{DeTable, DeValue};

use super::error::{ParseError, ParseErrorKind};

type Result<T> = std::result::Result<T, ParseError>;

/// A value with its key.
#[derive(Clone)]
pub(super) struct Node<'a> {
    source: &'a str,
    path: String,
    /// Where the value starts, in bytes.
    place: usize,
    value: &'a DeValue<'a>,
}

pub(super) struct Table<'a> {
    source: &'a str,
    path: String,
    /// Missing for the whole file, which has no line of its own.
    place: Option<usize>,
    /// In the order of the file.
    entries: Vec<(&'a str, usize, Node<'a>)>,
}

impl<'a> Table<'a> {
    pub(super) fn root(source: &'a str, table: &'a Spanned<DeTable<'a>>) -> Self {
        Self::new(source, String::new(), None, table.get_ref())
    }

    fn new(source: &'a str, path: String, place: Option<usize>, table: &'a DeTable<'a>) -> Self {
        let mut entries: Vec<_> = table
            .iter()
            .map(|(key, value)| {
                let name = key.get_ref().as_ref();
                let path = if path.is_empty() {
                    name.to_owned()
                } else {
                    format!("{path}.{name}")
                };
                let node = Node {
                    source,
                    path,
                    place: value.span().start,
                    value: value.get_ref(),
                };
                (name, key.span().start, node)
            })
            .collect();
        entries.sort_by_key(|(_, place, _)| *place);
        Self {
            source,
            path,
            place,
            entries,
        }
    }

    pub(super) fn take(&mut self, key: &str) -> Option<Node<'a>> {
        let index = self.entries.iter().position(|(name, _, _)| *name == key)?;
        Some(self.entries.remove(index).2)
    }

    pub(super) fn require(&mut self, key: &str) -> Result<Node<'a>> {
        self.take(key).ok_or_else(|| {
            let path = if self.path.is_empty() {
                key.to_owned()
            } else {
                format!("{}.{key}", self.path)
            };
            error(self.source, ParseErrorKind::MissingKey, path, self.place)
        })
    }

    /// Every key that was not taken, with its value.
    pub(super) fn rest(&mut self) -> Vec<(&'a str, Node<'a>)> {
        std::mem::take(&mut self.entries)
            .into_iter()
            .map(|(name, _, node)| (name, node))
            .collect()
    }

    /// Refuses keys that were not taken.
    pub(super) fn finish(self) -> Result<()> {
        match self.entries.into_iter().next() {
            Some((_, place, node)) => Err(error(
                self.source,
                ParseErrorKind::UnknownKey,
                node.path,
                Some(place),
            )),
            None => Ok(()),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl<'a> Node<'a> {
    pub(super) fn error(&self, kind: ParseErrorKind) -> ParseError {
        error(self.source, kind, self.path.clone(), Some(self.place))
    }

    fn typed<T>(&self, value: Option<T>) -> Result<T> {
        value.ok_or_else(|| self.error(ParseErrorKind::WrongType))
    }

    pub(super) fn text(&self) -> Result<&'a str> {
        self.typed(self.value.as_str())
    }

    pub(super) fn boolean(&self) -> Result<bool> {
        self.typed(self.value.as_bool())
    }

    pub(super) fn is_integer(&self) -> bool {
        self.value.is_integer()
    }

    pub(super) fn integer(&self) -> Result<u32> {
        let integer = self.typed(self.value.as_integer())?;
        u32::from_str_radix(integer.as_str(), integer.radix())
            .map_err(|_| self.error(ParseErrorKind::NumberOutOfRange))
    }

    pub(super) fn positive(&self) -> Result<u32> {
        match self.integer()? {
            0 => Err(self.error(ParseErrorKind::NumberOutOfRange)),
            value => Ok(value),
        }
    }

    pub(super) fn table(&self) -> Result<Table<'a>> {
        let table = self.typed(self.value.as_table())?;
        let path = self.path.clone();
        Ok(Table::new(self.source, path, Some(self.place), table))
    }

    pub(super) fn is_list(&self) -> bool {
        self.value.is_array()
    }

    pub(super) fn list(&self) -> Result<Vec<Node<'a>>> {
        let list = self.typed(self.value.as_array())?;
        Ok(list
            .iter()
            .enumerate()
            .map(|(index, value)| Node {
                source: self.source,
                path: format!("{}[{index}]", self.path),
                place: value.span().start,
                value: value.get_ref(),
            })
            .collect())
    }

    pub(super) fn non_empty_list(&self) -> Result<Vec<Node<'a>>> {
        let list = self.list()?;
        if list.is_empty() {
            return Err(self.error(ParseErrorKind::EmptyList));
        }
        Ok(list)
    }
}

pub(super) fn error(
    source: &str,
    kind: ParseErrorKind,
    path: String,
    place: Option<usize>,
) -> ParseError {
    let before = place.and_then(|place| source.get(..place));
    let from_one = |count: usize| u32::try_from(count).ok()?.checked_add(1);
    ParseError {
        kind,
        path,
        line: before.and_then(|before| from_one(before.matches('\n').count())),
        column: before.and_then(|before| {
            let line = before.rsplit('\n').next()?;
            from_one(line.chars().count())
        }),
    }
}
