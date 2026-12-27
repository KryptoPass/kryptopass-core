//! The sets a profile defines, some in terms of others.

use std::collections::BTreeMap;

use super::error::{ParseError, ParseErrorKind};
use super::selector::{self, Selector};
use super::toml::{Node, Table};
use crate::alphabet::{BUILT_IN, built_in};
use crate::charset::CharSet;

type Result<T> = std::result::Result<T, ParseError>;

/// Names of the goals, which share a table with the sets.
const RESERVED: [&str; 2] = ["length", "entropy"];

pub(super) type Selectors<'a> = Vec<(Selector, Node<'a>)>;

/// How a set is written. `include`, then `keep`, then `exclude`.
struct Definition<'a> {
    include: Selectors<'a>,
    keep: Option<Selectors<'a>>,
    exclude: Selectors<'a>,
}

/// Every set by name, the built-in ones included.
pub(super) struct Sets(BTreeMap<String, CharSet>);

impl Sets {
    pub(super) fn parse(table: Option<Table<'_>>) -> Result<Self> {
        let mut definitions = BTreeMap::new();
        for (name, node) in table.map(|mut table| table.rest()).unwrap_or_default() {
            if !is_valid_name(name) {
                return Err(node.error(ParseErrorKind::InvalidSetName));
            }
            definitions.insert(name, (definition(&node)?, node));
        }
        let mut sets = Self(
            BUILT_IN
                .iter()
                .filter_map(|(name, _)| Some(((*name).to_owned(), built_in(name)?)))
                .collect(),
        );
        for (definition, _) in definitions.values() {
            for (selector, node) in definition.selectors() {
                if let Selector::Set(name) = selector {
                    if !sets.0.contains_key(name) && !definitions.contains_key(name.as_str()) {
                        return Err(node.error(ParseErrorKind::UnknownSet { name: name.clone() }));
                    }
                }
            }
        }
        // Each round solves the sets whose references are all solved.
        while !definitions.is_empty() {
            let ready: Vec<&str> = definitions
                .iter()
                .filter(|(_, (definition, _))| definition.references_only(&sets))
                .map(|(name, _)| *name)
                .collect();
            if ready.is_empty() {
                return Err(circular(&definitions));
            }
            for name in ready {
                if let Some((definition, _)) = definitions.remove(name) {
                    let characters = sets.resolve(&definition)?;
                    sets.0.insert(name.to_owned(), characters);
                }
            }
        }
        Ok(sets)
    }

    pub(super) fn get(&self, name: &str) -> Option<&CharSet> {
        self.0.get(name)
    }

    fn resolve(&self, definition: &Definition<'_>) -> Result<CharSet> {
        let mut characters = self.include(&definition.include)?;
        if let Some(keep) = &definition.keep {
            characters = characters.intersect(&self.matching(keep)?);
        }
        Ok(characters.subtract(&self.matching(&definition.exclude)?))
    }

    /// The characters a list adds.
    pub(super) fn include(&self, selectors: &Selectors<'_>) -> Result<CharSet> {
        self.union(selectors, |selector, node| {
            selector::included(selector).map_err(|kind| node.error(kind))
        })
    }

    /// The characters a list keeps or leaves out.
    pub(super) fn matching(&self, selectors: &Selectors<'_>) -> Result<CharSet> {
        self.union(selectors, |selector, _| Ok(selector::matched(selector)))
    }

    fn union(
        &self,
        selectors: &Selectors<'_>,
        characters: impl Fn(&Selector, &Node<'_>) -> Result<CharSet>,
    ) -> Result<CharSet> {
        selectors
            .iter()
            .try_fold(CharSet::default(), |union, (selector, node)| {
                let found = match selector {
                    Selector::Set(name) => self.get(name).cloned().ok_or_else(|| {
                        node.error(ParseErrorKind::UnknownSet { name: name.clone() })
                    })?,
                    other => characters(other, node)?,
                };
                Ok(union.union(&found))
            })
    }
}

impl<'a> Definition<'a> {
    fn selectors(&self) -> impl Iterator<Item = &(Selector, Node<'a>)> {
        self.include
            .iter()
            .chain(self.keep.iter().flatten())
            .chain(&self.exclude)
    }

    fn references_only(&self, sets: &Sets) -> bool {
        self.selectors().all(|(selector, _)| match selector {
            Selector::Set(name) => sets.get(name).is_some(),
            _ => true,
        })
    }
}

/// The error for a set that is part of a cycle, and not merely stuck behind
/// one: going from set to set always ends up walking a cycle.
fn circular(unsolved: &BTreeMap<&str, (Definition<'_>, Node<'_>)>) -> ParseError {
    let next = |name: &str| {
        let (definition, _) = unsolved.get(name)?;
        let references = definition.selectors().filter_map(|(selector, _)| {
            let Selector::Set(name) = selector else {
                return None;
            };
            Some(*unsolved.get_key_value(name.as_str())?.0)
        });
        references.min()
    };
    let first = unsolved.keys().next().copied().unwrap_or_default();
    let inside = (0..unsolved.len()).fold(first, |name, _| next(name).unwrap_or(name));
    let mut cycle = vec![inside];
    while let Some(name) = cycle.last().and_then(|name| next(name)) {
        if name == inside {
            break;
        }
        cycle.push(name);
    }
    let name = cycle.into_iter().min().unwrap_or(first);
    let kind = ParseErrorKind::CircularSet {
        name: name.to_owned(),
    };
    match unsolved.get(name) {
        Some((_, node)) => node.error(kind),
        None => ParseError::of_file(kind),
    }
}

fn is_valid_name(name: &str) -> bool {
    name.starts_with(|first: char| first.is_ascii_lowercase())
        && name
            .chars()
            .all(|it| it.is_ascii_lowercase() || it.is_ascii_digit() || matches!(it, '-' | '_'))
        && !RESERVED.contains(&name)
        && built_in(name).is_none()
}

fn definition<'a>(node: &Node<'a>) -> Result<Definition<'a>> {
    if node.is_list() {
        return Ok(Definition {
            include: selectors(&node.non_empty_list()?)?,
            keep: None,
            exclude: Vec::new(),
        });
    }
    let mut table = node.table()?;
    let definition = Definition {
        include: selectors(&table.require("include")?.non_empty_list()?)?,
        keep: table
            .take("keep")
            .map(|node| selectors(&node.non_empty_list()?))
            .transpose()?,
        exclude: optional(table.take("exclude"))?,
    };
    table.finish()?;
    Ok(definition)
}

/// The selectors of a list that may be missing or empty.
pub(super) fn optional(node: Option<Node<'_>>) -> Result<Selectors<'_>> {
    node.map_or(Ok(Vec::new()), |node| selectors(&node.list()?))
}

fn selectors<'a>(nodes: &[Node<'a>]) -> Result<Selectors<'a>> {
    nodes
        .iter()
        .map(|node| {
            let selector = selector::parse(node.text()?).map_err(|kind| node.error(kind))?;
            Ok((selector, node.clone()))
        })
        .collect()
}
