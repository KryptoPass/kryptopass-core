//! From the TOML file to a profile, refusing anything it does not know.

use toml::de::DeTable;

use super::error::{ParseError, ParseErrorKind};
use super::sets::{Sets, optional};
use super::toml::{Node, Table, error};
use super::{CharacterGoal, CharacterProfile, Profile, ProfileKind, Rules};
use crate::alphabet::{BUILT_IN, Lookalikes, unstable_in};
use crate::charset::CharSet;
use crate::passphrase::{self, PassphraseProfile, Style};
use crate::problem::Quota;

type Result<T> = std::result::Result<T, ParseError>;

const VERSION: &str = "0.1.0";

/// Reads a profile in version `0.1.0` of the format. Every selector is
/// resolved here, so a valid profile never fails later because of its text.
pub fn parse_profile(toml: &str) -> Result<Profile> {
    let document = DeTable::parse(toml).map_err(|failure| {
        let message = failure.message().to_owned();
        let kind = ParseErrorKind::Syntax { message };
        let place = failure.span().map(|span| span.start);
        error(toml, kind, String::new(), place)
    })?;
    let mut root = Table::root(toml, &document);
    let version = root.require("version")?;
    if version.text()? != VERSION {
        return Err(version.error(ParseErrorKind::UnsupportedVersion));
    }
    let kind_node = root.require("type")?;
    let kind = match kind_node.text()? {
        "password" => ProfileKind::Password,
        "passphrase" => ProfileKind::Passphrase,
        "pin" => ProfileKind::Pin,
        _ => return Err(kind_node.error(ParseErrorKind::UnknownType)),
    };
    let name = root.take("name").map(|node| name(&node)).transpose()?;
    let rules = match kind {
        ProfileKind::Password => Rules::Characters(password(&mut root)?),
        ProfileKind::Pin => Rules::Characters(pin(&mut root)?),
        ProfileKind::Passphrase => Rules::Passphrase(passphrase(&mut root)?),
    };
    root.finish()?;
    Ok(Profile { name, kind, rules })
}

fn name(node: &Node<'_>) -> Result<String> {
    let name = node.text()?;
    let visible = |character: char| {
        !character.is_whitespace()
            && !character.is_control()
            && !kryptopass_unicode::is_invisible(character)
    };
    if !name.chars().any(visible) {
        return Err(node.error(ParseErrorKind::EmptyName));
    }
    Ok(name.to_owned())
}

fn password(root: &mut Table<'_>) -> Result<CharacterProfile> {
    let mut requirements = root.require("requirements")?.table()?;
    let goal = goal(&mut requirements)?;
    let sets = Sets::parse(root.take("sets").map(|node| node.table()).transpose()?)?;

    let mut characters = CharSet::default();
    let mut quotas = Vec::new();
    // Where each character comes from, to point at it in an error.
    let mut origins = Vec::new();
    if requirements.is_empty() {
        for (name, _) in BUILT_IN {
            characters = characters.union(sets.get(name).unwrap_or(&CharSet::default()));
        }
    }
    for (name, node) in requirements.rest() {
        let set = sets.get(name).ok_or_else(|| {
            node.error(ParseErrorKind::UnknownSet {
                name: name.to_owned(),
            })
        })?;
        characters = characters.union(set);
        let (min, max) = quota(&node, goal)?;
        origins.push((node, set.clone()));
        if min > 0 || max.is_some() {
            quotas.push(Quota {
                name: name.to_owned(),
                characters: set.clone(),
                min,
                max,
            });
        }
    }
    // The order of the file means nothing, so it must not change the result.
    quotas.sort_by(|left, right| left.name.cmp(&right.name));

    let mut rules = root.take("rules").map(|node| node.table()).transpose()?;
    let mut take = |key| rules.as_mut().and_then(|rules| rules.take(key));
    if let Some(node) = take("include") {
        let included = sets.include(&optional(Some(node.clone()))?)?;
        characters = characters.union(&included);
        origins.push((node, included));
    }
    let excluded = sets.matching(&optional(take("exclude"))?)?;
    let lookalikes =
        take("avoid-confusables").map_or(Ok(Lookalikes::Ascii), |node| lookalikes(&node))?;
    let max_consecutive = take("max-consecutive")
        .map(|node| node.positive())
        .transpose()?;
    if let Some(rules) = rules {
        rules.finish()?;
    }

    // Before the filter of look-alikes, because a site that forbids one can
    // make its double stay.
    if let Some(character) = unstable_in(&characters.subtract(&excluded)) {
        let origin = origins.iter().find(|(_, set)| set.contains(character));
        let kind = ParseErrorKind::UnstableCharacter {
            code_point: character.into(),
        };
        return Err(match origin {
            Some((node, _)) => node.error(kind),
            None => ParseError::of_file(kind),
        });
    }
    Ok(CharacterProfile {
        goal,
        characters,
        excluded,
        lookalikes,
        quotas,
        max_consecutive,
    })
}

fn pin(root: &mut Table<'_>) -> Result<CharacterProfile> {
    let mut requirements = root.require("requirements")?.table()?;
    let length = length(&requirements.require("length")?)?;
    requirements.finish()?;
    let mut max_consecutive = None;
    if let Some(node) = root.take("rules") {
        let mut rules = node.table()?;
        max_consecutive = rules
            .take("max-consecutive")
            .map(|node| node.positive())
            .transpose()?;
        rules.finish()?;
    }
    Ok(CharacterProfile {
        goal: length,
        characters: ('0'..='9').collect(),
        excluded: CharSet::default(),
        lookalikes: Lookalikes::Keep,
        quotas: Vec::new(),
        max_consecutive,
    })
}

fn passphrase(root: &mut Table<'_>) -> Result<PassphraseProfile> {
    let mut lists = Vec::new();
    for node in root.require("lang")?.non_empty_list()? {
        lists.push(passphrase::dictionary(node.text()?).map_err(|kind| node.error(kind))?);
    }
    let count = root.require("words")?.positive()?;
    let separator = root.take("separator");
    let mut flag = |key, default| {
        root.take(key)
            .map_or(Ok(default), |node: Node<'_>| node.boolean())
    };
    let style = Style {
        separator: separator.as_ref().map_or(Ok("-"), Node::text)?.to_owned(),
        capitalize: flag("capitalize", false)?,
        number: flag("number", false)?,
        accents: flag("accents", true)?,
    };
    let words = lists.into_iter().flat_map(str::lines);
    PassphraseProfile::new(words, count, style).map_err(|kind| match separator {
        Some(node) => node.error(kind),
        None => ParseError::of_file(kind),
    })
}

fn goal(requirements: &mut Table<'_>) -> Result<CharacterGoal> {
    let Some(entropy) = requirements.take("entropy") else {
        return length(&requirements.require("length")?);
    };
    if requirements.take("length").is_some() {
        return Err(entropy.error(ParseErrorKind::TwoGoals));
    }
    Ok(CharacterGoal::Entropy {
        bits: entropy.positive()?,
    })
}

fn length(node: &Node<'_>) -> Result<CharacterGoal> {
    if node.is_integer() {
        let length = node.positive()?;
        return Ok(CharacterGoal::Length {
            min: length,
            max: length,
        });
    }
    let mut table = node.table()?;
    let (min, max) = (
        table.require("min")?.positive()?,
        table.require("max")?.positive()?,
    );
    table.finish()?;
    if min > max {
        return Err(node.error(ParseErrorKind::DescendingRange));
    }
    Ok(CharacterGoal::Length { min, max })
}

/// The minimum and maximum of a quota.
fn quota(node: &Node<'_>, goal: CharacterGoal) -> Result<(u32, Option<u32>)> {
    let (min, max) = if node.is_integer() {
        let exact = node.integer()?;
        (Some(exact), Some(exact))
    } else {
        let mut table = node.table()?;
        let mut bound = |key| table.take(key).map(|node| node.integer()).transpose();
        let bounds = (bound("min")?, bound("max")?);
        table.finish()?;
        bounds
    };
    match (min, max) {
        (None, None) => Err(node.error(ParseErrorKind::EmptyQuota)),
        (_, Some(_)) if matches!(goal, CharacterGoal::Entropy { .. }) => {
            Err(node.error(ParseErrorKind::QuotaNeedsLength))
        }
        (Some(min), Some(max)) if min > max => Err(node.error(ParseErrorKind::DescendingRange)),
        _ => Ok((min.unwrap_or(0), max)),
    }
}

fn lookalikes(node: &Node<'_>) -> Result<Lookalikes> {
    if let Ok(avoid) = node.boolean() {
        return Ok(if avoid {
            Lookalikes::Ascii
        } else {
            Lookalikes::Keep
        });
    }
    match node.text()? {
        "unicode" => Ok(Lookalikes::Unicode),
        _ => Err(node.error(ParseErrorKind::WrongType)),
    }
}
