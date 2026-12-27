//! Compares every step with a checkout of `hediet/vscode-unicode-data`.
//!
//! That repository has no license, so nothing of it is kept here: `just
//! unicode-compare` downloads it, with the Unicode 14 files its scripts and
//! blocks come from, and runs this test.

#![allow(clippy::unwrap_used, reason = "test fixtures")]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use kryptopass_unicode_data::confusables::Ambiguous;
use kryptopass_unicode_data::{files, ucd};
use serde::de::DeserializeOwned;

fn read(variable: &str, file: &str) -> String {
    let directory = PathBuf::from(std::env::var_os(variable).unwrap());
    fs::read_to_string(directory.join(file)).unwrap()
}

/// Its JSON files hold a string with the JSON inside.
fn published<T: DeserializeOwned>(file: &str) -> T {
    let inner: String = serde_json::from_str(&read("VSCODE_UNICODE_DATA", file)).unwrap();
    serde_json::from_str(&inner).unwrap()
}

#[test]
#[ignore = "needs the downloads of `just unicode-compare`"]
fn scripts_are_identical() {
    let theirs: BTreeMap<String, (Vec<u32>, Vec<u32>)> = published("out/scripts.json");
    let theirs: BTreeMap<String, BTreeSet<u32>> = theirs
        .into_iter()
        .map(|(script, (starts, lengths))| {
            let ranges = starts.into_iter().zip(lengths);
            let points = ranges.flat_map(|(start, length)| start..start + length);
            (script, points.collect())
        })
        .collect();

    let file = read("UCD_14", "Scripts.txt");
    let mut ours: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
    for (range, script) in ucd::entries(&file).unwrap() {
        ours.entry(script.to_owned()).or_default().extend(range);
    }
    assert_eq!(
        ours.keys().collect::<Vec<_>>(),
        theirs.keys().collect::<Vec<_>>()
    );
    for (script, points) in &ours {
        assert!(points == &theirs[script], "script {script}");
    }
}

#[test]
#[ignore = "needs the downloads of `just unicode-compare`"]
fn blocks_are_identical() {
    let theirs: BTreeMap<String, (u32, u32)> = published("out/blocks.json");
    let file = read("UCD_14", "Blocks.txt");
    let ours: BTreeMap<String, (u32, u32)> = ucd::entries(&file)
        .unwrap()
        .into_iter()
        .map(|(range, block)| {
            let length = range.end() - range.start() + 1;
            (block.to_owned(), (*range.start(), length))
        })
        .collect();
    assert_eq!(ours, theirs);
}

#[test]
#[ignore = "needs the downloads of `just unicode-compare`"]
fn sources_and_result_are_identical() {
    // Same entries; the copies differ in line endings.
    let entries = |file: &str| -> Vec<String> {
        file.trim_start_matches('\u{FEFF}')
            .lines()
            .map(|line| line.split('#').next().unwrap().trim().to_owned())
            .filter(|line| !line.is_empty())
            .collect()
    };
    let theirs = read("VSCODE_UNICODE_DATA", "data/confusables.txt");
    assert!(entries(&theirs) == entries(files::CONFUSABLES));

    let theirs: BTreeMap<String, Vec<u32>> = published("out/ambiguous.json");
    let ours = Ambiguous::build().unwrap();
    for (locale, numbers) in theirs {
        let table = match locale.as_str() {
            "_common" => &ours.common,
            "_default" => &ours.default,
            _ => &ours.locales[&locale],
        };
        let pairs: BTreeMap<u32, u32> = numbers.chunks_exact(2).map(|p| (p[0], p[1])).collect();
        let table: BTreeMap<u32, u32> = table
            .iter()
            .map(|(from, to)| (u32::from(*from), u32::from(*to)))
            .collect();
        assert_eq!(table, pairs, "locale {locale}");
    }
}
