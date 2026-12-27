//! Writes the tables that `kp-unicode-data` works out as sorted statics.

use std::error::Error;
use std::fmt::Write as _;
use std::path::Path;
use std::{env, fs};

use kryptopass_unicode_data::confusables::{Ambiguous, Lookalikes};
use kryptopass_unicode_data::ucd::entries;
use kryptopass_unicode_data::{files, invisible, repertoire};

/// First and last code point of a range, and its name.
type Range = (u32, u32, &'static str);

fn main() -> Result<(), Box<dyn Error>> {
    // The data is compiled into the build dependency, so Cargo already runs
    // this again when it changes.
    println!("cargo::rerun-if-changed=build.rs");
    let ambiguous = Ambiguous::build()?;
    let mut out = String::new();
    writeln!(
        out,
        "static COMMON: Table = &{:?};",
        pairs(&ambiguous.common)
    )?;
    writeln!(
        out,
        "static DEFAULT: Table = &{:?};",
        pairs(&ambiguous.default)
    )?;
    writeln!(out, "static LOCALES: &[(&str, Table)] = &[")?;
    for (locale, table) in &ambiguous.locales {
        writeln!(out, "({locale:?}, &{:?}),", pairs(table))?;
    }
    writeln!(out, "];")?;
    let invisible = Vec::from_iter(invisible::build()?);
    writeln!(out, "static INVISIBLE: &[char] = &{invisible:?};")?;
    writeln!(
        out,
        "static SCRIPTS: Ranges = &{:?};",
        ranges(files::SCRIPTS)?
    )?;
    writeln!(
        out,
        "static BLOCKS: Ranges = &{:?};",
        ranges(files::BLOCKS)?
    )?;

    let directory = env::var("OUT_DIR")?;
    fs::write(Path::new(&directory).join("tables.rs"), out)?;
    fs::write(Path::new(&directory).join("v17.rs"), v17()?)?;
    Ok(())
}

/// The tables of the `v17` module.
fn v17() -> Result<String, Box<dyn Error>> {
    let mut out = String::new();
    for (name, file) in [
        ("BLOCKS", files::v17::BLOCKS),
        ("SCRIPTS", files::v17::SCRIPTS),
        ("CATEGORIES", files::v17::DERIVED_GENERAL_CATEGORY),
    ] {
        writeln!(out, "static {name}: Ranges = &{:?};", ranges(file)?)?;
    }
    for (name, table) in [
        ("UNSTABLE", repertoire::unstable()?),
        ("IGNORABLE", repertoire::ignorable()?),
    ] {
        writeln!(out, "static {name}: &[Range] = &{table:?};")?;
    }
    let prototypes = Vec::from_iter(repertoire::prototypes()?);
    writeln!(out, "static PROTOTYPES: &[(char, &str)] = &{prototypes:?};")?;
    Ok(out)
}

fn pairs(table: &Lookalikes) -> Vec<(char, char)> {
    table.iter().map(|(from, to)| (*from, *to)).collect()
}

/// The ranges of a file, sorted.
fn ranges(file: &'static str) -> Result<Vec<Range>, Box<dyn Error>> {
    let mut ranges: Vec<_> = entries(file)?
        .into_iter()
        .map(|(range, value)| (*range.start(), *range.end(), value))
        .collect();
    ranges.sort_unstable();
    Ok(ranges)
}
