//! Checks the whole catalog and lists the profiles to compile in.

use std::error::Error;
use std::fmt::Write as _;
use std::path::Path;
use std::{env, fs};

use kryptopass_generator::parse_profile;

#[path = "src/files.rs"]
mod files;
#[allow(dead_code, reason = "only the reader is needed here")]
#[path = "src/sites.rs"]
mod sites;

fn main() -> Result<(), Box<dyn Error>> {
    for path in ["build.rs", "data", "src/files.rs", "src/sites.rs"] {
        println!("cargo::rerun-if-changed={path}");
    }
    sites::Sites::parse(sites::APPLE)?;

    let root = Path::new(&env::var("CARGO_MANIFEST_DIR")?).join("data/profiles");
    let mut out = String::from("&[");
    for (id, path) in files::profiles(&root)? {
        parse_profile(&fs::read_to_string(&path)?)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        write!(out, "({id:?}, include_str!({path:?})),")?;
    }
    out.push(']');
    fs::write(Path::new(&env::var("OUT_DIR")?).join("profiles.rs"), out)?;
    Ok(())
}
