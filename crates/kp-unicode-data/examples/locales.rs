//! Prints the entries of `data/locales.txt` for a checkout of
//! `microsoft/vscode-loc`, given as the only argument.

use std::error::Error;
use std::path::Path;

use kryptopass_unicode_data::confusables::{ascii_lookalikes, confusables};
use kryptopass_unicode_data::{files, locales};

fn main() -> Result<(), Box<dyn Error>> {
    let checkout = std::env::args_os()
        .nth(1)
        .ok_or("give the path of a vscode-loc checkout")?;
    let lookalikes = ascii_lookalikes(&confusables(files::CONFUSABLES, files::CORRECTIONS)?)?;
    for (locale, used) in locales::from_language_packs(Path::new(&checkout))? {
        let used: Vec<String> = used
            .into_iter()
            .filter(|character| lookalikes.contains_key(character))
            .map(|character| format!("{:04X}", u32::from(character)))
            .collect();
        println!("{locale} ; {}", used.join(" "));
    }
    Ok(())
}
