//! Profiles that are ready to use.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use kryptopass_generator::{ParseError, Profile, parse_profile};
use thiserror::Error;

use crate::files;

static COMPILED: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/profiles.rs"));

/// A profile with the file it comes from.
#[derive(Clone, Debug)]
pub struct ProfileEntry {
    id: String,
    toml: Cow<'static, str>,
    profile: Profile,
}

impl ProfileEntry {
    /// Its file without the extension, such as `es/password`.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The language it is made for, or `None` if it is for any.
    #[must_use]
    pub fn language(&self) -> Option<&str> {
        self.id.split_once('/').map(|(language, _)| language)
    }

    /// The text of the file, to start a new profile from it.
    #[must_use]
    pub fn toml(&self) -> &str {
        &self.toml
    }

    #[must_use]
    pub fn profile(&self) -> &Profile {
        &self.profile
    }
}

/// Profiles by id.
#[derive(Clone, Debug, Default)]
pub struct Profiles(BTreeMap<String, ProfileEntry>);

/// A file that could not be used.
#[derive(Debug, Error)]
#[error("{}: {reason}", path.display())]
pub struct Rejected {
    pub path: PathBuf,
    pub reason: RejectedReason,
}

#[derive(Debug, Error)]
pub enum RejectedReason {
    #[error(transparent)]
    Read(#[from] io::Error),
    #[error(transparent)]
    Profile(#[from] ParseError),
}

impl Profiles {
    /// The profiles this version was compiled with.
    pub fn built_in() -> &'static Self {
        static BUILT_IN: LazyLock<Profiles> = LazyLock::new(|| {
            let mut profiles = Profiles::default();
            for (id, toml) in COMPILED {
                #[allow(clippy::expect_used, reason = "build.rs has read the same text")]
                profiles
                    .insert(id, Cow::Borrowed(toml))
                    .expect("a profile checked while compiling");
            }
            profiles
        });
        &BUILT_IN
    }

    /// Adds every `<name>.toml` and `<language>/<name>.toml` of a directory.
    /// A file with the id of another profile takes its place. Those that are
    /// wrong are left out and returned.
    pub fn load(&mut self, directory: &Path) -> io::Result<Vec<Rejected>> {
        let mut rejected = Vec::new();
        for (id, path) in files::profiles(directory)? {
            let result = std::fs::read_to_string(&path)
                .map_err(RejectedReason::from)
                .and_then(|toml| Ok(self.insert(&id, Cow::Owned(toml))?));
            if let Err(reason) = result {
                rejected.push(Rejected { path, reason });
            }
        }
        Ok(rejected)
    }

    fn insert(&mut self, id: &str, toml: Cow<'static, str>) -> Result<(), ParseError> {
        let entry = ProfileEntry {
            id: id.to_owned(),
            profile: parse_profile(&toml)?,
            toml,
        };
        self.0.insert(id.to_owned(), entry);
        Ok(())
    }

    #[must_use]
    pub fn get(&self, id: &str) -> Option<&ProfileEntry> {
        self.0.get(id)
    }

    /// Every profile, sorted by id.
    pub fn iter(&self) -> impl Iterator<Item = &ProfileEntry> {
        self.0.values()
    }

    /// The profiles for the language of a locale such as `es-VE` or
    /// `pt_BR.UTF-8`. The region makes no difference.
    pub fn for_locale(&self, locale: &str) -> impl Iterator<Item = &ProfileEntry> {
        let language = locale
            .split(['-', '_', '.', '@'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        self.iter()
            .filter(move |entry| entry.language() == Some(&language))
    }
}
