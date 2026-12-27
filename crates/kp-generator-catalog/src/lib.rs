//! What the password generator comes with: [`Profiles`], most of them for a
//! language, and [`Sites`], the rules of the pages that are known to be picky.
//!
//! They are separate because one is what a person wants and the other what a
//! page allows. Any profile can be combined with any site, which is what a
//! [`Request`] does for the apps.
//!
//! Both are compiled in, and both can be read from files while running.
//!
//! ```
//! use kryptopass_generator::{AnalysisResult, ComputeBudget, analyze, generate};
//! use kryptopass_generator_catalog::{Profiles, Sites};
//! # use rand_chacha::ChaCha20Rng;
//! # use kryptopass_generator::rand_core::SeedableRng;
//! # let mut rng = ChaCha20Rng::seed_from_u64(0);
//!
//! let spanish = Profiles::built_in().get("es/password").ok_or("no profile")?;
//! let site = Sites::built_in().find("login.hertz.com");
//! let policy = site.as_ref().map(|site| &site.policy);
//! let result = analyze(spanish.profile(), policy, &ComputeBudget::default());
//! let AnalysisResult::Ready(plan) = result else {
//!     return Err("the site needs another profile".into());
//! };
//! let secret = generate(&plan, &mut rng)?;
//! # assert!(secret.as_str().chars().count() >= 16);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod address;
mod files;
mod letters;
mod profiles;
mod request;
mod sites;

pub use profiles::{ProfileEntry, Profiles, Rejected, RejectedReason};
pub use request::{Analysis, Request, UnknownProfile};
pub use sites::{Site, Sites, SitesError};
