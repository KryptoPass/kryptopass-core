//! Generates passwords, passphrases and PINs whose entropy is counted, not
//! estimated.
//!
//! 1. [`parse_profile`] reads what a person wants from a TOML file.
//! 2. [`analyze`] combines it with the rules of a site and counts exactly how
//!    many secrets follow both.
//! 3. [`generate`] draws one of them, all equally likely.
//! 4. [`inspect`] describes any text, generated or typed.
//!
//! It knows nothing about vaults, items or domains, and its errors and
//! conflicts are types for the apps to translate.
//!
//! ```
//! use kryptopass_generator::{AnalysisResult, ComputeBudget, PlanSize, SitePolicy};
//! use kryptopass_generator::{analyze, generate, parse_profile};
//! # use rand_chacha::ChaCha20Rng;
//! # use kryptopass_generator::rand_core::SeedableRng;
//! # let mut rng = ChaCha20Rng::seed_from_u64(0);
//!
//! let profile = parse_profile(
//!     r#"
//!     version = "0.1.0"
//!     type = "password"
//!
//!     [requirements]
//!     entropy = 80
//!     "#,
//! )?;
//! let site = SitePolicy {
//!     max_length: Some(12),
//!     ..SitePolicy::default()
//! };
//! // Twelve characters are not enough, so someone has to accept fewer bits.
//! let AnalysisResult::Degraded { alternative, .. } =
//!     analyze(&profile, Some(&site), &ComputeBudget::default())
//! else {
//!     panic!("80 bits need 13 characters");
//! };
//! assert_eq!(alternative.size(), PlanSize::Characters(12));
//! // In an app, `rng` is `rand_core::OsRng`.
//! let secret = generate(&alternative, &mut rng)?;
//! assert_eq!(secret.as_str().chars().count(), 12);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod alphabet;
mod analyze;
pub mod apple;
mod budget;
mod charset;
mod count;
mod generate;
mod inspect;
#[cfg(test)]
mod oracle;
mod passphrase;
mod plan;
mod problem;
mod profile;
mod site;

pub use analyze::{AnalysisResult, Conflict, ConflictKind, ConflictOrigin, analyze};
pub use budget::{BudgetLimit, ComputeBudget};
pub use generate::{GenerateError, GeneratedSecret, generate};
pub use inspect::{Coverage, TextInspection, inspect};
pub use plan::{Plan, PlanSize, Strength};
pub use profile::{
    CharacterClass, Goal, ParseError, ParseErrorKind, Profile, ProfileKind, parse_profile,
};
pub use rand_core;
pub use site::{SitePolicy, SiteQuota, SiteViolation};
