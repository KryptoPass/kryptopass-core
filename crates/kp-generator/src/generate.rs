//! Drawing a secret from a plan.

use std::fmt;

use kryptopass_secure_memory::SensitiveText;
use rand_core::CryptoRngCore;
use thiserror::Error;

use crate::count::SecretIndex;
use crate::plan::Plan;

/// A generated secret. It is wiped from memory when dropped, and neither
/// `Debug` nor any error of this crate shows it.
pub struct GeneratedSecret(SensitiveText);

impl GeneratedSecret {
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    #[must_use]
    pub fn into_text(self) -> SensitiveText {
        self.0
    }
}

impl fmt::Debug for GeneratedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("GeneratedSecret(..)")
    }
}

/// Why no secret was generated.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum GenerateError {
    /// The source of randomness failed or is not random.
    #[error("secure randomness is unavailable")]
    Randomness,
    /// The output did not follow the rules it was counted with. It is a bug
    /// in this crate; the output is discarded, never repaired.
    #[error("the generated secret did not pass its own verification")]
    Internal,
}

/// Draws one output of the plan, all of them equally likely.
///
/// A degraded analysis is not a plan: its alternative has to be taken out of
/// it, once someone has accepted it.
///
/// ```compile_fail
/// # use kryptopass_generator::{ComputeBudget, analyze, generate, parse_profile};
/// # fn example(rng: &mut impl kryptopass_generator::rand_core::CryptoRngCore) {
/// let profile = parse_profile("...").unwrap();
/// let analysis = analyze(&profile, None, &ComputeBudget::default());
/// generate(&analysis, rng);
/// # }
/// ```
pub fn generate(
    plan: &Plan,
    rng: &mut impl CryptoRngCore,
) -> Result<GeneratedSecret, GenerateError> {
    let index = SecretIndex::draw(plan.outcomes(), rng).ok_or(GenerateError::Randomness)?;
    let text = plan.output(index).ok_or(GenerateError::Internal)?;
    if !plan.accepts(text.as_str()) {
        return Err(GenerateError::Internal);
    }
    Ok(GeneratedSecret(text))
}
