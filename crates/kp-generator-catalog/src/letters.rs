//! The letters of a language, where the rules of a page only have English ones.
//! Rules may be wrong, or misread from what a page shows.

use kryptopass_generator::SitePolicy;

use crate::profiles::ProfileEntry;

impl ProfileEntry {
    /// Whether `policy` leaves out every letter this profile has for its
    /// language.
    #[must_use]
    pub fn loses_letters(&self, policy: &SitePolicy) -> bool {
        let letters = self.profile().other_letters();
        !letters.is_empty()
            && policy
                .allowed
                .as_ref()
                .is_some_and(|allowed| !allowed.contains(|character| letters.contains(character)))
    }

    /// `policy` with the letters of this profile, for a person who wants them
    /// anyway. Those it forbids by name stay out.
    #[must_use]
    pub fn with_letters(&self, mut policy: SitePolicy) -> SitePolicy {
        if let Some(allowed) = &mut policy.allowed {
            allowed.push_str(&self.profile().other_letters());
        }
        policy
    }
}
