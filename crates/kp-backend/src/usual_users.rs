//! The users of the person's own accounts, to suggest one for a new account.

use std::collections::HashMap;

use kryptopass_bus::UserWanted;

/// More is a list to search, not a suggestion.
const MOST: usize = 12;

fn is_email(user: &str) -> bool {
    user.split_once('@').is_some_and(|(name, host)| {
        !name.is_empty() && host.contains('.') && !user.contains(char::is_whitespace)
    })
}

/// The most used first. A page that wants an email gets nothing else; for a
/// name, the emails go last.
pub(crate) fn ranked(users: impl IntoIterator<Item = String>, wanted: UserWanted) -> Vec<String> {
    // Written in more than one way it is still the same user.
    let mut times: HashMap<String, (usize, String)> = HashMap::new();
    for user in users {
        let user = user.trim();
        if user.is_empty() {
            continue;
        }
        times
            .entry(user.to_lowercase())
            .or_insert_with(|| (0, user.to_owned()))
            .0 += 1;
    }
    let mut found: Vec<(bool, usize, String)> = times
        .into_values()
        .map(|(count, user)| (is_email(&user), count, user))
        .filter(|(email, ..)| *email || wanted == UserWanted::Name)
        .collect();
    found.sort_by(|a, b| {
        let first = |(email, count, _): &(bool, usize, String)| (*email, std::cmp::Reverse(*count));
        first(a).cmp(&first(b)).then_with(|| a.2.cmp(&b.2))
    });
    found
        .into_iter()
        .take(MOST)
        .map(|(_, _, user)| user)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_most_used_goes_first_and_fits_what_the_page_wants() {
        let users = [
            "ana",
            "ana@example.org",
            "Ana@example.org",
            " ",
            "ana@example.com",
            "anita",
            "anita",
            "ana@example.org",
        ];
        let ranked = |wanted| ranked(users.map(str::to_owned), wanted);
        assert_eq!(
            ranked(UserWanted::Email),
            ["ana@example.org", "ana@example.com"]
        );
        assert_eq!(
            ranked(UserWanted::Name),
            ["anita", "ana", "ana@example.org", "ana@example.com"]
        );
    }
}
