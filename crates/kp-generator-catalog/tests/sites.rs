//! The catalog of sites: how it is searched and that profiles can be used
//! with it. Bringing newer rules from Apple has to keep all of this true.

#![allow(clippy::unwrap_used, reason = "test fixtures")]

use kryptopass_generator::rand_core::SeedableRng;
use kryptopass_generator::{
    AnalysisResult, ComputeBudget, ConflictOrigin, Profile, ProfileKind, SitePolicy, analyze,
    generate, inspect, parse_profile,
};
use kryptopass_generator_catalog::{ProfileEntry, Profiles, Sites, SitesError};
use rand_chacha::ChaCha20Rng;

const SMALL: &str = r#"{
    "example.com": { "password-rules": "minlength: 8;" },
    "login.example.com": { "password-rules": "minlength: 9;" },
    "exact.example.com": { "password-rules": "minlength: 10;", "exact-domain-match-only": true }
}"#;

fn policies() -> impl Iterator<Item = (&'static str, SitePolicy)> {
    let sites = Sites::built_in();
    sites
        .domains()
        .map(|domain| (domain, sites.find(domain).unwrap().policy))
}

/// Draws from what the profile gives on a site and checks it there. `false`
/// if the profile cannot be used, which has to be for a conflict of both.
fn is_usable(profile: &Profile, domain: &str, policy: &SitePolicy) -> bool {
    let plan = match analyze(profile, Some(policy), &ComputeBudget::default()) {
        AnalysisResult::Ready(plan) => plan,
        AnalysisResult::Degraded { alternative, .. } => alternative,
        AnalysisResult::Impossible(conflicts) => {
            for conflict in conflicts {
                assert_eq!(
                    conflict.origin,
                    ConflictOrigin::ProfileVsSite,
                    "{domain}: {conflict:?}"
                );
            }
            return false;
        }
        AnalysisResult::BudgetExceeded(limit) => panic!("{domain}: {limit:?}"),
    };
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    let secret = generate(&plan, &mut rng).unwrap();
    let violations = inspect(secret.as_str(), Some(policy)).violations;
    assert!(violations.is_empty(), "{domain}: {violations:?}");
    true
}

#[test]
fn every_site_accepts_a_password_without_requirements() {
    let plain =
        parse_profile("version = '0.1.0'\ntype = 'password'\n[requirements]\nlength = 20").unwrap();
    for (domain, policy) in policies() {
        assert!(is_usable(&plain, domain, &policy), "{domain}");
    }
}

#[test]
fn the_passwords_of_every_language_work_on_almost_every_site() {
    let policies: Vec<_> = policies().collect();
    let check = |entry: &ProfileEntry| {
        let refused: Vec<_> = policies
            .iter()
            .filter(|(domain, policy)| !is_usable(entry.profile(), domain, policy))
            .map(|(domain, _)| *domain)
            .collect();
        // Those that only take digits, or refuse a kind of character that
        // the profiles require.
        let few = policies.len() / 20;
        assert!(refused.len() <= few, "{}: {refused:?}", entry.id());
    };
    std::thread::scope(|scope| {
        for entry in Profiles::built_in().iter() {
            if entry.profile().kind() == ProfileKind::Password {
                scope.spawn(|| check(entry));
            }
        }
    });
}

#[test]
fn passphrases_follow_the_rules_wherever_they_can_be_used() {
    let english = Profiles::built_in().get("en/passphrase").unwrap();
    let usable = policies()
        .filter(|(domain, policy)| is_usable(english.profile(), domain, policy))
        .count();
    assert!(usable > 0);
}

#[test]
fn every_site_is_found_from_its_subdomains_and_no_other_name() {
    let sites = Sites::built_in();
    let found = |host: &str| sites.find(host).map(|site| site.domain);
    for domain in sites.domains() {
        assert_eq!(found(domain), Some(domain));
        // Unless it is only for itself, and then a parent may answer.
        let below = found(&format!("a.b.{domain}"));
        assert!(below.is_none_or(|it| domain.ends_with(it)), "{domain}");
        assert_ne!(found(&format!("not{domain}")), Some(domain));
    }
}

#[test]
fn the_closest_domain_wins_and_exact_ones_have_no_subdomains() {
    let sites = Sites::parse(SMALL).unwrap();
    let found = |host: &str| sites.find(host).map(|site| site.domain);
    for (host, domain) in [
        ("example.com", Some("example.com")),
        ("www.example.com", Some("example.com")),
        ("WWW.Example.COM.", Some("example.com")),
        ("login.example.com", Some("login.example.com")),
        ("eu.login.example.com", Some("login.example.com")),
        ("exact.example.com", Some("exact.example.com")),
        ("www.exact.example.com", Some("example.com")),
        ("notexample.com", None),
        ("example.com.evil.org", None),
        ("com", None),
        ("", None),
        (".", None),
    ] {
        assert_eq!(found(host), domain, "{host}");
    }
    let site = sites.find("eu.login.example.com").unwrap();
    assert_eq!(site.rules, "minlength: 9;");
    assert_eq!(site.policy.min_length, Some(9));
}

#[test]
fn a_catalog_that_is_not_understood_is_refused_whole() {
    let rules = |rules: &str| Sites::parse(&SMALL.replace("minlength: 9;", rules));
    let error = rules("max-sequential: 3;").unwrap_err();
    assert!(
        matches!(&error, SitesError::Rules { domain, .. } if domain == "login.example.com"),
        "{error:?}"
    );
    for json in [
        "",
        "[]",
        r#"{ "example.com": {} }"#,
        r#"{ "example.com": { "password-rules": "", "new-key": 1 } }"#,
    ] {
        assert!(
            matches!(Sites::parse(json), Err(SitesError::Json(_))),
            "{json}"
        );
    }
}
