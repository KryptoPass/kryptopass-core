use super::Closeness::{Exact, Related};
use super::*;

fn page(origin: &str) -> Page {
    Page::parse(origin).unwrap_or_else(|| panic!("{origin} should be a page"))
}

/// Every case as `(page, saved address, expected)`; all failures at once.
fn check(cases: &[(&str, &str, Option<Closeness>)]) {
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|(origin, saved, expected)| {
            let found = page(origin).compare(saved);
            (found != *expected)
                .then(|| format!("{origin} with {saved:?}: {found:?}, not {expected:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

#[test]
fn the_same_site_is_exact_however_it_was_written() {
    check(&[
        ("https://example.org", "https://example.org", Some(Exact)),
        (
            "https://example.org",
            "https://example.org/login?a=1#b",
            Some(Exact),
        ),
        ("https://example.org", "  EXAMPLE.org/ ", Some(Exact)),
        ("https://example.org", "example.org", Some(Exact)),
        (
            "https://example.org",
            "https://example.org:443",
            Some(Exact),
        ),
        (
            "https://example.org",
            "https://user:pass@example.org",
            Some(Exact),
        ),
        ("https://example.org:8443", "example.org:8443", Some(Exact)),
        (
            "https://xn--exmple-qta.org",
            "https://exámple.org",
            Some(Exact),
        ),
        ("https://10.0.0.1", "10.0.0.1", Some(Exact)),
    ]);
}

#[test]
fn https_accepts_what_was_saved_with_http_but_never_the_other_way() {
    check(&[
        ("https://example.org", "http://example.org", Some(Exact)),
        (
            "https://example.org:8443",
            "http://example.org",
            Some(Related),
        ),
        (
            "https://example.org",
            "http://example.org:8080",
            Some(Related),
        ),
        ("http://localhost", "https://localhost", None),
        (
            "http://app.localhost:3000",
            "https://app.localhost:3000",
            None,
        ),
    ]);
}

#[test]
fn another_host_or_port_of_the_domain_always_asks() {
    check(&[
        (
            "https://admin.example.org",
            "https://example.org",
            Some(Related),
        ),
        (
            "https://example.org",
            "https://admin.example.org",
            Some(Related),
        ),
        (
            "https://a.example.co.uk",
            "https://b.example.co.uk",
            Some(Related),
        ),
        (
            "https://tenant.okta.com",
            "https://tenant-admin.okta.com",
            Some(Related),
        ),
        (
            "https://example.org:8443",
            "https://example.org",
            Some(Related),
        ),
    ]);
}

#[test]
fn lookalikes_get_nothing() {
    check(&[
        ("https://example.org.evil.com", "https://example.org", None),
        ("https://evilexample.org", "https://example.org", None),
        ("https://example-org.com", "https://example.org", None),
        ("https://example.com", "https://example.org", None),
        // What comes before the @ is a user name, not the site.
        ("https://example.org", "https://example.org@evil.com", None),
        (
            "https://evil.com",
            "https://example.org@evil.com",
            Some(Exact),
        ),
        // Cyrillic letters that look the same.
        ("https://xn--e1awd7f.com", "https://epic.com", None),
        ("https://10.0.0.1", "https://10.0.0.2", None),
    ]);
}

#[test]
fn neighbours_on_shared_hosting_are_strangers() {
    check(&[
        ("https://alex.github.io", "https://sam.github.io", None),
        ("https://alex.github.io", "https://github.io", None),
        ("https://one.co.uk", "https://two.co.uk", None),
        // Names outside the public list, such as those of a private network.
        ("https://one.corp.lan", "https://two.corp.lan", None),
        ("https://one.corp.lan", "https://one.corp.lan", Some(Exact)),
    ]);
}

#[test]
fn only_microsoft_shares_accounts_between_domains_and_it_asks() {
    check(&[
        (
            "https://login.microsoftonline.com",
            "https://microsoft.com",
            Some(Related),
        ),
        (
            "https://login.live.com",
            "login.microsoftonline.com",
            Some(Related),
        ),
        (
            "https://www.office.com",
            "https://login.live.com",
            Some(Related),
        ),
        (
            "https://login.microsoftonline.com",
            "https://google.com",
            None,
        ),
        (
            "https://microsoft.com.evil.org",
            "https://microsoft.com",
            None,
        ),
        ("https://evil-microsoft.com", "https://login.live.com", None),
        // Anyone can have a site here.
        (
            "https://alex.azurewebsites.net",
            "https://microsoft.com",
            None,
        ),
        ("https://youtube.com", "https://google.com", None),
    ]);
}

#[test]
fn this_machine_tells_its_ports_apart() {
    check(&[
        (
            "http://localhost:3000",
            "http://localhost:3000",
            Some(Exact),
        ),
        ("http://localhost:3000", "localhost:3000", Some(Exact)),
        (
            "http://localhost:3000",
            "http://localhost:8080",
            Some(Related),
        ),
        ("http://localhost:3000", "localhost", Some(Related)),
        ("http://localhost", "localhost", Some(Exact)),
        ("http://one.localhost", "http://two.localhost", None),
        ("http://127.0.0.1:3000", "http://localhost:3000", None),
    ]);
}

#[test]
fn what_is_not_a_web_address_matches_nothing() {
    for saved in [
        "",
        "   ",
        "not a url",
        "https://",
        "ftp://example.org",
        "javascript://example.org",
        "android://hash@org.example",
        "file:///example.org",
    ] {
        assert_eq!(
            page("https://example.org").compare(saved),
            None,
            "{saved:?}"
        );
    }
}

#[test]
fn only_a_bare_and_safe_origin_is_a_page() {
    for origin in [
        "https://example.org",
        "https://example.org:8443",
        "http://localhost:3000",
        "http://app.localhost",
        "http://127.0.0.1",
        "http://[::1]:8080",
    ] {
        assert!(Page::parse(origin).is_some(), "{origin}");
    }
    for origin in [
        "",
        "null",
        "example.org",
        "https://example.org/",
        "https://example.org/login",
        "https://example.org:443",
        "https://EXAMPLE.org",
        "https://user@example.org",
        "http://example.org",
        "http://localhost.evil.com",
        "http://192.168.1.1",
        "ftp://example.org",
        "file://",
        "chrome-extension://abcdef",
    ] {
        assert!(Page::parse(origin).is_none(), "{origin}");
    }
}

/// The index filters by host before an item is opened: whatever `compare`
/// would accept must pass, or the account would never be offered.
#[test]
fn the_filter_by_host_hides_nothing_that_matches() {
    for origin in [
        "https://example.org",
        "https://a.example.org:8443",
        "https://login.live.com",
        "http://localhost:3000",
        "https://10.0.0.1",
        "http://[::1]",
    ] {
        for (host, saved) in [
            ("example.org", "https://example.org"),
            ("b.example.org", "b.example.org:9000"),
            ("microsoft.com", "https://microsoft.com"),
            ("localhost", "http://localhost"),
            ("10.0.0.1", "https://10.0.0.1"),
            ("[::1]", "http://[::1]"),
            ("evil.com", "https://evil.com"),
        ] {
            let page = page(origin);
            assert_eq!(
                page.may_match(host),
                page.compare(saved).is_some(),
                "{origin} with {saved}"
            );
        }
    }
}

#[test]
fn the_user_sees_the_real_host_and_any_unusual_port() {
    assert_eq!(
        page("https://example.org:8443").address(),
        "example.org:8443"
    );
    assert_eq!(page("http://localhost").address(), "localhost");
    for (saved, shown) in [
        ("https://example.org/login", "example.org"),
        ("https://example.org@evil.com", "evil.com"),
        ("https://exámple.org", "xn--exmple-qta.org"),
        ("example.org:8443", "example.org:8443"),
    ] {
        assert_eq!(saved_address(saved).as_deref(), Some(shown), "{saved}");
    }
}

#[test]
fn an_approved_address_is_recognized_only_while_it_is_the_same() {
    let approved = saved_origin("https://example.org/login");
    assert_eq!(approved.as_deref(), Some("https://example.org:443"));
    assert_eq!(saved_origin(" EXAMPLE.org "), approved);
    for other in [
        "http://example.org",
        "https://example.org:8443",
        "https://www.example.org",
    ] {
        assert_ne!(saved_origin(other), approved, "{other}");
    }
}
