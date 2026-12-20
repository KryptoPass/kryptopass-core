use super::Plural;

fn forms(expression: &str, counts: &[u64]) -> Vec<u64> {
    let plural = Plural::parse(expression).expect("valid expression");
    counts.iter().map(|&n| plural.evaluate(n)).collect()
}

#[test]
fn germanic_rule_picks_the_second_form_unless_one() {
    assert_eq!(forms("n != 1", &[0, 1, 2, 5]), [1, 0, 1, 1]);
    assert_eq!(Plural::germanic().evaluate(1), 0);
    assert_eq!(Plural::germanic().evaluate(7), 1);
}

#[test]
fn french_rule_treats_zero_as_singular() {
    assert_eq!(forms("n > 1", &[0, 1, 2]), [0, 0, 1]);
}

#[test]
fn russian_rule_has_three_forms() {
    let russian =
        "n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2";
    assert_eq!(
        forms(russian, &[1, 2, 5, 11, 12, 21, 22, 25, 101, 111]),
        [0, 1, 2, 2, 2, 0, 1, 2, 0, 2]
    );
}

#[test]
fn polish_rule_has_three_forms() {
    let polish = "(n==1 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2)";
    assert_eq!(forms(polish, &[1, 2, 5, 12, 22, 25]), [0, 1, 2, 2, 1, 2]);
}

#[test]
fn arabic_rule_has_six_forms() {
    let arabic = "n==0 ? 0 : n==1 ? 1 : n==2 ? 2 : n%100>=3 && n%100<=10 ? 3 : n%100>=11 ? 4 : 5";
    assert_eq!(forms(arabic, &[0, 1, 2, 3, 11, 100]), [0, 1, 2, 3, 4, 5]);
}

#[test]
fn precedence_follows_c() {
    assert_eq!(forms("1 + 2 * 3", &[0]), [7]);
    assert_eq!(forms("(1 + 2) * 3", &[0]), [9]);
    assert_eq!(forms("0 || 1 && 0", &[0]), [0]);
    assert_eq!(forms("1 || 0 && 0", &[0]), [1]);
    assert_eq!(forms("n == 1 == 1", &[1, 2]), [1, 0]);
    assert_eq!(forms("!n", &[0, 3]), [1, 0]);
}

#[test]
fn nested_choices_associate_to_the_right() {
    assert_eq!(
        forms("n==1 ? 10 : n==2 ? 20 : 30", &[1, 2, 3]),
        [10, 20, 30]
    );
    assert_eq!(forms("n ? (n==1 ? 1 : 2) : 0", &[0, 1, 2]), [0, 1, 2]);
}

#[test]
fn division_by_zero_gives_zero() {
    assert_eq!(forms("n / 0", &[5]), [0]);
    assert_eq!(forms("n % 0", &[5]), [0]);
}

#[test]
fn the_header_value_is_read_after_nplurals() {
    let plural = Plural::parse_header(" nplurals=2; plural=(n != 1);").expect("header");
    assert_eq!(plural.evaluate(1), 0);
    assert_eq!(plural.evaluate(2), 1);
    assert_eq!(Plural::parse_header("nplurals=1;"), None);
}

#[test]
fn malformed_expressions_are_refused() {
    for bad in [
        "",
        "n +",
        "(n",
        "n)",
        "n ? 1",
        "n ? 1 :",
        "x",
        "n = 1",
        "n & 1",
        "1 2",
        "99999999999999999999999",
    ] {
        assert_eq!(Plural::parse(bad), None, "{bad:?}");
    }
}

#[test]
fn deep_nesting_is_refused_without_overflowing() {
    let deep = format!("{}n{}", "(".repeat(10_000), ")".repeat(10_000));
    assert_eq!(Plural::parse(&deep), None);
    let shallow = format!("{}n{}", "(".repeat(10), ")".repeat(10));
    assert_eq!(Plural::parse(&shallow), Some(Plural::N));
}
