# kp-generator-catalog

What the password generator comes with. A profile is what a person wants; a
site's policy is what a page allows. They are kept apart so that any profile
can be used on any site.

| Data | Origin |
|---|---|
| `data/profiles/<language>/<name>.toml` | Ours, in the generator's own format |
| `data/profiles/<name>.toml` | The same, for any language |
| `data/apple/password-rules.json` | [Password Manager Resources](https://github.com/apple/password-manager-resources) at the commit in `commit.txt`, unchanged |

The build reads all of it with the same code as the apps, so a wrong profile or
a rule that is not understood does not compile.

## Profiles

Passwords share their rules in every language, and only the letters and a few
signs change:

- **From 16 to 20 characters.** 20 are used unless the site allows fewer, and
  below 16 the person has to accept it.
- **At least one lowercase letter, one uppercase letter and one digit**, because
  many sites that are not in the catalog ask for them.
- **The letters of the language can appear but are not required**, so the same
  profile still works where only ASCII is accepted.
- **No quotes, backslashes, brackets or accents on their own**, which are hard
  to type on some keyboards or break forms.
- **Nothing that looks like something else**, and no character three times in a
  row.

Passphrases have six words with their first letter in uppercase and a digit.
Where a site refuses their accents or the hyphen between them, they are written
without accents, with another symbol or, if it takes none, with a digit.
They exist for the languages with a BIP-0039 list in `kp-generator`.

To add a language, add its directory.

## While running

- `Profiles::load` adds the profiles of a directory with the same layout. One
  with the id of another takes its place.
- `Sites::parse` reads a newer copy of Apple's file.

## Maintenance

`just sites-update` brings the latest rules, or those of the commit it is given.
