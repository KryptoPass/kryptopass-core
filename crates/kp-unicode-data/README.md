# kp-unicode-data

Works out the tables of `kp-unicode` from the files Unicode publishes. It only
runs while compiling.

| File | Origin |
|---|---|
| `data/ucd/*.txt` | unicode.org, version 16.0.0, unchanged |
| `data/ucd17/*.txt` | unicode.org, version 17.0.0, unchanged; only for the password generator |
| `data/corrections.txt` | Ours: where VS Code departs from `confusables.txt` |
| `data/locales.txt` | Ours: look-alikes each translation of VS Code uses |
| `tests/fixtures/*.json` | The tables inside VS Code (MIT), to compare with |

## Compared with the original

- **Look-alikes:** identical in every locale.
- **Scripts and blocks:** identical for the same Unicode version. The original
  uses 14.0; here they are 16.0 like the rest.
- **Invisible characters:** the original draws each one in a browser and keeps
  the blank ones. Here they come from Unicode's properties. Three that lacked a
  font are gone, and controls, line separators and reserved ignorable code
  points are added. `tests/vscode.rs` lists every difference.

## Maintenance

- `just unicode-update 16.0.0` downloads another version. The comparison with
  VS Code may then fail until VS Code moves to it too.
- `data/ucd17` is fixed: the generator's format names that version, so moving to
  another one is a new version of the format. Its files are in
  `https://www.unicode.org/Public/17.0.0`, under `ucd`, `ucd/extracted` and
  `security`.
- `just unicode-locales <vscode-loc>` prints a new `locales.txt`.
- `just unicode-compare` checks against the original repository. It has no
  license, so nothing of it is kept here.
