# kp-unicode

Tells which characters look like an ASCII one, which cannot be seen, and which
script and block each belongs to. With `kp-unicode-data` it is a Rust rewrite of
[`vscode-unicode-data`](https://github.com/hediet/vscode-unicode-data) and of the
lookup VS Code does with it.

This crate only searches. `build.rs` asks `kp-unicode-data` for the tables, so
nothing is parsed at run time.

The `v17` module is apart: the character sets of the password generator, always
from Unicode 17.0.

## Limits

A look-alike is one character for one ASCII character. ASCII characters are not
compared with each other (`0`/`O`), nor are two scripts neither of which is Latin.
