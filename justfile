# KryptoPass Core — pipeline local (just + bacon)
#
#   just verify   -> puerta completa (antes de commitear)
#   bacon         -> chequeo continuo en fondo (job check)
#
# Secciones: Desarrollo, Pruebas, Puertas, Dispositivos y P2P, Integraciones

set shell := ["bash", "-uc"]

_default:
    @just --list --unsorted

#
# Desarrollo
#

# Compila (reenvía flags a cargo: `just build --release`).
[group('Desarrollo')]
build *args:
    cargo build --workspace {{ args }}

[group('Desarrollo')]
check:
    cargo check --workspace

# Formato Rust: debe pasar sin diff.
[group('Desarrollo')]
fmt:
    cargo fmt --all --check

# Aplica el mismo formato que comprueba verify.
[group('Desarrollo')]
format:
    cargo fmt --all

# Lints Rust como errores.
[group('Desarrollo')]
clippy:
    cargo clippy --workspace --all-targets -- -D warnings

# Vulnerabilidades conocidas en dependencias (cargo install cargo-audit).
# Las aceptadas a propósito están justificadas en .cargo/audit.toml.
[group('Desarrollo')]
audit:
    cargo audit

# Descarga los archivos oficiales de Unicode de una versión (p. ej. 16.0.0).
[group('Desarrollo')]
unicode-update version:
    #!/usr/bin/env bash
    set -euo pipefail
    base=https://www.unicode.org/Public
    new=$(mktemp -d); trap 'rm -rf "$new"' EXIT
    # Hasta la 16 los confusables van en /security; desde la 17, junto al resto.
    curl -fsSL "$base/security/{{ version }}/confusables.txt" -o "$new/confusables.txt" \
        || curl -fsSL "$base/{{ version }}/security/confusables.txt" -o "$new/confusables.txt"
    for file in Scripts Blocks DerivedCoreProperties PropList; do
        curl -fsSL "$base/{{ version }}/ucd/$file.txt" -o "$new/$file.txt"
    done
    cp "$new"/*.txt crates/kp-unicode-data/data/ucd/

# Caracteres que usa cada idioma, desde un checkout de microsoft/vscode-loc.
[group('Desarrollo')]
unicode-locales checkout:
    cargo run -q -p kp-unicode-data --example locales -- {{ quote(checkout) }}

# Trae las reglas de sitios de Apple. Compila para comprobar que se entienden todas.
[group('Desarrollo')]
sites-update commit="main":
    #!/usr/bin/env bash
    set -euo pipefail
    repo=apple/password-manager-resources
    data=crates/kp-generator-catalog/data/apple
    new=$(mktemp -d); trap 'rm -rf "$new"' EXIT
    curl -fsSL -H 'Accept: application/vnd.github.sha' \
        "https://api.github.com/repos/$repo/commits/{{ commit }}" -o "$new/commit"
    curl -fsSL "https://raw.githubusercontent.com/$repo/$(<"$new/commit")/quirks/password-rules.json" \
        -o "$new/rules.json"
    cp "$new/rules.json" "$data/password-rules.json"
    echo "$(<"$new/commit")" > "$data/commit.txt"
    cargo check -p kp-generator-catalog
    git diff --stat -- "$data"

#
# Pruebas
#

[group('Pruebas')]
test:
    cargo test --workspace

# Reset explícito con Secret Service separado y archivos temporales, sin datos del usuario.
[group('Pruebas')]
test-dev-reset:
    cargo test -p kp-peers --test profile_reset dev_reset -- --ignored --nocapture

# TURN dataplane real opt-in: pipea un bundle temporal en stdin; no consulta el broker.
[group('Pruebas')]
turn-smoke:
    KP_TURN_SMOKE=1 cargo test -p kp-lan --test turn_smoke -- --ignored --nocapture

# Compara kp-unicode-data con el repositorio original, que descarga aparte.
[group('Pruebas')]
unicode-compare:
    #!/usr/bin/env bash
    set -euo pipefail
    work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
    git clone -q https://github.com/hediet/vscode-unicode-data "$work/original"
    git -C "$work/original" checkout -q f3d1aeb
    mkdir "$work/ucd14"
    for file in Scripts Blocks; do
        curl -fsSL "https://www.unicode.org/Public/14.0.0/ucd/$file.txt" -o "$work/ucd14/$file.txt"
    done
    VSCODE_UNICODE_DATA="$work/original" UCD_14="$work/ucd14" \
        cargo test -p kp-unicode-data --test upstream -- --ignored

#
# Puertas
#

# Puerta completa.
[group('Puertas')]
verify: fmt clippy test

# Puerta acotada a protocolo/Sync/owner.
[group('Puertas')]
verify-sync-session:
    cargo fmt -p kp-protocol -p kp-sync -p kp-devices --check
    cargo clippy -p kp-protocol -p kp-sync -p kp-devices --all-targets -- -D warnings
    cargo test -p kp-protocol -p kp-sync -p kp-devices -p kp-pairing -p kp-transport

#
# Dispositivos y P2P
#

# Dos perfiles temporales, aprobación SAS simulada y reconexión; sin GPG ni red.
[group('Dispositivos y P2P')]
p2p-demo:
    cargo run -p kp-pairing --example pairing_demo

#
# Integraciones
#

# Pinentry de aprobaciones. Desktop lo construye con su `just pinentry-build`.
[group('Integraciones')]
pinentry-build:
    cargo build -p kp-pinentry --bin kryptopass-pinentry
