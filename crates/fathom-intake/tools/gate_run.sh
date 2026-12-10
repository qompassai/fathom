#!/bin/bash
# Intake-module acceptance battery, run on primo from the
# fathom workspace (the module crate lives at
# crates/fathom-intake; carried across from the standalone
# corpus-screen tranche-1 battery at the 2026-12-09 fold).
#
#   crates/fathom-intake/tools/gate_run.sh [WORK_DIR]
#
# Steps: release build of the module binary + its full test
# suite (callers wrap this in the heavy broker for primo runs),
# fixture generation, encrypted fixtures via the host 7z
# (fixture scaffolding only — the screened path never touches
# host tools), then the driver.
set -euo pipefail

CRATE_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WS_ROOT="$(cd "$CRATE_DIR/../.." && pwd)"
WORK="${1:-$CRATE_DIR/gate-work}"
export PATH="$HOME/.cargo/bin:$PATH"
export RUSTC_WRAPPER=

cd "$WS_ROOT"
cargo build --release --offline -p fathom-intake
cargo test --offline --release -p fathom-intake

BINARY="$WS_ROOT/target/release/fathom-intake"
FIXTURES="$WORK/fixtures"
rm -rf "$WORK"
mkdir -p "$FIXTURES" "$WORK/driver"
python3 "$CRATE_DIR/tools/make_fixtures.py" "$FIXTURES"

# Encrypted fixtures (host 7z is fixture scaffolding here, not
# the screening path): a zip with an AES-encrypted member and a
# fully encrypted 7z, both with the password below as test data.
SECRET="$WORK/secret.txt"
printf 'classified fixture contents\n' > "$SECRET"
(cd "$WORK" && 7z a -tzip -pfixturepass -mem=AES256 "$FIXTURES/archives/encrypted.zip" secret.txt >/dev/null)
(cd "$WORK" && 7z a -t7z -pfixturepass -mhe=on "$FIXTURES/archives/encrypted.7z" secret.txt >/dev/null)

FATHOM_INTAKE_FLAKE_DIR="$CRATE_DIR" python3 "$CRATE_DIR/tools/gate_driver.py" "$BINARY" "$FIXTURES" "$WORK/driver"
