#!/usr/bin/env bash
# Build the estate BepInEx-class runtime (Mono leg) — landed home:
# fathom tools/bepinex-runtime/ (RE gap register G-21 fold, 2026-12-20).
# Adapted from the seat build script (primo bepinex-runtime-20261220):
# sources are this directory; outputs land in ./build/ (gitignored).
# MANAGED must name a Unity title's Managed directory (the managed
# compiles reference UnityEngine.CoreModule.dll); override with
# ESTATE_MANAGED_DIR. Default is the G-21 gate seat's copy on primo.
set -uo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANAGED="${ESTATE_MANAGED_DIR:-$HOME/.local/share/pax/bepinex-runtime-20261220/game/root/NTRLegendHiGaer_Data/Managed}"
OUT="$SRC/build"
mkdir -p "$OUT/core" "$OUT/plugins" "$OUT/patchers" "$OUT/tools" "$OUT/fixtures"
FAIL=0
step() { echo "=== $* ==="; }
ok() { echo "OK: $*"; }
bad() { echo "FAIL: $*"; FAIL=1; }

step "Estate.Cecil"
mcs -nologo -target:library -optimize+ -out:"$OUT/core/Estate.Cecil.dll" \
    "$SRC/managed/Estate.Cecil/Estate.Cecil.cs" && ok cecil || bad cecil

step "Estate.Core"
mcs -nologo -target:library -optimize+ -out:"$OUT/core/Estate.Core.dll" \
    -r:"$OUT/core/Estate.Cecil.dll" -r:System.Core.dll \
    -r:"$MANAGED/UnityEngine.CoreModule.dll" \
    "$SRC"/managed/Estate.Core/*.cs && ok core || bad core

step "Estate.Preloader"
mcs -nologo -target:library -optimize+ -out:"$OUT/core/Estate.Preloader.dll" \
    -r:"$OUT/core/Estate.Cecil.dll" -r:"$OUT/core/Estate.Core.dll" -r:System.Core.dll \
    "$SRC"/managed/Estate.Preloader/*.cs && ok preloader || bad preloader

step "Estate.Probe (plugin)"
mcs -nologo -target:library -optimize+ -out:"$OUT/plugins/Estate.Probe.dll" \
    -r:"$OUT/core/Estate.Core.dll" -r:"$OUT/core/Estate.Cecil.dll" -r:System.Core.dll \
    -r:"$MANAGED/UnityEngine.CoreModule.dll" \
    "$SRC/managed/Estate.Probe/Probe.cs" && ok probe || bad probe

step "Estate.ProbePatcher (patcher)"
mcs -nologo -target:library -optimize+ -out:"$OUT/patchers/Estate.ProbePatcher.dll" \
    -r:"$OUT/core/Estate.Core.dll" -r:"$OUT/core/Estate.Cecil.dll" -r:System.Core.dll \
    -r:"$MANAGED/UnityEngine.CoreModule.dll" \
    "$SRC/managed/Estate.ProbePatcher/ProbePatcher.cs" && ok probepatcher || bad probepatcher

step "tools: CecilTest"
mcs -nologo -optimize+ -out:"$OUT/tools/CecilTest.exe" \
    -r:"$OUT/core/Estate.Cecil.dll" \
    "$SRC/tools/cecil-test/CecilTest.cs" && ok ceciltest || bad ceciltest
cp "$OUT/core/Estate.Cecil.dll" "$OUT/tools/"

step "fixtures: Dummy + FakeCore + Runner"
mcs -nologo -target:library -optimize+ -out:"$OUT/fixtures/Dummy.dll" \
    "$SRC/tools/fixtures/Dummy.cs" && ok dummy || bad dummy
mcs -nologo -target:library -optimize+ -out:"$OUT/fixtures/Estate.Core.dll" \
    "$SRC/tools/fixtures/FakeCore.cs" && ok fakecore || bad fakecore
mcs -nologo -optimize+ -out:"$OUT/fixtures/Runner.exe" \
    "$SRC/tools/fixtures/Runner.cs" && ok runner || bad runner

step "tools: DetourTest (real Detours.cs + stubs)"
mcs -nologo -optimize+ -out:"$OUT/tools/DetourTest.exe" \
    "$SRC/managed/Estate.Core/Detours.cs" \
    "$SRC/tools/fixtures/DetourTest.cs" && ok detourtest || bad detourtest

step "proxy (Rust, x86_64-pc-windows-gnu)"
(cd "$SRC/proxy" && RUSTUP_TOOLCHAIN=nightly-2026-09-25 $HOME/.cargo/bin/cargo build --release --target x86_64-pc-windows-gnu) \
    && cp "$SRC/proxy/target/x86_64-pc-windows-gnu/release/winhttp.dll" "$OUT/winhttp.dll" \
    && ok proxy || bad proxy

echo "=== build done, FAIL=$FAIL ==="
exit $FAIL
