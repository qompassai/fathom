#!/usr/bin/env bash
# Desktop fixture gate for the estate BepInEx-class runtime (Mono leg),
# landed home: fathom tools/bepinex-runtime/ (RE gap register G-21).
# Run build-on-primo.sh first (./build populated). Asserts:
#   1. CecilTest roundtrip over the built assemblies: failed=0.
#   2. cctor-injection fixture: CecilTest patch injects Bootstrap.Run at
#      Dummy..cctor; Runner prints BOOTSTRAP_RAN / DUMMY_CCTOR /
#      DUMMY_TOUCH 1010, in that order.
#   3. DetourTest: before=41 during=42 after=41, DETOUR PASS.
# Optional (seat reference): with ESTATE_MANAGED_DIR set, also roundtrips
# the title's UnityEngine.CoreModule.dll — expected ok=6311 failed=2
# (the two named SpookyHash residuals in BUILD-RUNTIME.md); reported,
# not gated.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$ROOT/build"
FAIL=0
bad() { echo "FAIL: $*"; FAIL=1; }
ok() { echo "OK: $*"; }

[ -f "$B/tools/CecilTest.exe" ] || { echo "build/ missing - run build-on-primo.sh first"; exit 2; }

for asm in "$B/core/Estate.Cecil.dll" "$B/core/Estate.Core.dll" "$B/fixtures/Dummy.dll"; do
  mono "$B/tools/CecilTest.exe" roundtrip "$asm" || bad "roundtrip $asm"
done

W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
mono "$B/tools/CecilTest.exe" patch "$B/fixtures/Dummy.dll" "$W/Dummy.dll" Dummy .cctor || bad "patch"
cp "$B/fixtures/Estate.Core.dll" "$B/fixtures/Runner.exe" "$W/"
OUT="$(mono "$W/Runner.exe" "$W")" || bad "runner exit"
echo "$OUT"
[ "$OUT" = "BOOTSTRAP_RAN
DUMMY_CCTOR
DUMMY_TOUCH 1010" ] && ok "cctor fixture" || bad "cctor fixture output"

DOUT="$(mono "$B/tools/DetourTest.exe")" || bad "detourtest exit"
echo "$DOUT"
echo "$DOUT" | grep -q "DETOUR PASS" && ok "detour fixture" || bad "detour fixture output"

if [ -n "${ESTATE_MANAGED_DIR:-}" ] && [ -f "$ESTATE_MANAGED_DIR/UnityEngine.CoreModule.dll" ]; then
  echo "--- record-standing check (not gated): CoreModule roundtrip"
  mono "$B/tools/CecilTest.exe" roundtrip "$ESTATE_MANAGED_DIR/UnityEngine.CoreModule.dll" || true
fi

echo "=== fixtures done, FAIL=$FAIL ==="
exit $FAIL
