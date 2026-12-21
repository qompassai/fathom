#!/usr/bin/env bash
# Self-test gate for the fathom-native Python instruments.
set -eu
cd "$(dirname "$0")"
python3 cryp_attack.py --self-test
python3 il2cpp_mb_values.py --self-test
echo "tools self-tests: PASS"
