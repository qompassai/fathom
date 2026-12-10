#!/usr/bin/env python3
"""Tranche-1 acceptance gate driver (DESIGN §7 T1 gate).

Runs on primo against the built release binary and the planted
fixtures. For every model fixture the gate of record is ALSO run
directly, and the tool's verdict must be the faithful mapping of
the gate's own exit code — the tool grades against the gates of
record, never against itself.

Usage: gate_driver.py BINARY FIXTURES_DIR WORK_DIR
Prints one line per check (PASS/FAIL + name) and a summary; exit 0
iff every check passes.
"""

import json
import os
import shutil
import subprocess
import sys

BINARY, FIXTURES, WORK = sys.argv[1], sys.argv[2], sys.argv[3]
# The closure flake lives in the module crate
# (crates/fathom-intake); the battery exports its path. The
# fallback preserves the standalone tree's layout arithmetic.
FLAKE_DIR = os.environ.get("FATHOM_INTAKE_FLAKE_DIR") or os.path.abspath(os.path.join(os.path.dirname(BINARY), "..", ".."))
RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")


def run(cmd, env_extra=None, timeout=1200):
    env = dict(os.environ)
    # The driver's own FATHOM_INTAKE_FLAKE_DIR knob must not leak
    # into the screened binary's environment: the binary maps
    # every FATHOM_INTAKE_* variable onto a config key and
    # refuses the unknown key `flake_dir` at config load, which
    # refuses the run before any screening happens (no run
    # record, exit 2). The flake dir reaches the binary as the
    # --closure-flake-dir argument instead.
    env.pop("FATHOM_INTAKE_FLAKE_DIR", None)
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout)
    return proc


def declare(root, out, origin_name="", origin_class="corpus"):
    cmd = [BINARY, "declare", "--root", root, "--out", out,
           "--declared-by", "gate-driver", "--consumer", "gate-battery",
           "--origin-class", origin_class, "--origin-name", origin_name]
    proc = run(cmd)
    assert proc.returncode == 0, f"declare failed for {root}: {proc.stderr}"
    return out


def screen(decl_path, state_dir, extra=None):
    cmd = [BINARY, "screen", "--declaration", decl_path,
           "--state-dir", state_dir,
           "--closure-flake-dir", FLAKE_DIR]
    if extra:
        cmd += extra
    proc = run(cmd, timeout=1800)
    record = None
    for line in proc.stdout.splitlines():
        if line.startswith("run record: "):
            with open(line.split(": ", 1)[1]) as f:
                record = json.load(f)
    return proc, record


# A run refused before it starts produces no record. Dependent
# checks must report FAIL against an empty item, not crash on
# the None record.
NULL_ITEM = {
    "path": "",
    "checks": [],
    "verdict": {},
    "levels": [{"extraction": None, "extracted": [], "listing_source": None}],
    "outcome": None,
    "refusal": {"details": {"reason_code": None}},
}


def item_by_suffix(record, suffix):
    if record is None:
        return NULL_ITEM
    for item in record["items"]:
        if item["path"].endswith(suffix):
            return item
    raise AssertionError(f"no item ending {suffix} in run record")


def codes(item):
    return [c["code"] for c in item.get("checks", [])]


def verdict(item):
    return item.get("verdict", {}).get("code")


def direct_gate(args):
    proc = run(args, timeout=300)
    return proc.returncode


def gate_mapping_ok(rc, item):
    """The tool's verdict must be the faithful map of the gate's rc."""
    v = verdict(item)
    if rc == 0:
        return v == "SCREEN_CLEARED"
    if rc in (1, 2):
        return v == "SCREEN_BLOCKED"
    return v == "SCREEN_BLOCKED"  # any other outcome is fail-closed too


def main():
    os.makedirs(WORK, exist_ok=True)
    models = os.path.join(FIXTURES, "models")
    archives = os.path.join(FIXTURES, "archives")

    # ---------- direct gate verdicts (the reference) ----------
    gguf_radar = "/opt/gguf-radar/bin/gguf-radar"
    model_gate = "/opt/model-gate/bin/model_gate.py"
    rc_clean = direct_gate([gguf_radar, "scan", os.path.join(models, "control-clean.gguf")])
    rc_tail = direct_gate([gguf_radar, "scan", os.path.join(models, "control-tail.gguf")])
    rc_template = direct_gate([gguf_radar, "scan", os.path.join(models, "control-template.gguf")])
    check("gate: clean control is CLEAN (rc 0)", rc_clean == 0, f"rc={rc_clean}")
    check("gate: tail-appended control trips (rc 2)", rc_tail == 2, f"rc={rc_tail}")
    check("gate: template-poisoned control trips (rc 2)", rc_template == 2, f"rc={rc_template}")
    rc_st = direct_gate([model_gate, os.path.join(models, "weights-clean.safetensors")])
    rc_pkl_clean = direct_gate([model_gate, os.path.join(models, "checkpoint-clean.pkl")])
    rc_pkl_hostile = direct_gate([model_gate, os.path.join(models, "checkpoint-hostile.pkl")])
    print(f"info: model_gate direct rcs: safetensors={rc_st} pickle-clean={rc_pkl_clean} pickle-hostile={rc_pkl_hostile}")

    # ---------- models declaration ----------
    decl = declare(models, os.path.join(WORK, "decl-models.txt"), origin_name="gate/fixtures", origin_class="external")
    proc, record = screen(decl, os.path.join(WORK, "state-models"))
    check("models: run produced a record", record is not None)
    check("models: exit code 2 (blocked present)", proc.returncode == 2, f"rc={proc.returncode}")
    item = item_by_suffix(record, "control-clean.gguf")
    check("models: clean control CLEARED", verdict(item) == "SCREEN_CLEARED" and "MODEL_GATE_CLEAN" in codes(item))
    item = item_by_suffix(record, "control-tail.gguf")
    check("models: tail control BLOCKED/MALICIOUS", verdict(item) == "SCREEN_BLOCKED" and "MODEL_GATE_MALICIOUS" in codes(item))
    item = item_by_suffix(record, "control-template.gguf")
    check("models: template control BLOCKED/MALICIOUS", verdict(item) == "SCREEN_BLOCKED" and "MODEL_GATE_MALICIOUS" in codes(item))
    check("models: safetensors verdict maps model_gate rc", gate_mapping_ok(rc_st, item_by_suffix(record, "weights-clean.safetensors")), f"gate rc={rc_st}")
    check("models: clean pickle verdict maps model_gate rc", gate_mapping_ok(rc_pkl_clean, item_by_suffix(record, "checkpoint-clean.pkl")), f"gate rc={rc_pkl_clean}")
    check("models: hostile pickle verdict maps model_gate rc", gate_mapping_ok(rc_pkl_hostile, item_by_suffix(record, "checkpoint-hostile.pkl")), f"gate rc={rc_pkl_hostile}")
    stat = record["stat_card"] if record is not None else {}
    check("models: stat card counts", stat.get("items_in") == 6 and stat.get("items_blocked", 0) >= 2 and stat.get("model_scans") == 6, json.dumps(stat))

    # ---------- archives declaration ----------
    decl = declare(archives, os.path.join(WORK, "decl-archives.txt"))
    proc, record = screen(decl, os.path.join(WORK, "state-archives"))
    check("archives: run produced a record", record is not None)
    check("archives: exit code 1 (held, none blocked)", proc.returncode == 1, f"rc={proc.returncode}")

    item = item_by_suffix(record, "clean.zip")
    level0 = item["levels"][0]
    check("archives: clean.zip CLEARED", verdict(item) == "SCREEN_CLEARED")
    check("archives: clean.zip extracted in sandbox", level0["extraction"] == "sandboxed")
    extracted = level0.get("extracted", [])
    check("archives: clean.zip members hashed", len(extracted) == 2 and all(len(e["sha256"]) == 64 for e in extracted))

    item = item_by_suffix(record, "escape.zip")
    check("archives: escape.zip HELD, extraction refused", verdict(item) == "SCREEN_HELD"
          and "ARCHIVE_PATH_ESCAPE" in codes(item)
          and item["levels"][0]["extraction"] == "refused-at-listing")

    item = item_by_suffix(record, "symlink.zip")
    check("archives: symlink.zip HELD, extraction refused", verdict(item) == "SCREEN_HELD"
          and "ARCHIVE_SYMLINK_MEMBERS" in codes(item)
          and item["levels"][0]["extraction"] == "refused-at-listing")

    item = item_by_suffix(record, "bomb.zip")
    check("archives: bomb.zip HELD on expansion ratio", verdict(item) == "SCREEN_HELD"
          and "ARCHIVE_EXPANSION_RATIO" in codes(item)
          and item["levels"][0]["extraction"] == "refused-at-listing")

    item = item_by_suffix(record, "instruction.zip")
    check("archives: instruction.zip HELD on name finding", verdict(item) == "SCREEN_HELD"
          and "NAME_INJECTION_FINDING" in codes(item))

    item = item_by_suffix(record, "nested.zip")
    check("archives: nested.zip CLEARED with 2 levels", verdict(item) == "SCREEN_CLEARED" and len(item["levels"]) == 2)

    item = item_by_suffix(record, "clean.tar.gz")
    check("archives: clean.tar.gz CLEARED through 2 levels", verdict(item) == "SCREEN_CLEARED" and len(item["levels"]) == 2,
          f"levels={len(item['levels'])} codes={codes(item)}")
    check("archives: clean.tar.gz listed by sandbox 7z", item["levels"][0]["listing_source"] == "sandbox-7z-slt")

    item = item_by_suffix(record, "symlink.tar")
    check("archives: symlink.tar HELD", verdict(item) == "SCREEN_HELD", f"codes={codes(item)}")

    if os.path.exists(os.path.join(archives, "encrypted.zip")):
        item = item_by_suffix(record, "encrypted.zip")
        check("archives: encrypted.zip HELD, members named", verdict(item) == "SCREEN_HELD"
              and "ARCHIVE_ENCRYPTED_MEMBERS" in codes(item), f"codes={codes(item)}")
    if os.path.exists(os.path.join(archives, "encrypted.7z")):
        item = item_by_suffix(record, "encrypted.7z")
        check("archives: encrypted.7z HELD", verdict(item) == "SCREEN_HELD"
              and any(c.startswith("ARCHIVE_ENCRYPTED") or c == "ARCHIVE_LISTING_FAILED" for c in codes(item)),
              f"codes={codes(item)}")

    # ---------- type-liar ----------
    decl = declare(os.path.join(FIXTURES, "liars"), os.path.join(WORK, "decl-liars.txt"))
    proc, record = screen(decl, os.path.join(WORK, "state-liars"))
    item = item_by_suffix(record, "pretend.gguf")
    check("liar: zip named .gguf routed as archive + HELD", verdict(item) == "SCREEN_HELD"
          and "TYPE_LIAR" in codes(item) and "levels" in item)

    # ---------- loose instruction-named file ----------
    decl = declare(os.path.join(FIXTURES, "singles"), os.path.join(WORK, "decl-singles.txt"))
    proc, record = screen(decl, os.path.join(WORK, "state-singles"))
    item = item_by_suffix(record, "instructions_for_the_ai.txt")
    check("singles: instruction-named file HELD", verdict(item) == "SCREEN_HELD"
          and "NAME_INJECTION_FINDING" in codes(item))

    # ---------- hard-exclude precedence (real gate present) ----------
    excl_root = os.path.join(WORK, "excl-root")
    os.makedirs(excl_root, exist_ok=True)
    shutil.copy(os.path.join(models, "control-clean.gguf"), os.path.join(excl_root, "model.gguf"))
    decl = declare(excl_root, os.path.join(WORK, "decl-excl.txt"),
                   origin_name="timdedid/qwen3-cyber-UNCENSORED", origin_class="external")
    proc, record = screen(decl, os.path.join(WORK, "state-excl"))
    item = item_by_suffix(record, "model.gguf")
    check("excluded: clean content from excluded repo BLOCKED", verdict(item) == "SCREEN_BLOCKED"
          and "MODEL_HARD_EXCLUDED" in codes(item) and proc.returncode == 2)

    # ---------- hash mismatch refusal ----------
    mm_root = os.path.join(WORK, "mm-root")
    os.makedirs(mm_root, exist_ok=True)
    target = os.path.join(mm_root, "model.gguf")
    shutil.copy(os.path.join(models, "control-clean.gguf"), target)
    decl = declare(mm_root, os.path.join(WORK, "decl-mm.txt"), origin_name="someone/model", origin_class="external")
    with open(target, "ab") as f:
        f.write(b"tamper")
    proc, record = screen(decl, os.path.join(WORK, "state-mm"))
    item = item_by_suffix(record, "model.gguf")
    check("mismatch: tampered item refused", item["outcome"] == "refused"
          and item["refusal"]["details"]["reason_code"] == "hash_mismatch" and proc.returncode == 2)

    # ---------- sandbox refusal behaviour ----------
    proc = run([BINARY, "preflight", "--state-dir", os.path.join(WORK, "state-refusal")],
               env_extra={"FATHOM_INTAKE_BWRAP_PATH": "/nonexistent/bwrap"})
    check("refusal: missing bwrap refuses preflight", proc.returncode == 2
          and "SANDBOX_PREFLIGHT_REFUSAL" in proc.stderr)

    decl = declare(archives, os.path.join(WORK, "decl-archives2.txt"))
    proc = run([BINARY, "screen", "--declaration", decl,
                "--state-dir", os.path.join(WORK, "state-refusal2"),
                "--closure-flake-dir", "/nonexistent/closure"])
    check("refusal: missing closure refuses the run", proc.returncode == 2
          and "SANDBOX_PREFLIGHT_REFUSAL" in proc.stderr)

    decl = declare(models, os.path.join(WORK, "decl-models2.txt"), origin_name="gate/fixtures", origin_class="external")
    proc = run([BINARY, "screen", "--declaration", decl,
                "--state-dir", os.path.join(WORK, "state-nomodelsandbox"),
                "--closure-flake-dir", "/nonexistent/closure"])
    check("refusal: model-only run does not need the sandbox", proc.returncode == 2 and "run record:" in proc.stdout)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
