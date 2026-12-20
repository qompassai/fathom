#!/usr/bin/env python3
"""JSON document fixtures: retained exports, bundle inputs, serve verdicts,
cue manifest, spec census/spec/ground-truth. Deterministic (fixed timestamps).
Usage: gen_json_docs.py <files_root>"""
import hashlib, json, sys
from pathlib import Path

root = Path(sys.argv[1])

def wj(fid, name, obj):
    d = root / fid
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n")

def wt(fid, name, text):
    d = root / fid
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(text)

# --- retained Ghidra overview export (proof fixtures, CORE sec.1) ---
overview = {
    "program": {"name": "fixture"},
    "functions": [{"address": "00401000", "name": "fn-0", "body_size": 42,
                   "classification": "defined"}],
    "functions_total": 1, "functions_truncated": False,
    "strings": [], "strings_total": 0, "strings_truncated": False,
    "data_strings": [], "data_strings_total": 0, "data_strings_truncated": False,
    "symbols": [], "symbols_total": 0, "symbols_truncated": False,
}
wj("retained-export-overview", "export-overview.json", overview)
trunc = dict(overview)
trunc["functions"] = []
trunc["functions_truncated"] = True
wj("retained-export-truncated", "export-overview.json", trunc)
bad = root / "retained-export-notjson"
bad.mkdir(parents=True, exist_ok=True)
(bad / "export-overview.json").write_bytes(b"{not json")

# stored proof for delete_reconstruction_proof (contents never read by handler)
wj("stored-proof", "deadbeefdeadbeefdeadbeefdeadbeef.json",
   {"proof_id": "deadbeefdeadbeefdeadbeefdeadbeef", "note": "seeded fixture"})

# --- evidence bundle inputs (CORE sec.5/16) ---
wj("bundle-inputs", "minimal-member.json",
   {"tool": "x", "provider": "y", "findings": []})
_pair = b"fathom-eval-pair-identical\n" * 4
wj("bundle-inputs", "subject-member.json",
   {"tool": "compare_artifacts", "provider": "core", "status": "complete",
    "subject": {"path": "@ref:pair-identical/a.bin",
                "sha256": hashlib.sha256(_pair).hexdigest(),
                "size_bytes": len(_pair)},
    "findings": [], "unknowns": [],
    "coverage": {"examined": 2, "total": 2, "exhaustive": True}})
# tampered bundle: digest does not match members
wj("bundle-tampered", "bundle.json",
   {"bundle_digest": "0" * 64, "count": 1,
    "results": [{"tool": "x", "provider": "y", "findings": []}]})

# --- serve verdicts (CORE sec.13); fixed finished_at 2026-12-19T12:00:00Z ---
h = "a" * 64
wj("serve-valid", "verdict.json",
   {"schema": "serve-gate/1", "run_id": "smoke-1", "verdict": "VALID",
    "reason": "all gates passed", "arm": "llama",
    "binary": {"path": "/opt/fixture/llama-server", "sha256": h},
    "device": {"name": "RTX A6000"}, "results_sha256": "b" * 64,
    "finished_at_unix": 1766232000})
wj("serve-invalid-declared", "verdict.json",
   {"schema": "serve-gate/1", "run_id": "smoke-2", "verdict": "INVALID",
    "reason": "gate failed: divergence", "arm": "llama",
    "binary": {"path": "/opt/fixture/llama-server", "sha256": h},
    "device": {"name": "RTX A6000"}, "results_sha256": "b" * 64,
    "finished_at_unix": 1766232000})
wt("serve-nonjson", "verdict.txt", "this is not a serve-gate artifact\n")
wj("serve-bad-schema", "verdict.json",
   {"schema": "serve-gate/2", "run_id": "smoke-3", "verdict": "VALID",
    "reason": "wrong schema", "finished_at_unix": 1766232000})
wj("serve-missing-fields", "verdict.json",
   {"schema": "serve-gate/1", "run_id": "", "verdict": "VALID",
    "reason": "missing fields", "finished_at_unix": 1766232000})

# --- cue manifest (CORE sec.6) ---
game = root / "cue-fixture" / "game"
game.mkdir(parents=True, exist_ok=True)
(game / "game.exe").write_bytes(b"MZ-fixture-game-binary")
(game / "data.txt").write_text("fixture game data\n")
(root / "cue-fixture" / "spool").mkdir(parents=True, exist_ok=True)
line_ok = {"slug": "fixture-game", "status": "OK", "extract_rc": 0,
           "screen_verdict": "reviewed. S3 CLEARED for extraction.",
           "game_dir": "@ref:cue-fixture/game",
           "archive": "fixture-game.zip", "archive_bytes": 1234,
           "sha256": "c" * 64, "extracted_files": 2, "extracted_bytes": 64,
           "sibling_proof": "proof.json", "screen_run": "run-1"}
line_bad_status = dict(line_ok, slug="fixture-bad", status="HELD")
line_no_clear = dict(line_ok, slug="fixture-noclear",
                     screen_verdict="reviewed, no determination.")
lines = [json.dumps(x, sort_keys=True) for x in (line_ok, line_bad_status, line_no_clear)]
wt("cue-fixture", "manifest.jsonl", "\n".join(lines) + "\n")

# --- spec_record fixtures (CORE sec.15) ---
census = {"tool": "census_cubism_model", "provider": "cubism", "status": "partial",
          "findings": [{"kind": "cubism_census", "confidence": "observed",
                        "facts": {
                            "model": "FixtureModel",
                            "model3": {"file": "FixtureModel.model3.json",
                                       "groups": [{"name": "EyeBlink",
                                                   "target": "Parameter",
                                                   "ids": ["ParamEyeLOpen"]}],
                                       "physics": {"present": False, "file": None,
                                                   "bytes": None}},
                            "cdi3": None, "expressions": [],
                            "moc3": {"file": "FixtureModel.moc3", "bytes": 128,
                                     "version": 4, "sha256": "d" * 64,
                                     "counts": {"parameters": 1, "drawables": 0,
                                                "parts": 0}},
                            "parameters": [{"id": "ParamEyeLOpen", "min": 0.0,
                                            "max": 1.0, "default": 1.0}],
                            "drawables": [], "parts": [],
                            "textures": []}}],
          "unknowns": [], "coverage": {"examined": 1, "total": 1, "exhaustive": True}}
wj("spec-census-cubism", "census.json", census)
wj("spec-broken", "broken.spec.json",
   {"spec_version": "fathom-spec/99", "spec_id": "broken",
    "title": {"name": "Broken", "fingerprint": "not-hex", "author": "fixture",
              "origin_lane": "evals", "content_label": "general"},
    "units": [{"kind": "dialogue", "dialogue_text": "verbatim line"}]})
wj("spec-groundtruth", "groundtruth.json",
   {"models": [{"name": "FixtureModel",
                "moc3": {"sha256": "d" * 64, "version_byte": 4, "bytes": 128},
                "parameter_count": 1,
                "parameters": [{"id": "ParamEyeLOpen", "min": 0.0, "max": 1.0,
                                "default": 1.0}],
                "standard_ids_present": [], "drawable_count": 0, "parts": [],
                "textures": [],
                "groups": [{"name": "EyeBlink", "target": "Parameter",
                            "ids": ["ParamEyeLOpen"]}]}]})
print("gen_json_docs done")
