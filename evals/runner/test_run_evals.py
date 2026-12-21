#!/usr/bin/env python3
"""Regression tests for the eval runner's fixture staging.

F12 (2026-12-20): cue-fixture's manifest.jsonl carries its game_dir
as the in-file placeholder "@ref:cue-fixture/game", which the
fixture's MANIFEST record says is "for the runner to substitute" -
but the runner only substituted call arguments, so the placeholder
reached the tool verbatim and intake_cue_translation__emit-ok
refused CUE_GAME_DIR_MISSING. The cure is the declared
substitute_files mechanism in stage_fixtures; these tests pin it.

Run from evals/runner:  python3 -m unittest test_run_evals
Stdlib only, like the runner itself.
"""
import hashlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_evals as R


def sha256_of(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class StageFixturesSubstitution(unittest.TestCase):
    def setUp(self):
        self.manifest = R.load_manifest()
        self.sb = R.Sandbox()
        self.addCleanup(self.sb.cleanup)

    def test_declared_file_contents_are_substituted(self):
        ev = {"id": "t", "fixtures": ["cue-fixture"]}
        R.stage_fixtures(self.sb, ev, self.manifest)
        staged = os.path.join(self.sb.refs, "cue-fixture", "manifest.jsonl")
        want = os.path.join(self.sb.refs, "cue-fixture", "game")
        with open(staged, encoding="utf-8") as f:
            for line in f:
                self.assertEqual(json.loads(line)["game_dir"], want)
        self.assertTrue(os.path.isdir(want))

    def test_undeclared_files_stage_byte_identical(self):
        # bundle-inputs' subject-member.json carries placeholder-shaped
        # text as DATA (a recorded compare_artifacts result). With no
        # substitute_files declaration it must stage byte-identical.
        ev = {"id": "t", "fixtures": ["bundle-inputs"]}
        R.stage_fixtures(self.sb, ev, self.manifest)
        src = os.path.join(R.EVALS_DIR, "references", "files",
                           "bundle-inputs", "subject-member.json")
        dst = os.path.join(self.sb.refs, "bundle-inputs", "subject-member.json")
        self.assertEqual(sha256_of(src), sha256_of(dst))

    def test_declared_missing_file_fails_staging(self):
        entry = dict(self.manifest["cue-fixture"])
        entry["substitute_files"] = ["no-such-file.txt"]
        manifest = dict(self.manifest)
        manifest["cue-fixture"] = entry
        ev = {"id": "t", "fixtures": ["cue-fixture"]}
        with self.assertRaises(FileNotFoundError):
            R.stage_fixtures(self.sb, ev, manifest)


if __name__ == "__main__":
    unittest.main()
