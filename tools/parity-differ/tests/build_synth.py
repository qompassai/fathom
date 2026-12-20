#!/usr/bin/env python3
"""Build the synthetic known-parity subject for gate (b).

Creates, under gates/synth/:
- imported/          two compiled-dialogue .tres resources
- subject.py         a stub subject binary honouring the
                     census-dialogue / dialogue-slice contract,
                     driven by walk-map.json (its behaviour of
                     record — the fixture expectations are
                     transcribed from the same map, so the pair
                     is known-parity by construction)
- walk-map.json      the stub's behaviour map
- fixtures/          two walk fixtures (one seeded)
- pck/, crate/, sidecars/   callee-leg smoke roots
- synth.callee.json  a small synthetic callee config
"""
import json
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "synth")


def tres(stem, source):
    escaped = source.replace("\\", "\\\\").replace(
        '"', '\\"').replace("\n", "\\n")
    return (f'[gd_resource type="Resource" format=3]\n\n'
            f'[resource]\nraw_text = "{escaped}"\n')


ALPHA = """~ start
Narrator: Hello there.
Alex: Hi.
- Continue
- Leave
=> END
"""

BETA = """~ intro
Narrator: A second resource.
do set_flag()
~ later
Alex: Later line.
=> END
"""


def main():
    imported = os.path.join(ROOT, "imported")
    os.makedirs(imported, exist_ok=True)
    with open(os.path.join(imported, "alpha.dialogue-1.tres"),
              "w", encoding="utf-8") as handle:
        handle.write(tres("alpha", ALPHA))
    with open(os.path.join(imported, "beta.dialogue-2.tres"),
              "w", encoding="utf-8") as handle:
        handle.write(tres("beta", BETA))

    walk_map = {
        "alpha|start": {
            "lines": [
                {"kind": "line", "character": "Narrator",
                 "text": "Hello there."},
                {"kind": "line", "character": "Alex",
                 "text": "Hi."},
                {"kind": "choices", "options": ["Continue",
                                                "Leave"]},
            ],
            "summary": {"reached_end": True, "lines_emitted": 2,
                        "mutations_applied": 0,
                        "actions_implemented": 0,
                        "recorded_callees": []},
            "end_state": {"Player": {"Points": 10},
                          "Stage": {"Name": "alpha"}},
            "surface_state": {"Hud": {"Visible": True}},
            "roundtrip": "ok",
        },
        "beta|intro": {
            "lines": [
                {"kind": "line", "character": "Narrator",
                 "text": "A second resource."},
            ],
            "summary": {"reached_end": True, "lines_emitted": 1,
                        "mutations_applied": 1,
                        "actions_implemented": 0,
                        "recorded_callees": []},
            "end_state": {"Player": {"Points": 3},
                          "Stage": {"Name": "beta"}},
            "surface_state": {"Hud": {"Visible": False}},
            "roundtrip": "ok",
        },
    }
    with open(os.path.join(ROOT, "walk-map.json"), "w",
              encoding="utf-8") as handle:
        json.dump(walk_map, handle, indent=1)

    subject = '''#!/usr/bin/env python3
"""Synthetic subject binary for the parity-differ smoke gate.

Implements the subject contract (census-dialogue writes a
route-A census JSON; dialogue-slice prints trace events plus
SLICE-SUMMARY / END-STATE / SURFACE-STATE / SAVE-ROUNDTRIP
lines) from walk-map.json and an independent line classifier.
"""
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CLASSES = ("blank", "comment", "continuation", "data_block",
           "dialogue", "elif", "else", "goto", "if", "import",
           "match", "mutation_do", "mutation_set", "random",
           "response", "snippet", "tag_only", "title", "when",
           "while")


def raw_text(path):
    text = open(path, encoding="utf-8").read()
    start = text.find('raw_text = "') + len('raw_text = "')
    out = []
    i = start
    while text[i] != '"':
        if text[i] == "\\\\":
            nxt = text[i + 1]
            out.append({"n": "\\n", "t": "\\t", '"': '"',
                        "\\\\": "\\\\", "r": "\\r"}.get(
                            nxt, "\\\\" + nxt))
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def classify(source):
    counts = {}
    titles = []
    for line in source.split("\\n"):
        s = line.strip()
        if s == "":
            cls = "blank"
        elif s.startswith("~"):
            cls = "title"
            titles.append(s[1:].strip())
        elif s.startswith("- "):
            cls = "response"
        elif s.startswith("=>"):
            cls = "goto"
        elif s.startswith("do "):
            cls = "mutation_do"
        elif s.startswith("set "):
            cls = "mutation_set"
        elif s.startswith("if "):
            cls = "if"
        elif s == "else" or s == "else:":
            cls = "else"
        else:
            cls = "dialogue"
        counts[cls] = counts.get(cls, 0) + 1
    return counts, titles


def census(imported, out_path):
    resources = []
    totals = {}
    for path in sorted(glob.glob(
            os.path.join(imported, "*.dialogue-*.tres"))):
        stem = os.path.basename(path).split(".dialogue-")[0]
        counts, titles = classify(raw_text(path))
        for key, value in counts.items():
            totals[key] = totals.get(key, 0) + value
        resources.append({
            "stem": stem, "raw_text": True,
            "lines": sum(counts.values()), "titles": titles,
            "counts": counts})
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump({"resource_count": len(resources),
                   "totals": totals, "resources": resources},
                  handle)


def slice_(imported, state, inputs_path, resource, title):
    with open(os.path.join(HERE, "walk-map.json"),
              encoding="utf-8") as handle:
        walk_map = json.load(handle)
    entry = walk_map[f"{resource}|{title}"]
    for event in entry["lines"]:
        print(json.dumps(event))
    print("SLICE-SUMMARY " + json.dumps(entry["summary"]))
    print("END-STATE " + json.dumps(entry["end_state"]))
    print("SURFACE-STATE " + json.dumps(entry["surface_state"]))
    print("SAVE-ROUNDTRIP " + entry["roundtrip"])


if __name__ == "__main__":
    if sys.argv[1] == "census-dialogue":
        census(sys.argv[2], sys.argv[3])
    elif sys.argv[1] == "dialogue-slice":
        slice_(*sys.argv[2:7])
    else:
        sys.exit(2)
'''
    subject_path = os.path.join(ROOT, "subject.py")
    with open(subject_path, "w", encoding="utf-8") as handle:
        handle.write(subject)
    os.chmod(subject_path, 0o755)

    with open(os.path.join(ROOT, "state.json"), "w",
              encoding="utf-8") as handle:
        json.dump({}, handle)

    fixtures = os.path.join(ROOT, "fixtures")
    os.makedirs(fixtures, exist_ok=True)
    fixture_one = {
        "fixture": "walk_one",
        "resource": "alpha",
        "title": "start",
        "inputs": {"choices": [0]},
        "expect": {
            "reached_end": True,
            "end_state": {"Player": {"Points": 10},
                          "Stage": {"Name": "alpha"}},
            "summary": {"lines_emitted": 2,
                        "mutations_applied": 0},
            "recorded_callees": [],
            "save_roundtrip": "ok",
            "surface_state": {"Hud": {"Visible": True}},
            "first_line": {"character": "Narrator",
                           "text": "Hello there."},
            "required_lines": ["Hi."],
            "choices_options": [["Continue", "Leave"]],
            "trace_event_total": 3,
            "trace_kind_counts": {"line": 2, "choices": 1},
        },
    }
    fixture_two = {
        "fixture": "walk_seeded",
        "resource": "beta",
        "title": "intro",
        "inputs": {},
        "seed": {
            "start": {"points": 3, "current_room": 5,
                      "seen_events": ["met_narrator"],
                      "current_tf": "base", "specials": {}},
            "basis": "synthetic gate fixture: the seeded entry "
                     "requires points == 3 (walk-map end state)",
            "requires": [
                {"field": "points", "equals": 3},
                {"field": "seen_events",
                 "contains": "met_narrator"},
            ],
        },
        "expect": {
            "reached_end": True,
            "end_state": {"Player": {"Points": 3},
                          "Stage": {"Name": "beta"}},
            "summary": {"lines_emitted": 1,
                        "mutations_applied": 1},
            "recorded_callees": [],
            "save_roundtrip": "ok",
            "surface_state": {"Hud": {"Visible": False}},
            "first_line": {"character": "Narrator",
                           "text": "A second resource."},
            "trace_event_total": 1,
            "trace_kind_counts": {"line": 1},
        },
    }
    for fixture in (fixture_one, fixture_two):
        with open(os.path.join(
                fixtures, f"{fixture['fixture']}.walk.json"),
                "w", encoding="utf-8") as handle:
            json.dump(fixture, handle, indent=1)

    # Callee-leg smoke roots.
    pck = os.path.join(ROOT, "pck", "Assets", "Event")
    os.makedirs(pck, exist_ok=True)
    with open(os.path.join(pck, "Scene.tscn"), "w",
              encoding="utf-8") as handle:
        handle.write(
            '[gd_scene format=3]\n\n'
            '[node name="Cam" type="Camera2D"]\n\n'
            '[sub_resource type="Animation" id="a"]\n'
            'tracks/0/path = NodePath("Art:visible")\n')
    crate = os.path.join(ROOT, "crate")
    os.makedirs(crate, exist_ok=True)
    with open(os.path.join(crate, "lib.rs"), "w",
              encoding="utf-8") as handle:
        handle.write(
            "pub fn instantiate() {}\n"
            "pub fn remove_node() {}\n"
            "pub fn get_node() {}\n"
            "pub fn set_prop() {}\n"
            "pub fn set_prop_path() {}\n"
            "pub fn load_dir() {}\n")
    with open(os.path.join(crate, "tween.rs"), "w",
              encoding="utf-8") as handle:
        handle.write(
            "pub enum Step { Property }\n"
            "fn apply() { let _s = Step::Property; "
            "set_prop_path(); FinishAll(); }\n")
    sidecars = os.path.join(ROOT, "sidecars")
    os.makedirs(sidecars, exist_ok=True)
    with open(os.path.join(sidecars, "clip.json"), "w",
              encoding="utf-8") as handle:
        json.dump({"events": [{"name": "PlayMusic"}]}, handle)

    callee_config = {
        "scene_facts": [
            {"name": "camera2d_nodes", "kind": "count_literal",
             "pattern": "type=\"Camera2D\""},
            {"name": "visible_track_paths",
             "kind": "count_regex",
             "pattern": "NodePath\\(\"[^\"]*:visible\"\\)"},
            {"name": "art_scene_files", "kind": "count_files",
             "segment": "Assets/Event", "suffix": ".tscn"},
        ],
        "runtime_probes": [
            {"name": "remove_node",
             "all_of": ["pub fn remove_node"]},
            {"name": "tween_property_steps", "file": "tween.rs",
             "all_of": ["Step::Property", "set_prop_path"]},
            {"name": "tween_finish_all",
             "any_of": ["FinishAll", "finish_all"]},
            {"name": "audio_playback",
             "any_of": ["AudioServer", "AudioStreamPlayer"],
             "file_prefix_any": ["audio"]},
        ],
        "callees": [
            {"name": "Action.HideArt",
             "route": "synthetic probe route",
             "runtime_all": ["remove_node"],
             "agree_note": "remove_node exists.",
             "unproven_note": "no remove_node."},
            {"name": "Action.CameraZoom",
             "route": "synthetic probe route",
             "runtime_all": ["tween_property_steps"],
             "scene_min": {"camera2d_nodes": 1},
             "agree_note": "tween property steps + camera.",
             "unproven_note": "missing tween steps or camera."},
            {"name": "PlayMusic",
             "route": "synthetic probe route",
             "runtime_all": ["audio_playback"],
             "facts_include": ["hits"],
             "agree_note": "audio surface exists.",
             "unproven_note": "no audio surface.",
             "unproven_hits_suffix":
                 " ({hits} sidecar events carry it as data.)"},
        ],
        "expected_real": {
            "Action.HideArt": "AGREE",
            "Action.CameraZoom": "AGREE",
            "PlayMusic": "UNPROVEN",
        },
        "audio_probe_plant": {
            "filename": "audio.rs",
            "body": "pub struct AudioStreamPlayer;\n"},
        "sentinel_scene": {
            "relpath": "Assets/Event/SENTINEL.tscn",
            "body": "[gd_scene format=3]\n\n"
                    "[node name=\"Root\" type=\"Node2D\"]\n\n"
                    "[sub_resource type=\"Animation\" id=\"a\"]\n"
                    "tracks/0/path = NodePath(\"Art:visible\")\n"},
    }
    with open(os.path.join(ROOT, "synth.callee.json"), "w",
              encoding="utf-8") as handle:
        json.dump(callee_config, handle, indent=1)
    print(f"synthetic subject built under {ROOT}")


if __name__ == "__main__":
    main()
