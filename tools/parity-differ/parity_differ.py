# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Parity differ for Godot dialogue-corpus rebuilds (fleet-general).

Compares a clean-room rebuild of a Godot dialogue_manager title
against spec-derived expectations, on two legs:

- corpus leg: the rebuild binary's own census route (route A)
  against this tool's independent census route (route B) over the
  compiled .tres resources -- per resource: presence, raw_text,
  line count, title list, and every line-class count;
- walk leg: for each walk fixture in a fixtures directory, the
  rebuild binary's dialogue-slice run against the fixture's
  spec-derived expectations -- end state field-for-field, trace
  facts (first line, choice points, required lines, summary
  counts, recorded callees), and the save round-trip verdict.

Title specifics live in fixture files, never in this differ.
Every divergence is itemised with a cause class
(missing-surface / defect-of-original / rebuild-error /
sentinel-planted). Exit status is 0 only at full agreement.

Modes:
  run      --imported DIR --binary PATH --state-file PATH
           --fixtures DIR --out REPORT.json [--route-a FILE]
           [--subject-config FILE]
  sentinel --imported DIR --binary PATH --state-file PATH
           --fixtures DIR --outdir DIR [--subject-config FILE]
  callee   --pck DIR --crate-src DIR --sidecars DIR
           --callee-config FILE --out REPORT.json
  callee-sentinel --pck DIR --crate-src DIR --sidecars DIR
           --callee-config FILE --outdir DIR

(--mia-states is accepted as a legacy alias for --state-file.)

Fleet promotion (parity-differ/2): everything title- or
subject-specific is configuration, never code. A subject config
(JSON) names the subject binary's command templates and the
seed start schema:

  {"census_argv": ["{binary}", "census-dialogue", "{imported}",
                   "{out}"],
   "slice_argv": ["{binary}", "dialogue-slice", "{imported}",
                  "{state}", "{inputs}", "{resource}", "{title}"],
   "seed_schema": {"ints": [...], "strings": [...],
                   "string_lists": [...], "objects": [...]}}

With no --subject-config, the defaults are the contract of
record of the first subject (the Modification App rebuild):
the argv templates above and its runner's start schema. A
callee config (JSON) names the callee set, the evidence
gatherers (scene-fact patterns, runtime-source probes), the
per-callee verdict rules, and the sentinel's expected-real
map; the callee modes refuse to run without one, because the
callee set is a title fact.

Part 2 additions: the walk leg also compares the run's
SURFACE-STATE facts against fixture expectations (subset
semantics: every fixture-named leaf must match; unnamed leaves
are not judged), a fixture may declare known divergences (field,
cause class, note) which are re-classed but still count as
divergences, route B carries the reconciled `random` class and
the colon-less `else` rule, and the callee modes judge the
recorded presentation callees against the scene runtime's
behaviour from executed evidence routes.

Part 3 additions: a walk fixture may carry a `seed` block —
the runner `start` overrides the walk begins from, a
source-cited `basis`, and `requires` predicates the seed
itself must satisfy (the shipped game's gating conditions for
the walked entry, made machine-checkable). Every seeded
fixture is validated before any walk runs: start keys within
the runner's start schema of record, value types, any
`start` object in the fixture's inputs equal to the seed's,
and every predicate satisfied. A seed that fails validation
is a FIXTURE ERROR: the walk is not run, no divergence is
produced for it, and the run fails. The sentinel mode gains a
seed-integrity behaviour proving exactly that. A walk whose
run the rebuild refuses or fails mid-run is likewise
itemised, as a run.completion divergence, instead of crashing
the parity run.
"""

import copy
import glob
import json
import os
import re
import subprocess
import sys
import tempfile

MAX_RESOURCE_FILES = 4096
MAX_TRES_BYTES = 64 * 1024 * 1024
MAX_TRACE_EVENTS = 1_000_000
SUBPROCESS_TIMEOUT_S = 300

CLASSES = (
    "blank", "comment", "continuation", "data_block", "dialogue",
    "elif", "else", "goto", "if", "import", "match", "mutation_do",
    "mutation_set", "random", "response", "snippet", "tag_only",
    "title", "when", "while",
)

DIALOGUE_RE = re.compile(
    r"^(?:\[#[^\]]*\]\s*)*([A-Za-z_][\w .\-\']*|\"[^\"]*\"):\s"
)


class ParityError(Exception):
    """A precise failure of the differ itself (bad input, bad run)."""


# ------------------------------------------------------------------
# Subject configuration. The defaults are the contract of record
# of the first subject (the Modification App rebuild): its
# binary's census-dialogue / dialogue-slice argv shapes and its
# runner's start-override schema. A later subject overrides any
# of it with a --subject-config JSON file; nothing title-shaped
# is compiled into the differ.
# ------------------------------------------------------------------

DEFAULT_SUBJECT_CONFIG = {
    "census_argv": ["{binary}", "census-dialogue", "{imported}",
                    "{out}"],
    "slice_argv": ["{binary}", "dialogue-slice", "{imported}",
                   "{state}", "{inputs}", "{resource}", "{title}"],
    "seed_schema": {
        "ints": ["points", "pronoun", "current_room",
                 "current_time", "current_day"],
        "strings": ["current_tf"],
        "string_lists": ["seen_events"],
        "objects": ["specials"],
    },
}


def load_subject(binary, config_path):
    """Resolve the subject config; return the subject dict."""
    config = copy.deepcopy(DEFAULT_SUBJECT_CONFIG)
    if config_path is not None:
        with open(config_path, encoding="utf-8") as handle:
            override = json.load(handle)
        for key in ("census_argv", "slice_argv", "seed_schema"):
            if key in override:
                config[key] = override[key]
    config["binary"] = binary
    return config


def seed_schema_keys(schema):
    """All start keys a schema admits, across its type classes."""
    keys = []
    for kind in ("ints", "strings", "string_lists", "objects"):
        keys.extend(schema.get(kind, []))
    return keys


# ------------------------------------------------------------------
# Route B: independent census of the compiled dialogue resources.
# Implemented from the dialogue_manager source-format spec; the
# rebuild binary's parser is route A.
# ------------------------------------------------------------------

def extract_raw_text(tres_text):
    """Return the unescaped raw_text of a compiled dialogue .tres."""
    marker = 'raw_text = "'
    start = tres_text.find(marker)
    if start < 0:
        return None
    i = start + len(marker)
    out = []
    while i < len(tres_text):
        ch = tres_text[i]
        if ch == "\\" and i + 1 < len(tres_text):
            nxt = tres_text[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "t":
                out.append("\t")
            elif nxt == '"':
                out.append('"')
            elif nxt == "\\":
                out.append("\\")
            elif nxt == "r":
                out.append("\r")
            else:
                out.append("\\" + nxt)
            i += 2
        elif ch == '"':
            return "".join(out)
        else:
            out.append(ch)
            i += 1
    raise ParityError("unterminated raw_text string in .tres")


def strip_tags(line):
    return re.sub(r"\[#[^\]]*\]", "", line).strip()


def classify_lines(text):
    """Classify every source line; return (counts, titles)."""
    counts = {}
    titles = []
    block_indent = None
    brace_depth = 0
    all_lines = text.split("\n")

    def bump(cls):
        counts[cls] = counts.get(cls, 0) + 1

    for idx, raw_line in enumerate(all_lines):
        line = raw_line.rstrip("\r")
        s = line.strip()
        indent = len(line) - len(line.lstrip())
        if brace_depth > 0:
            brace_depth += s.count("{") - s.count("}")
            bump("data_block")
            continue
        if s == "":
            bump("blank")
        elif s.startswith("import "):
            bump("import")
        elif s.startswith("~ ") or s == "~":
            bump("title")
            titles.append(s[1:].strip())
            block_indent = None
        elif s.startswith("#"):
            bump("comment")
        elif s.startswith("=><"):
            bump("snippet")
        elif s.startswith("=>"):
            bump("goto")
        elif s.startswith("- ") or s == "-":
            bump("response")
        elif s.startswith("do "):
            bump("mutation_do")
        elif s.startswith("set "):
            bump("mutation_set")
        elif s.startswith("if ") or s.startswith("if("):
            bump("if")
        elif s.startswith("elif "):
            bump("elif")
        elif s == "else" or (s.rstrip(":") == "else"
                             and s.endswith(":")):
            bump("else")
        elif s.startswith("match "):
            bump("match")
        elif s.startswith("when "):
            bump("when")
        elif s.startswith("while "):
            bump("while")
        elif (
            s == "{"
            and idx + 1 < len(all_lines)
            and all_lines[idx + 1].strip().startswith('"')
        ):
            # A bare-brace line opens a data block only when the next
            # line is a quoted key; a lone "{" in dialogue text does
            # not open one.
            bump("data_block")
            brace_depth = 1
        elif s.startswith("[#") and strip_tags(s) == "":
            bump("tag_only")
        elif s.startswith("%"):
            bump("random")
        elif block_indent is not None and indent > block_indent:
            bump("continuation")
        else:
            bump("dialogue")
            if block_indent is None:
                block_indent = indent
    return counts, titles


def census_route_b(imported_dir):
    """Census every dialogue .tres under imported_dir (route B)."""
    pattern = os.path.join(imported_dir, "*.dialogue-*.tres")
    files = sorted(glob.glob(pattern))
    if not files:
        raise ParityError(f"no dialogue .tres resources under {imported_dir}")
    if len(files) > MAX_RESOURCE_FILES:
        raise ParityError(f"resource count {len(files)} over bound")
    resources = []
    totals = {}
    for path in files:
        if os.path.getsize(path) > MAX_TRES_BYTES:
            raise ParityError(f"resource over size bound: {path}")
        stem = os.path.basename(path).split(".dialogue-")[0]
        with open(path, encoding="utf-8") as handle:
            raw = extract_raw_text(handle.read())
        if raw is None:
            resources.append({"stem": stem, "raw_text": False})
            continue
        counts, titles = classify_lines(raw)
        for key, value in counts.items():
            totals[key] = totals.get(key, 0) + value
        resources.append({
            "stem": stem,
            "raw_text": True,
            "lines": sum(counts.values()),
            "titles": titles,
            "counts": counts,
        })
    return {
        "resource_count": len(files),
        "with_raw_text": sum(1 for r in resources if r.get("raw_text")),
        "totals": totals,
        "resources": resources,
    }


# ------------------------------------------------------------------
# The rebuild binary's routes (route A census + dialogue-slice).
# ------------------------------------------------------------------

def run_binary(argv, timeout_s=SUBPROCESS_TIMEOUT_S):
    proc = subprocess.run(
        argv, capture_output=True, text=True, timeout=timeout_s
    )
    if proc.returncode != 0:
        raise ParityError(
            f"binary run failed rc={proc.returncode}: {' '.join(argv)}\n"
            f"stderr: {proc.stderr[:500]}"
        )
    return proc.stdout


def _render_argv(template, values):
    return [part.format(**values) for part in template]


def census_route_a(subject, imported_dir, work_dir):
    out_path = os.path.join(work_dir, "route-a-census.json")
    run_binary(_render_argv(subject["census_argv"], {
        "binary": subject["binary"], "imported": imported_dir,
        "out": out_path}))
    with open(out_path, encoding="utf-8") as handle:
        return json.load(handle)


def run_walk(subject, imported_dir, state_file, inputs, resource,
             title, work_dir):
    """Run one dialogue-slice walk; return its parsed output."""
    inputs_path = os.path.join(work_dir, "walk-inputs.json")
    with open(inputs_path, "w", encoding="utf-8") as handle:
        json.dump(inputs, handle)
    stdout = run_binary(_render_argv(subject["slice_argv"], {
        "binary": subject["binary"], "imported": imported_dir,
        "state": state_file, "inputs": inputs_path,
        "resource": resource, "title": title}))
    trace = []
    summary = None
    end_state = None
    surface_state = None
    roundtrip = None
    for line in stdout.splitlines():
        if line.startswith("SLICE-SUMMARY "):
            summary = json.loads(line[len("SLICE-SUMMARY "):])
        elif line.startswith("END-STATE "):
            end_state = json.loads(line[len("END-STATE "):])
        elif line.startswith("SURFACE-STATE "):
            surface_state = json.loads(line[len("SURFACE-STATE "):])
        elif line.startswith("SAVE-ROUNDTRIP "):
            roundtrip = line[len("SAVE-ROUNDTRIP "):].strip()
        elif line.startswith("{"):
            trace.append(json.loads(line))
            if len(trace) > MAX_TRACE_EVENTS:
                raise ParityError("trace over event bound")
    if summary is None or end_state is None or roundtrip is None:
        raise ParityError("slice output missing summary/end-state/roundtrip")
    return {
        "trace": trace,
        "summary": summary,
        "end_state": end_state,
        "surface_state": surface_state,
        "roundtrip": roundtrip,
    }


# ------------------------------------------------------------------
# Diffing.
# ------------------------------------------------------------------

def divergence(leg, subject, field, expected, actual, cause_class):
    return {
        "leg": leg,
        "subject": subject,
        "field": field,
        "expected": expected,
        "actual": actual,
        "cause_class": cause_class,
    }


def diff_corpus(route_a, route_b, cause_class):
    """Per-resource diff of the two census routes."""
    divergences = []
    by_stem_a = {r["stem"]: r for r in route_a["resources"]}
    by_stem_b = {r["stem"]: r for r in route_b["resources"]}
    agreeing = 0
    for stem in sorted(set(by_stem_a) | set(by_stem_b)):
        before = len(divergences)
        res_a = by_stem_a.get(stem)
        res_b = by_stem_b.get(stem)
        if res_a is None or res_b is None:
            divergences.append(divergence(
                "corpus", stem, "presence",
                "present" if res_b else "absent",
                "present" if res_a else "absent", cause_class))
            continue
        if bool(res_a.get("raw_text")) != bool(res_b.get("raw_text")):
            divergences.append(divergence(
                "corpus", stem, "raw_text",
                res_b.get("raw_text"), res_a.get("raw_text"),
                cause_class))
            continue
        if not res_b.get("raw_text"):
            agreeing += 1
            continue
        if res_a["lines"] != res_b["lines"]:
            divergences.append(divergence(
                "corpus", stem, "lines",
                res_b["lines"], res_a["lines"], cause_class))
        if res_a.get("titles", []) != res_b.get("titles", []):
            divergences.append(divergence(
                "corpus", stem, "titles",
                res_b.get("titles", []), res_a.get("titles", []),
                cause_class))
        for cls in CLASSES:
            val_a = res_a.get("counts", {}).get(cls, 0)
            val_b = res_b.get("counts", {}).get(cls, 0)
            if val_a != val_b:
                divergences.append(divergence(
                    "corpus", stem, f"counts.{cls}",
                    val_b, val_a, cause_class))
        if len(divergences) == before:
            agreeing += 1
    for cls in CLASSES:
        tot_a = route_a.get("totals", {}).get(cls, 0)
        tot_b = route_b.get("totals", {}).get(cls, 0)
        if tot_a != tot_b:
            divergences.append(divergence(
                "corpus", "<totals>", f"totals.{cls}",
                tot_b, tot_a, cause_class))
    return agreeing, divergences


def flatten(value, prefix=""):
    """Flatten nested dicts to {dotted.path: leaf}; lists are leaves."""
    out = {}
    if isinstance(value, dict):
        for key in sorted(value):
            path = f"{prefix}.{key}" if prefix else key
            out.update(flatten(value[key], path))
    else:
        out[prefix] = value
    return out


def diff_walk(fixture, outcome, cause_class):
    """Diff one walk outcome against its fixture expectations."""
    expect = fixture["expect"]
    name = fixture["fixture"]
    divergences = []

    flat_expected = flatten(expect["end_state"])
    flat_actual = flatten(outcome["end_state"])
    fields_agreeing = 0
    for path in sorted(set(flat_expected) | set(flat_actual)):
        if path not in flat_expected:
            divergences.append(divergence(
                "walk", name, f"end_state.{path}",
                "<absent>", flat_actual[path], cause_class))
        elif path not in flat_actual:
            divergences.append(divergence(
                "walk", name, f"end_state.{path}",
                flat_expected[path], "<absent>", cause_class))
        elif flat_expected[path] != flat_actual[path]:
            divergences.append(divergence(
                "walk", name, f"end_state.{path}",
                flat_expected[path], flat_actual[path], cause_class))
        else:
            fields_agreeing += 1

    summary = outcome["summary"]
    if summary["reached_end"] != expect["reached_end"]:
        divergences.append(divergence(
            "walk", name, "summary.reached_end",
            expect["reached_end"], summary["reached_end"], cause_class))
    for key in ("lines_emitted", "mutations_applied",
                "actions_implemented"):
        if key in expect.get("summary", {}):
            if summary[key] != expect["summary"][key]:
                divergences.append(divergence(
                    "walk", name, f"summary.{key}",
                    expect["summary"][key], summary[key], cause_class))
    if "recorded_callees" in expect:
        if sorted(summary["recorded_callees"]) != sorted(
                expect["recorded_callees"]):
            divergences.append(divergence(
                "walk", name, "summary.recorded_callees",
                sorted(expect["recorded_callees"]),
                sorted(summary["recorded_callees"]), cause_class))
    if outcome["roundtrip"] != expect["save_roundtrip"]:
        divergences.append(divergence(
            "walk", name, "save_roundtrip",
            expect["save_roundtrip"], outcome["roundtrip"],
            cause_class))

    # Surface state: subset semantics — every leaf the fixture
    # names must match the run's SURFACE-STATE fact of that leaf;
    # leaves the fixture does not name are not judged here (the
    # spec of record names the surface facts it derives).
    surface_total = 0
    surface_agreeing = 0
    if "surface_state" in expect:
        flat_surface_expected = flatten(expect["surface_state"])
        actual_surface = outcome.get("surface_state")
        flat_surface_actual = (
            flatten(actual_surface) if actual_surface is not None
            else {})
        surface_total = len(flat_surface_expected)
        for path in sorted(flat_surface_expected):
            if flat_surface_actual.get(path) == \
                    flat_surface_expected[path]:
                surface_agreeing += 1
            else:
                divergences.append(divergence(
                    "walk", name, f"surface_state.{path}",
                    flat_surface_expected[path],
                    flat_surface_actual.get(path, "<absent>"),
                    cause_class))

    trace = outcome["trace"]
    if "trace_event_total" in expect:
        if len(trace) != expect["trace_event_total"]:
            divergences.append(divergence(
                "walk", name, "trace.event_total",
                expect["trace_event_total"], len(trace), cause_class))
    kinds = {}
    for event in trace:
        kinds[event.get("kind")] = kinds.get(event.get("kind"), 0) + 1
    for kind, count in expect.get("trace_kind_counts", {}).items():
        if kinds.get(kind, 0) != count:
            divergences.append(divergence(
                "walk", name, f"trace.kind.{kind}",
                count, kinds.get(kind, 0), cause_class))
    line_events = [e for e in trace if e.get("kind") == "line"]
    if "first_line" in expect:
        first = line_events[0] if line_events else {}
        for key in ("character", "text"):
            if first.get(key) != expect["first_line"][key]:
                divergences.append(divergence(
                    "walk", name, f"trace.first_line.{key}",
                    expect["first_line"][key], first.get(key),
                    cause_class))
    texts = [e.get("text") for e in line_events]
    for required in expect.get("required_lines", []):
        if required not in texts:
            divergences.append(divergence(
                "walk", name, "trace.required_line",
                required, "<absent>", cause_class))
    choice_sets = [
        e.get("options") for e in trace if e.get("kind") == "choices"
    ]
    for options in expect.get("choices_options", []):
        if options not in choice_sets:
            divergences.append(divergence(
                "walk", name, "trace.choices_options",
                options, choice_sets, cause_class))
    # Known divergences: a fixture may declare, from the spec of
    # record, a divergence it expects (field + cause class +
    # note). A matching divergence is re-classed and flagged
    # known; it still counts as a divergence — the walk does not
    # agree — but its cause is the declared one, not the run
    # default.
    known = {entry["field"]: entry
             for entry in fixture.get("known_divergences", [])}
    for div in divergences:
        entry = known.get(div["field"])
        if entry is not None:
            div["cause_class"] = entry["cause_class"]
            div["known"] = True
            div["note"] = entry["note"]
    return {
        "fixture": name,
        "agree": not divergences,
        "end_state_fields_total": len(flat_expected),
        "end_state_fields_agreeing": fields_agreeing,
        "surface_fields_total": surface_total,
        "surface_fields_agreeing": surface_agreeing,
        "divergences": divergences,
    }


# ------------------------------------------------------------------
# Runs.
# ------------------------------------------------------------------

def load_fixtures(fixtures_dir):
    fixtures = []
    for path in sorted(glob.glob(os.path.join(fixtures_dir, "*.walk.json"))):
        with open(path, encoding="utf-8") as handle:
            fixtures.append(json.load(handle))
    return fixtures


# ------------------------------------------------------------------
# Seed validation (part 3). A seed is a fixture, not a walk
# input: it declares the state a walk begins from, derived from
# the shipped game's own gating conditions for the walked
# entry. The differ validates the declaration mechanically
# before running anything; a seed that fails is a FIXTURE
# ERROR, never a walk divergence.
#
# The start schema is the subject's own override surface,
# declared in the subject config's `seed_schema`: each start
# key belongs to exactly one type class (ints, strings,
# string_lists, objects), and the predicate operators a seed
# may use follow from the field's class — `equals` on scalar
# (int/string) fields, `contains`/`excludes` on string-list
# fields, `has`/`lacks` on object fields.
# ------------------------------------------------------------------

MAX_SEED_PREDICATES = 64
MAX_ERROR_HEAD_CHARS = 240


def _seed_error(fixture_name, detail, predicate=None):
    return {
        "fixture": fixture_name,
        "field": "seed",
        "predicate": predicate,
        "detail": detail,
    }


def _check_seed_predicate(fixture_name, start, predicate, schema):
    """Check one seed predicate; return an error dict or None."""
    if not isinstance(predicate, dict) or "field" not in predicate:
        return _seed_error(
            fixture_name, f"malformed seed predicate: {predicate!r}",
            predicate)
    field = predicate["field"]
    operators = [key for key in predicate if key != "field"]
    if len(operators) != 1:
        return _seed_error(
            fixture_name,
            f"seed predicate must carry exactly one operator: "
            f"{predicate!r}", predicate)
    operator = operators[0]
    wanted = predicate[operator]
    scalars = schema.get("ints", []) + schema.get("strings", [])
    if operator == "equals" and field in scalars:
        if start.get(field) != wanted:
            return _seed_error(
                fixture_name,
                f"seed requires {field} == {wanted!r}, "
                f"seed has {start.get(field)!r}", predicate)
        return None
    if field in schema.get("string_lists", []) \
            and operator in ("contains", "excludes"):
        events = start.get(field, [])
        if operator == "contains" and wanted not in events:
            return _seed_error(
                fixture_name,
                f"seed requires {field} to contain {wanted!r}",
                predicate)
        if operator == "excludes" and wanted in events:
            return _seed_error(
                fixture_name,
                f"seed requires {field} to exclude {wanted!r}",
                predicate)
        return None
    if field in schema.get("objects", []) \
            and operator in ("has", "lacks"):
        members = start.get(field, {})
        if operator == "has" and wanted not in members:
            return _seed_error(
                fixture_name,
                f"seed requires {field} to have {wanted!r}",
                predicate)
        if operator == "lacks" and wanted in members:
            return _seed_error(
                fixture_name,
                f"seed requires {field} to lack {wanted!r}",
                predicate)
        return None
    return _seed_error(
        fixture_name, f"unknown seed predicate: {predicate!r}",
        predicate)


def validate_seed(fixture, schema):
    """Validate one fixture's seed block; return an error or None.

    Unseeded fixtures (no `seed` key) validate trivially. A
    seeded fixture must declare: `start` (the runner overrides,
    keys within the subject config's seed schema, values of the
    schema's types), `basis` (the non-empty source citation the
    seed derives from), and `requires` (a bounded list of
    predicates, each checked against the seed itself). Where
    the fixture's walk inputs also carry a `start` object it
    must equal the seed's — the seed block is the checked
    declaration, never a second source.
    """
    if "seed" not in fixture:
        return None
    name = fixture["fixture"]
    seed = fixture["seed"]
    if not isinstance(seed, dict):
        return _seed_error(name, "seed block is not an object")
    start = seed.get("start")
    if not isinstance(start, dict):
        return _seed_error(name, "seed.start is missing or not an object")
    if not isinstance(seed.get("basis"), str) or not seed["basis"]:
        return _seed_error(name, "seed.basis is missing or empty")
    admitted = seed_schema_keys(schema)
    for key, value in start.items():
        if key not in admitted:
            return _seed_error(
                name, f"seed.start key {key!r} is outside the "
                f"subject's start schema")
        if key in schema.get("string_lists", []):
            if not isinstance(value, list) or not all(
                    isinstance(item, str) for item in value):
                return _seed_error(
                    name, f"seed.start.{key} must be a list "
                    "of strings")
        elif key in schema.get("objects", []):
            if not isinstance(value, dict):
                return _seed_error(
                    name, f"seed.start.{key} must be an object")
        elif key in schema.get("strings", []):
            if not isinstance(value, str):
                return _seed_error(
                    name, f"seed.start.{key} must be a string")
        elif not isinstance(value, int) or isinstance(value, bool):
            return _seed_error(
                name, f"seed.start.{key} must be an integer")
    inputs_start = fixture.get("inputs", {}).get("start")
    if inputs_start is not None and inputs_start != start:
        return _seed_error(
            name, "inputs.start disagrees with seed.start; the "
            "seed block is the checked declaration")
    requires = seed.get("requires", [])
    if not isinstance(requires, list) or \
            len(requires) > MAX_SEED_PREDICATES:
        return _seed_error(
            name, "seed.requires is not a bounded list")
    for predicate in requires:
        error = _check_seed_predicate(name, start, predicate, schema)
        if error is not None:
            return error
    return None


def _error_head(exc):
    """A bounded one-line head of a ParityError for a report."""
    text = str(exc)
    if "stderr: " in text:
        text = text.split("stderr: ", 1)[1]
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    head = lines[0] if lines else "unknown failure"
    return head[:MAX_ERROR_HEAD_CHARS]


def effective_inputs(fixture):
    """The walk inputs a fixture runs with.

    A seeded fixture's seed.start is authoritative: it becomes
    the inputs' `start` object (validate_seed has already
    proven any inputs.start present equals it).
    """
    inputs = copy.deepcopy(fixture["inputs"])
    if "seed" in fixture:
        inputs["start"] = copy.deepcopy(fixture["seed"]["start"])
    return inputs


def run_parity(imported_dir, subject, state_file, fixtures_dir,
               route_a_override, cause_class):
    """Execute a full parity run; return (report, exit_code)."""
    route_b = census_route_b(imported_dir)
    with tempfile.TemporaryDirectory(prefix="parity-differ-") as work:
        if route_a_override is not None:
            with open(route_a_override, encoding="utf-8") as handle:
                route_a = json.load(handle)
        else:
            route_a = census_route_a(subject, imported_dir, work)
        agreeing, corpus_divergences = diff_corpus(
            route_a, route_b, cause_class)
        walks = []
        fixture_errors = []
        for fixture in load_fixtures(fixtures_dir):
            # Seed validation precedes every walk: a fixture
            # whose seed fails validation is not run and
            # produces no divergence — it is a defect in the
            # test, recorded as a fixture error, and the run
            # fails on it.
            error = validate_seed(fixture, subject["seed_schema"])
            if error is not None:
                fixture_errors.append(error)
                walks.append({
                    "fixture": fixture["fixture"],
                    "agree": False,
                    "fixture_error": error,
                    "end_state_fields_total": 0,
                    "end_state_fields_agreeing": 0,
                    "surface_fields_total": 0,
                    "surface_fields_agreeing": 0,
                    "divergences": [],
                })
                continue
            try:
                outcome = run_walk(
                    subject, imported_dir, state_file,
                    effective_inputs(fixture),
                    fixture["resource"], fixture["title"], work)
            except ParityError as exc:
                # A walk the rebuild refuses or fails mid-run is
                # a divergence of the run itself (field
                # run.completion), itemised like any other —
                # never a crash of the whole parity run. A
                # fixture may declare it known, from source,
                # exactly like a field divergence.
                failure = divergence(
                    "walk", fixture["fixture"], "run.completion",
                    "completes",
                    f"run failed: {_error_head(exc)}",
                    cause_class)
                for entry in fixture.get("known_divergences", []):
                    if entry["field"] == failure["field"]:
                        failure["cause_class"] = entry["cause_class"]
                        failure["known"] = True
                        failure["note"] = entry["note"]
                walks.append({
                    "fixture": fixture["fixture"],
                    "agree": False,
                    "end_state_fields_total": 0,
                    "end_state_fields_agreeing": 0,
                    "surface_fields_total": 0,
                    "surface_fields_agreeing": 0,
                    "divergences": [failure],
                })
                continue
            walks.append(diff_walk(fixture, outcome, cause_class))
    all_divergences = list(corpus_divergences)
    for walk in walks:
        all_divergences.extend(walk["divergences"])
    report = {
        "harness": "parity-differ/2",
        "corpus": {
            "resources_total": route_b["resource_count"],
            "resources_agreeing": agreeing,
            "lines_total": sum(
                r.get("lines", 0) for r in route_b["resources"]),
            "class_totals_agree": not any(
                d["subject"] == "<totals>" for d in corpus_divergences),
            "divergences": corpus_divergences,
        },
        "walks": walks,
        "fixture_errors": fixture_errors,
        "divergence_total": len(all_divergences),
        "verdict": "AGREE" if not all_divergences
        and not fixture_errors else "DIVERGE",
    }
    return report, 0 if not all_divergences and not fixture_errors \
        else 1


def print_summary(report, out):
    corpus = report["corpus"]
    out.write(
        f"corpus: {corpus['resources_agreeing']}/"
        f"{corpus['resources_total']} resources agree; "
        f"{corpus['lines_total']} lines; class totals agree: "
        f"{corpus['class_totals_agree']}\n")
    for walk in report["walks"]:
        out.write(
            f"walk {walk['fixture']}: agree={walk['agree']}; "
            f"end-state fields "
            f"{walk['end_state_fields_agreeing']}/"
            f"{walk['end_state_fields_total']}; "
            f"surface fields "
            f"{walk.get('surface_fields_agreeing', 0)}/"
            f"{walk.get('surface_fields_total', 0)}\n")
    for div in _all_divergences(report):
        out.write(
            f"DIVERGENCE [{div['leg']}] {div['subject']} "
            f"{div['field']}: expected={div['expected']!r} "
            f"actual={div['actual']!r} "
            f"cause={div['cause_class']}\n")
    for error in report.get("fixture_errors", []):
        out.write(
            f"FIXTURE-ERROR {error['fixture']}: "
            f"{error['detail']}\n")
    out.write(f"verdict: {report['verdict']} "
              f"({report['divergence_total']} divergences)\n")


def _all_divergences(report):
    out = list(report["corpus"]["divergences"])
    for walk in report["walks"]:
        out.extend(walk["divergences"])
    return out


def _plant_end_state_mutation(end_state):
    """Mutate the first scalar leaf of an end-state tree.

    Deterministic (sorted-key traversal); returns the flattened
    field path mutated, or None when the tree carries no scalar
    leaf. The sentinel plants its walk divergence here instead
    of at any title-named field.
    """
    flat = flatten(end_state)
    for path in sorted(flat):
        value = flat[path]
        if isinstance(value, bool):
            planted = not value
        elif isinstance(value, int):
            planted = 41 if value != 41 else 42
        elif isinstance(value, float):
            planted = value + 1.0
        elif isinstance(value, str):
            planted = "Planted divergence."
        else:
            continue
        node = end_state
        parts = path.split(".")
        for part in parts[:-1]:
            node = node[part]
        node[parts[-1]] = planted
        return path
    return None


def run_sentinel(imported_dir, subject, state_file, fixtures_dir,
                 outdir):
    """The sentinel pair + census sentinel, in one session.

    Behaviours engineered in advance:
    - pass: the real run's divergence set is exactly the set of
      fixture-declared known divergences (empty for a fully
      agreeing fixture set; rc follows);
    - diverge-walk: one end-state field and the first line of
      every fixture are altered; the differ must catch and
      itemise both fields (rc 1);
    - diverge-census: one class count in a route-A census copy is
      altered; the differ must itemise exactly that field (rc 1);
    - seed-integrity: one seeded fixture's seed is corrupted so
      a declared `requires` predicate fails, the corruption
      applied identically to the seed and to the walk inputs'
      start object (so only seed validation can catch it); the
      differ must report a fixture error naming the predicate,
      produce no walk divergence for the fixture, and fail the
      run (rc 1). A fixture set with no seedable predicate
      leaves this behaviour unproven and the sentinel fails.
    Returns 0 only if all four behaviours occur as engineered.
    """
    os.makedirs(outdir, exist_ok=True)
    results = {}

    report, rc = run_parity(imported_dir, subject, state_file,
                            fixtures_dir, None, "rebuild-error")
    _write_report(report, os.path.join(outdir, "sentinel-pass.json"))
    # Part-2 amendment: a fixture set may declare known
    # divergences; "pass" then means the run's divergence set is
    # EXACTLY the declared set, every one flagged known. With no
    # declarations this reduces to part 1's rc==0, zero
    # divergences.
    declared = {
        (fixture["fixture"], entry["field"])
        for fixture in load_fixtures(fixtures_dir)
        for entry in fixture.get("known_divergences", [])
    }
    actual_divs = _all_divergences(report)
    results["pass"] = (
        {(d["subject"], d["field"]) for d in actual_divs}
        == declared
        and all(d.get("known") for d in actual_divs)
        and not report.get("fixture_errors")
        and rc == (1 if declared else 0))

    with tempfile.TemporaryDirectory(prefix="parity-sentinel-") as tmp:
        mutated_dir = os.path.join(tmp, "fixtures")
        os.makedirs(mutated_dir)
        planted_fields = set()
        for fixture in load_fixtures(fixtures_dir):
            mutated = json.loads(json.dumps(fixture))
            planted = _plant_end_state_mutation(
                mutated["expect"]["end_state"])
            if planted is not None:
                planted_fields.add(f"end_state.{planted}")
            mutated["expect"]["first_line"]["text"] = (
                "Planted divergence.")
            path = os.path.join(
                mutated_dir, f"{fixture['fixture']}.walk.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(mutated, handle)
        report, rc = run_parity(imported_dir, subject, state_file,
                                mutated_dir, None, "sentinel-planted")
        _write_report(report,
                      os.path.join(outdir, "sentinel-diverge-walk.json"))
        fields = {d["field"] for d in _all_divergences(report)}
        results["diverge-walk"] = (
            rc == 1
            and planted_fields
            and planted_fields <= fields
            and "trace.first_line.text" in fields)

        census_path = os.path.join(tmp, "route-a.json")
        run_binary(_render_argv(subject["census_argv"], {
            "binary": subject["binary"], "imported": imported_dir,
            "out": census_path}))
        with open(census_path, encoding="utf-8") as handle:
            tampered = json.load(handle)
        target = tampered["resources"][0]
        target["counts"]["dialogue"] = (
            target["counts"].get("dialogue", 0) + 1)
        with open(census_path, "w", encoding="utf-8") as handle:
            json.dump(tampered, handle)
        empty_dir = os.path.join(tmp, "no-fixtures")
        os.makedirs(empty_dir)
        report, rc = run_parity(imported_dir, subject, state_file,
                                empty_dir, census_path,
                                "sentinel-planted")
        _write_report(
            report, os.path.join(outdir, "sentinel-diverge-census.json"))
        divs = _all_divergences(report)
        results["diverge-census"] = (
            rc == 1 and len(divs) == 1
            and divs[0]["subject"] == target["stem"]
            and divs[0]["field"] == "counts.dialogue")

    # Seed integrity (part 3): corrupt one seeded fixture's seed
    # so a declared scalar `equals` predicate fails, applying
    # the same wrong value to the walk inputs' start object.
    # The inputs then agree with the corrupted seed; only the
    # seed validation — the seed checked against its own
    # declared gating predicates — can catch it.
    scalar_fields = (subject["seed_schema"].get("ints", [])
                     + subject["seed_schema"].get("strings", []))
    string_fields = set(subject["seed_schema"].get("strings", []))
    target_fixture = None
    predicate = None
    for candidate in load_fixtures(fixtures_dir):
        if "seed" not in candidate:
            continue
        for entry in candidate["seed"].get("requires", []):
            if entry.get("field") in scalar_fields \
                    and "equals" in entry:
                target_fixture = copy.deepcopy(candidate)
                predicate = entry
                break
        if target_fixture is not None:
            break
    if target_fixture is None:
        results["seed-integrity"] = False
    else:
        with tempfile.TemporaryDirectory(
                prefix="parity-seed-") as tmp:
            corrupted_dir = os.path.join(tmp, "fixtures")
            os.makedirs(corrupted_dir)
            field = predicate["field"]
            wrong = ("SeedCorrupt/NoSuchStage"
                     if field in string_fields
                     else predicate["equals"] + 1000)
            target_fixture["seed"]["start"][field] = wrong
            inputs = target_fixture.setdefault("inputs", {})
            inputs["start"] = copy.deepcopy(
                target_fixture["seed"]["start"])
            path = os.path.join(
                corrupted_dir,
                f"{target_fixture['fixture']}.walk.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(target_fixture, handle)
            report, rc = run_parity(
                imported_dir, subject, state_file, corrupted_dir,
                None, "sentinel-planted")
            _write_report(report, os.path.join(
                outdir, "sentinel-seed-integrity.json"))
            errors = report.get("fixture_errors", [])
            entries = [w for w in report["walks"]
                       if w["fixture"] == target_fixture["fixture"]]
            results["seed-integrity"] = (
                rc == 1
                and len(errors) == 1
                and errors[0]["fixture"]
                == target_fixture["fixture"]
                and errors[0]["predicate"] == predicate
                and len(entries) == 1
                and not entries[0]["divergences"])

    for name, ok in results.items():
        sys.stdout.write(f"sentinel {name}: {'PASS' if ok else 'FAIL'}\n")
    return 0 if all(results.values()) else 1


# ------------------------------------------------------------------
# Callee leg: judge the recorded presentation callees against a
# scene runtime's behaviour. Everything title-shaped — the callee
# set, the evidence patterns, the verdict rules, the notes — is
# declared in a callee config (JSON); this leg carries only the
# gathering and derivation machinery. Verdicts are DERIVED from
# evidence gathered by executed routes (scene-side census over
# the subject's scene tree, surface probes over the runtime's
# sources, and the animation sidecar event census) under the
# config's stated rules — never hardcoded. AGREE: the runtime
# surface reproduces the callee's contract at the evidence
# route's level. DIVERGE: a surface exists and the evidence
# contradicts the contract. UNPROVEN: no runtime surface exists
# to judge against (the missing surface is named).
#
# Callee config shape:
#   {"scene_facts": [{"name": ..., "kind":
#       "count_literal"|"count_regex", "pattern": ...} |
#      {"name": ..., "kind": "count_files", "segment": ...,
#       "suffix": ...}],
#    "runtime_probes": [{"name": ..., "file": <optional source
#       file name>, "all_of": [...], "any_of": [...],
#       "regex_any": [...], "file_prefix_any": [...]}],
#    "callees": [{"name": ..., "route": ...,
#       "runtime_all": [probe names], "scene_min": {fact: min},
#       "agree_note": ..., "unproven_note": ...,
#       "unproven_hits_suffix": <optional, {hits} templated>,
#       "caveat": {"missing_fact": ..., "sub_name": ...,
#                  "note_append": ...}  (optional)}],
#    "expected_real": {callee: verdict},
#    "audio_probe_plant": {"filename": ..., "body": ...},
#    "sentinel_scene": {"relpath": ..., "body": ...}}
# ------------------------------------------------------------------

MAX_SCENE_FILES = 8192


def load_callee_config(config_path):
    if config_path is None:
        raise ParityError(
            "the callee modes require --callee-config: the "
            "callee set is a title fact and is never compiled in")
    with open(config_path, encoding="utf-8") as handle:
        config = json.load(handle)
    for key in ("scene_facts", "runtime_probes", "callees"):
        if key not in config:
            raise ParityError(f"callee config missing {key}")
    return config


def _read_text_bounded(path):
    if os.path.getsize(path) > MAX_TRES_BYTES:
        raise ParityError(f"file over size bound: {path}")
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def gather_scene_facts(pck_dir, fact_specs):
    """Census the scene population for callee evidence."""
    paths = []
    for root, _dirs, files in os.walk(pck_dir):
        for name in files:
            if name.endswith((".tscn", ".tres")):
                paths.append(os.path.join(root, name))
    paths.sort()
    if len(paths) > MAX_SCENE_FILES:
        raise ParityError(f"scene file count {len(paths)} over bound")
    facts = {}
    counters = []
    for spec in fact_specs:
        if spec["kind"] in ("count_literal", "count_regex"):
            facts[spec["name"]] = 0
            counters.append(spec)
        elif spec["kind"] == "count_files":
            facts[spec["name"]] = sum(
                1 for path in paths
                if f"{os.sep}{spec['segment'].replace('/', os.sep)}"
                   f"{os.sep}" in path
                and path.endswith(spec["suffix"]))
        else:
            raise ParityError(
                f"unknown scene fact kind {spec['kind']!r}")
    for path in paths:
        text = _read_text_bounded(path)
        for spec in counters:
            if spec["kind"] == "count_literal":
                facts[spec["name"]] += text.count(spec["pattern"])
            else:
                facts[spec["name"]] += len(
                    re.findall(spec["pattern"], text))
    return facts


def gather_runtime_facts(crate_src_dir, probe_specs):
    """Probe the runtime's sources for surface facts."""
    texts = {}
    for path in sorted(glob.glob(os.path.join(crate_src_dir,
                                              "*.rs"))):
        texts[os.path.basename(path)] = _read_text_bounded(path)
    if not texts:
        raise ParityError(f"no crate sources under {crate_src_dir}")
    joined = "\n".join(texts.values())
    facts = {}
    for spec in probe_specs:
        text = joined if "file" not in spec \
            else texts.get(spec["file"], "")
        ok = True
        for needle in spec.get("all_of", []):
            ok = ok and needle in text
        if "any_of" in spec:
            ok = ok and any(
                needle in text for needle in spec["any_of"])
        if "regex_any" in spec:
            ok = ok and any(
                re.search(pattern, text) is not None
                for pattern in spec["regex_any"])
        if "file_prefix_any" in spec:
            ok = ok or any(
                name.startswith(prefix)
                for name in texts
                for prefix in spec["file_prefix_any"])
        facts[spec["name"]] = bool(ok)
    return facts


def gather_sidecar_facts(sidecars_dir, callee_names):
    """Census the frozen clips' sidecar events for callee names."""
    files = sorted(glob.glob(os.path.join(sidecars_dir, "*.json")))
    if len(files) > MAX_SCENE_FILES:
        raise ParityError("sidecar count over bound")
    events = 0
    hits = {name: 0 for name in callee_names}

    def walk(node):
        nonlocal events
        if isinstance(node, dict):
            if isinstance(node.get("events"), list):
                for event in node["events"]:
                    events += 1
                    blob = json.dumps(event)
                    for name in callee_names:
                        short = name.split(".")[-1]
                        if short in blob:
                            hits[name] += 1
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    for path in files:
        with open(path, encoding="utf-8") as handle:
            walk(json.load(handle))
    return {"sidecar_files": len(files), "events": events,
            "callee_event_hits": hits}


def _verdict(callee, verdict, route, facts_used, note,
             sub_verdicts=None):
    out = {
        "callee": callee,
        "verdict": verdict,
        "evidence_route": route,
        "facts": facts_used,
        "note": note,
    }
    if sub_verdicts:
        out["sub_verdicts"] = sub_verdicts
    return out


def derive_callee_verdicts(facts, config):
    """Apply the config's stated verdict rules to the evidence."""
    scene = facts["scene"]
    runtime = facts["runtime"]
    sidecars = facts["sidecars"]
    verdicts = []
    for rule in config["callees"]:
        name = rule["name"]
        facts_used = {}
        ok = True
        for probe in rule.get("runtime_all", []):
            facts_used[probe] = runtime.get(probe, False)
            ok = ok and facts_used[probe]
        for fact, minimum in rule.get("scene_min", {}).items():
            facts_used[fact] = scene.get(fact, 0)
            ok = ok and facts_used[fact] >= minimum
        hits = sidecars["callee_event_hits"].get(name, 0)
        for extra in rule.get("facts_include", []):
            if extra == "hits":
                facts_used["sidecar_event_hits"] = hits
            elif extra in runtime:
                facts_used[extra] = runtime[extra]
            elif extra in scene:
                facts_used[extra] = scene[extra]
        if ok:
            note = rule["agree_note"]
            sub = None
            caveat = rule.get("caveat")
            if caveat is not None:
                facts_used[caveat["missing_fact"]] = runtime.get(
                    caveat["missing_fact"], False)
                if not facts_used[caveat["missing_fact"]]:
                    sub = {caveat["sub_name"]: "UNPROVEN"}
                    note += caveat["note_append"]
            verdicts.append(_verdict(
                name, "AGREE", rule["route"], facts_used, note,
                sub))
        else:
            note = rule["unproven_note"]
            suffix = rule.get("unproven_hits_suffix")
            if suffix and hits:
                note += suffix.format(hits=hits)
            verdicts.append(_verdict(
                name, "UNPROVEN", rule["route"], facts_used, note))
    return verdicts


def run_callee(pck_dir, crate_src_dir, sidecars_dir, out_path,
               config):
    callee_names = [rule["name"] for rule in config["callees"]]
    facts = {
        "scene": gather_scene_facts(pck_dir,
                                     config["scene_facts"]),
        "runtime": gather_runtime_facts(crate_src_dir,
                                        config["runtime_probes"]),
        "sidecars": gather_sidecar_facts(sidecars_dir,
                                         callee_names),
    }
    report = {
        "harness": "parity-differ/2 callee",
        "facts": facts,
        "verdicts": derive_callee_verdicts(facts, config),
    }
    _write_report(report, out_path)
    return report


def run_callee_sentinel(pck_dir, crate_src_dir, sidecars_dir,
                        outdir, config):
    """Callee sentinels: verdicts must move with the evidence.

    - pass: the real roots derive the verdict set stated in the
      config's EXPECTED_REAL (the independently reconned state);
    - flip-audio: the config's planted audio probe file, added
      to a fixture crate tree, flips every callee whose rules
      require only the audio probe to AGREE;
    - flip-camera: the config's planted scene root (no camera
      evidence) flips every callee whose rules require camera
      evidence to UNPROVEN while the rest stay AGREE.
    Returns 0 only if all three behaviours occur as engineered.
    """
    os.makedirs(outdir, exist_ok=True)
    results = {}

    report = run_callee(pck_dir, crate_src_dir, sidecars_dir,
                        os.path.join(outdir, "callee-real.json"),
                        config)
    real = {v["callee"]: v["verdict"] for v in report["verdicts"]}
    results["pass"] = (real == config["expected_real"])

    audio_rules = [
        rule["name"] for rule in config["callees"]
        if rule.get("runtime_all") == ["audio_playback"]]
    camera_rules = [
        rule["name"] for rule in config["callees"]
        if any(fact == "camera2d_nodes"
               for fact in rule.get("scene_min", {}))]
    with tempfile.TemporaryDirectory(
            prefix="parity-callee-sentinel-") as tmp:
        fake_crate = os.path.join(tmp, "crate")
        os.makedirs(fake_crate)
        for path in glob.glob(os.path.join(crate_src_dir, "*.rs")):
            with open(path, encoding="utf-8") as handle:
                body = handle.read()
            with open(os.path.join(fake_crate,
                                   os.path.basename(path)),
                      "w", encoding="utf-8") as handle:
                handle.write(body)
        plant = config["audio_probe_plant"]
        with open(os.path.join(fake_crate, plant["filename"]),
                  "w", encoding="utf-8") as handle:
            handle.write(plant["body"])
        flipped = run_callee(
            pck_dir, fake_crate, sidecars_dir,
            os.path.join(outdir, "callee-flip-audio.json"),
            config)
        flipped_map = {v["callee"]: v["verdict"]
                       for v in flipped["verdicts"]}
        results["flip-audio"] = bool(audio_rules) and all(
            flipped_map[name] == "AGREE" for name in audio_rules)

        scene = config["sentinel_scene"]
        fake_scene = os.path.join(
            tmp, "pck",
            *scene["relpath"].split("/")[:-1])
        os.makedirs(fake_scene)
        with open(os.path.join(tmp, "pck",
                               *scene["relpath"].split("/")),
                  "w", encoding="utf-8") as handle:
            handle.write(scene["body"])
        flipped = run_callee(
            os.path.join(tmp, "pck"), crate_src_dir, sidecars_dir,
            os.path.join(outdir, "callee-flip-camera.json"),
            config)
        flipped_map = {v["callee"]: v["verdict"]
                       for v in flipped["verdicts"]}
        results["flip-camera"] = bool(camera_rules) and all(
            flipped_map[name] == "UNPROVEN" for name in camera_rules) \
            and all(
                flipped_map[rule["name"]] == "AGREE"
                for rule in config["callees"]
                if rule["name"] not in camera_rules
                and rule["name"] in config["expected_real"]
                and config["expected_real"][rule["name"]] == "AGREE")

    for name, ok in results.items():
        sys.stdout.write(
            f"callee-sentinel {name}: {'PASS' if ok else 'FAIL'}\n")
    return 0 if all(results.values()) else 1


def _write_report(report, path):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=1, sort_keys=True)


def main(argv):
    if len(argv) < 2:
        sys.stderr.write(__doc__)
        return 2
    mode = argv[1]
    opts = {}
    i = 2
    while i < len(argv):
        if not argv[i].startswith("--") or i + 1 >= len(argv):
            sys.stderr.write(f"bad argument near {argv[i]}\n")
            return 2
        opts[argv[i][2:]] = argv[i + 1]
        i += 2
    if "mia-states" in opts and "state-file" not in opts:
        opts["state-file"] = opts["mia-states"]
    try:
        if mode == "run":
            subject = load_subject(opts["binary"],
                                   opts.get("subject-config"))
            report, rc = run_parity(
                opts["imported"], subject, opts["state-file"],
                opts["fixtures"], opts.get("route-a"),
                "rebuild-error")
            _write_report(report, opts["out"])
            print_summary(report, sys.stdout)
            return rc
        if mode == "sentinel":
            subject = load_subject(opts["binary"],
                                   opts.get("subject-config"))
            return run_sentinel(
                opts["imported"], subject, opts["state-file"],
                opts["fixtures"], opts["outdir"])
        if mode == "callee":
            config = load_callee_config(opts.get("callee-config"))
            run_callee(opts["pck"], opts["crate-src"],
                       opts["sidecars"], opts["out"], config)
            return 0
        if mode == "callee-sentinel":
            config = load_callee_config(opts.get("callee-config"))
            return run_callee_sentinel(
                opts["pck"], opts["crate-src"], opts["sidecars"],
                opts["outdir"], config)
        sys.stderr.write(f"unknown mode {mode}\n")
        return 2
    except ParityError as exc:
        sys.stderr.write(f"parity-differ: {exc}\n")
        return 2
    except KeyError as exc:
        sys.stderr.write(f"parity-differ: missing option {exc}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
