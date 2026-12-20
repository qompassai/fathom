#!/usr/bin/env python3
"""Generate evals/BENCHMARK.md for the fathom tool-eval suite (fathom-evals/1.1).

Stdlib-only. Reads suite JSONs (FORMAT.md shape:
{"suite": ..., "format": "fathom-evals/1.1", "evals": [...]}) and the
runner's result JSONs, and writes the BENCHMARK.md defined by the
BENCHMARK.md convention in FORMAT.md. Never hand-write BENCHMARK.md.

Usage:
    gen_benchmark.py --suites DIR --results DIR --out FILE
                     [--fathom-version X] [--fathom-binary PATH]
                     [--runner-version X] [--references DIR] [--date YYYY-MM-DD]

Results contract (what the runner must emit; see
ADDENDUM-standards-20261219.md): one file per run named
``<date>-<fathom-version>-<suite>.json`` containing either a bare list
of per-eval records or an object with an ``evals`` (or ``results``)
list. Each per-eval record:

    {"eval_id": str, "tool": str, "verdict": str,
     "assertions": {"passed": int, "total": int},
     "duration_ms": number (optional), "tokens": int (optional)}

Verdicts follow FORMAT.md: PASS, FAIL, FAIL-CRASH, UNSTABLE, ERROR,
UNGRADED. Only records whose eval_id matches a suite eval and whose
verdict is not UNGRADED contribute to dimension scores; UNGRADED
records are counted. When several result files carry the same eval,
the newest file (by name) wins.

Scoring: per eval, the assertion fraction is assertions.passed /
assertions.total (falling back to 1.0 for PASS / 0.0 otherwise when no
assertion counts are present). An eval whose grading class is ``error``
and whose verdict is PASS contributes security = 1.0. Each signal an
eval lists contributes that fraction; a dimension's score is the mean
of its mapped signals' contributions across the evals that list the
dimension. Verdict: UNBENCHMARKED when there are no graded results;
otherwise PASS iff every non-N/A dimension >= 50% (bands: PASS >= 50,
NEUTRAL 40-50, FAIL < 40; any NEUTRAL dimension caps the verdict at
NEUTRAL, any FAIL dimension makes it FAIL).
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

DIMENSIONS = ["security", "correctness", "discoverability", "effectiveness", "efficiency"]
SIGNALS = ["security", "accuracy", "skill_execution", "goal_accuracy",
           "behavior_check", "skill_efficiency", "token_efficiency"]
DIM_TO_SIGNALS = {
    "security": ["security"],
    "correctness": ["accuracy"],
    "discoverability": ["skill_execution"],
    "effectiveness": ["goal_accuracy", "behavior_check"],
    "efficiency": ["skill_efficiency", "token_efficiency"],
}
FRESHNESS_LINE = ("Regenerate this benchmark when the server build, evaluation "
                  "dataset, evaluator, environment, or scoring policy changes.")
GRADED_VERDICTS = {"PASS", "FAIL", "FAIL-CRASH", "UNSTABLE", "ERROR"}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except Exception as exc:  # parse or IO error -> Tier 1 finding
        return None, f"{path.name}: {exc}"


def find_manifest(suites_dir: Path, references_arg):
    candidates = []
    if references_arg:
        candidates.append(Path(references_arg) / "MANIFEST.json")
    candidates += [
        suites_dir / "references" / "MANIFEST.json",
        suites_dir.parent / "references" / "MANIFEST.json",
        suites_dir / "MANIFEST.json",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def validate_eval(ev, manifest_ids):
    """Return a list of Tier 1 problems for one eval object."""
    problems = []
    eid = ev.get("id", "<missing id>")
    dims = ev.get("dimensions")
    sigs = ev.get("signals")
    refs = ev.get("references")
    if not isinstance(dims, list) or not dims:
        problems.append(f"{eid}: dimensions missing/empty")
        dims = []
    if not isinstance(sigs, list) or not sigs:
        problems.append(f"{eid}: signals missing/empty")
        sigs = []
    bad_dims = [d for d in dims if d not in DIMENSIONS]
    bad_sigs = [s for s in sigs if s not in SIGNALS]
    if bad_dims:
        problems.append(f"{eid}: unknown dimensions {bad_dims}")
    if bad_sigs:
        problems.append(f"{eid}: unknown signals {bad_sigs}")
    for dim in DIMENSIONS:
        listed = dim in dims
        mapped_present = any(s in sigs for s in DIM_TO_SIGNALS[dim])
        if listed != mapped_present:
            problems.append(
                f"{eid}: dimension {dim} listed={listed} but mapped signals "
                f"present={mapped_present} (a dimension is listed iff >=1 of "
                f"its mapped signals is listed)")
    if not isinstance(refs, list) or not refs:
        problems.append(f"{eid}: references missing/empty")
        refs = []
    tool = ev.get("tool")
    if tool and f"schema:{tool}" not in refs:
        problems.append(f"{eid}: references must cite schema:{tool}")
    if manifest_ids is not None:
        for fid in ev.get("fixtures", []) or []:
            if fid not in manifest_ids:
                problems.append(f"{eid}: fixture {fid} not in MANIFEST.json")
        for ref in refs:
            if isinstance(ref, str) and ref.startswith("fixture:"):
                if ref.split(":", 1)[1] not in manifest_ids:
                    problems.append(f"{eid}: cited {ref} not in MANIFEST.json")
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--suites", required=True, help="dir of suite JSON files")
    ap.add_argument("--results", required=True, help="dir of runner result JSON files")
    ap.add_argument("--out", required=True, help="BENCHMARK.md output path")
    ap.add_argument("--fathom-version", default=None)
    ap.add_argument("--fathom-binary", default=None,
                    help="path to the fathom binary; its sha256 is recorded")
    ap.add_argument("--runner-version", default="unknown")
    ap.add_argument("--references", default=None,
                    help="references dir holding MANIFEST.json (auto-detected otherwise)")
    ap.add_argument("--date", default=None, help="generation date override (YYYY-MM-DD)")
    args = ap.parse_args(argv)

    suites_dir = Path(args.suites)
    results_dir = Path(args.results)
    if not suites_dir.is_dir():
        print(f"error: suites dir not found: {suites_dir}", file=sys.stderr)
        return 2

    # ---- load suites -------------------------------------------------
    suite_files = sorted(suites_dir.glob("*.json"))
    suites = []          # list of (path, parsed dict)
    tier1_problems = []
    digest = hashlib.sha256()
    for path in suite_files:
        digest.update(path.name.encode())
        digest.update(path.read_bytes())
        data, err = load_json(path)
        if err:
            tier1_problems.append(err)
            continue
        suites.append((path, data))

    manifest_path = find_manifest(suites_dir, args.references)
    manifest_ids = None
    if manifest_path is not None:
        digest.update(manifest_path.name.encode())
        digest.update(manifest_path.read_bytes())
        manifest, err = load_json(manifest_path)
        if err:
            tier1_problems.append(err)
        else:
            fixtures = manifest.get("fixtures", {})
            if isinstance(fixtures, dict):
                manifest_ids = set(fixtures.keys())
            elif isinstance(fixtures, list):
                # list-form manifest (the form of record): records carry "id"
                manifest_ids = {f["id"] for f in fixtures
                                if isinstance(f, dict) and f.get("id")}
            else:
                manifest_ids = set()
    dataset_digest = digest.hexdigest()

    evals_by_id = {}
    tier2_problems = []
    for path, data in suites:
        suite_name = data.get("suite", path.stem)
        for ev in data.get("evals", []):
            eid = ev.get("id")
            if eid in evals_by_id:
                tier2_problems.append(f"duplicate eval id: {eid}")
            evals_by_id.setdefault(eid, ev)
            tier1_problems.extend(validate_eval(ev, manifest_ids))
            # NOTE: no pack==suite check. FORMAT.md defines `pack` as the
            # provider pack the TOOL belongs to, not the containing suite;
            # a suite may legitimately carry an eval over another pack's
            # tool (e.g. the games suite's session_info roster eval, whose
            # pack is core). The coherence rule that matters is the
            # tool<->pack check below: one tool, one home pack, globally.
    # tool<->pack coherence against the suites' own declarations:
    tool_pack = {}
    for path, data in suites:
        for ev in data.get("evals", []):
            tool, pack = ev.get("tool"), ev.get("pack")
            if tool and pack:
                if tool in tool_pack and tool_pack[tool] != pack:
                    tier2_problems.append(
                        f"tool {tool} declared in packs {tool_pack[tool]} and {pack}")
                tool_pack.setdefault(tool, pack)

    tier1 = "PASS" if not tier1_problems else "FAIL"
    if manifest_ids is None and any(
            (ev.get("fixtures") or []) for _, d in suites for ev in d.get("evals", [])):
        tier1 = "FAIL"
        tier1_problems.append("fixtures cited but no references/MANIFEST.json found")
    tier2 = "PASS" if not tier2_problems else "FAIL"

    # ---- load results ------------------------------------------------
    records = {}   # eval_id -> record (newest file wins; files sorted by name)
    result_files = sorted(results_dir.glob("*.json")) if results_dir.is_dir() else []
    total_duration_ms = 0.0
    total_tokens = 0
    have_usage = False
    for path in result_files:
        data, err = load_json(path)
        if err or data is None:
            continue
        recs = data if isinstance(data, list) else data.get("evals", data.get("results", []))
        for rec in recs or []:
            if isinstance(rec, dict) and rec.get("eval_id"):
                records[rec["eval_id"]] = rec

    # ---- score -------------------------------------------------------
    # signal -> list of contributions; dimension covered by graded evals
    signal_scores = {s: [] for s in SIGNALS}
    graded = 0
    ungraded = 0
    unknown_results = 0
    for eid, rec in records.items():
        ev = evals_by_id.get(eid)
        if ev is None:
            unknown_results += 1
            continue
        verdict = rec.get("verdict", "")
        if verdict == "UNGRADED":
            ungraded += 1
            continue
        if verdict not in GRADED_VERDICTS:
            continue
        graded += 1
        assertions = rec.get("assertions") or {}
        passed, total = assertions.get("passed"), assertions.get("total")
        if isinstance(passed, (int, float)) and isinstance(total, (int, float)) and total:
            fraction = passed / total
        else:
            fraction = 1.0 if verdict == "PASS" else 0.0
        grading_class = (ev.get("grading") or {}).get("class")
        for sig in ev.get("signals", []) or []:
            value = fraction
            if sig == "security" and grading_class == "error":
                value = 1.0 if verdict == "PASS" else 0.0
            if sig in signal_scores:
                signal_scores[sig].append(value)
        if isinstance(rec.get("duration_ms"), (int, float)):
            total_duration_ms += rec["duration_ms"]
            have_usage = True
        if isinstance(rec.get("tokens"), (int, float)):
            total_tokens += int(rec["tokens"])
            have_usage = True

    dim_scores = {}
    for dim, mapped in DIM_TO_SIGNALS.items():
        vals = [v for s in mapped for v in signal_scores[s]]
        dim_scores[dim] = (sum(vals) / len(vals)) if vals else None

    if graded == 0:
        verdict = "UNBENCHMARKED"
        tier3 = "NOT RUN"
    else:
        tier3 = "RUN"
        scored = [v for v in dim_scores.values() if v is not None]
        if any(v < 0.40 for v in scored):
            verdict = "FAIL"
        elif any(v < 0.50 for v in scored):
            verdict = "NEUTRAL"
        else:
            verdict = "PASS"

    # ---- metadata ----------------------------------------------------
    fathom_version = args.fathom_version
    if fathom_version is None:
        baselines = {d.get("baseline", {}).get("fathom") for _, d in suites}
        baselines.discard(None)
        fathom_version = sorted(baselines)[0] if len(baselines) == 1 else "not recorded"
    binary_hash = "not recorded"
    if args.fathom_binary:
        bp = Path(args.fathom_binary)
        binary_hash = sha256_bytes(bp.read_bytes()) if bp.is_file() else "binary not found"
    gen_date = args.date
    if gen_date is None:
        import datetime
        gen_date = datetime.date.today().isoformat()
    suite_names = ", ".join(sorted(d.get("suite", p.stem) for p, d in suites)) or "none"

    # ---- emit --------------------------------------------------------
    def band(score):
        if score is None:
            return "N/A"
        return "PASS" if score >= 0.50 else ("NEUTRAL" if score >= 0.40 else "FAIL")

    lines = []
    lines.append("# Fathom evals — BENCHMARK")
    lines.append("")
    lines.append("GENERATED by `gen_benchmark.py` from `results/*.json` — never hand-written.")
    lines.append("")
    lines.append(f"**Verdict: {verdict}**")
    lines.append("")
    lines.append("## Metadata")
    lines.append("")
    lines.append("| field | value |")
    lines.append("|---|---|")
    lines.append(f"| generated | {gen_date} |")
    lines.append(f"| fathom version | {fathom_version} |")
    lines.append(f"| fathom binary sha256 | {binary_hash} |")
    lines.append(f"| runner version | {args.runner_version} |")
    lines.append(f"| suites | {suite_names} |")
    lines.append(f"| evals in suites | {len(evals_by_id)} |")
    lines.append(f"| result files | {len(result_files)} |")
    lines.append(f"| dataset digest (sha256 over suite files + references manifest) | {dataset_digest} |")
    lines.append("")
    lines.append("## Tier status")
    lines.append("")
    lines.append("| tier | status |")
    lines.append("|---|---|")
    lines.append(f"| Tier 1 — suite format / fixture-manifest validation | {tier1} |")
    lines.append(f"| Tier 2 — cross-suite consistency (id uniqueness, tool↔pack coherence) | {tier2} |")
    lines.append(f"| Tier 3 — run results | {tier3} |")
    for prob in tier1_problems:
        lines.append(f"- Tier 1: {prob}")
    for prob in tier2_problems:
        lines.append(f"- Tier 2: {prob}")
    lines.append("")
    lines.append("## Dimension scores")
    lines.append("")
    lines.append("| dimension | score | band | graded contributions |")
    lines.append("|---|---|---|---|")
    for dim in DIMENSIONS:
        score = dim_scores[dim]
        n = sum(len(signal_scores[s]) for s in DIM_TO_SIGNALS[dim])
        pct = f"{score * 100:.1f}%" if score is not None else "N/A"
        lines.append(f"| {dim} | {pct} | {band(score)} | {n} |")
    lines.append("")
    lines.append(f"Graded evals: {graded}. UNGRADED (judgement) evals counted, not scored: {ungraded}. "
                 f"Result records with no matching suite eval: {unknown_results}.")
    if have_usage:
        lines.append(f"Usage across graded evals: {total_duration_ms:.0f} ms total duration, "
                     f"{total_tokens} tokens (as carried by the result records).")
    else:
        lines.append("Usage: result records carried no duration/token accounting.")
    lines.append("")
    lines.append("## Scoring methodology")
    lines.append("")
    lines.append("Per-eval signal contribution is the assertion fraction "
                 "(assertions passed / total) of the eval's graded result; an "
                 "`error`-class PASS contributes security = 1.0 for that eval. "
                 "A dimension's score is the mean of its mapped signals' "
                 "contributions over the graded evals listing that dimension "
                 "(map: security→[security]; correctness→[accuracy]; "
                 "discoverability→[skill_execution]; effectiveness→"
                 "[goal_accuracy, behavior_check]; efficiency→"
                 "[skill_efficiency, token_efficiency]). UNGRADED judgement "
                 "evals contribute nothing and are counted. Verdict: "
                 "UNBENCHMARKED when no graded results exist; otherwise PASS "
                 "iff every non-N/A dimension scores ≥ 50% (bands: PASS ≥ 50%, "
                 "NEUTRAL 40–50%, FAIL < 40%; a NEUTRAL dimension caps the "
                 "verdict at NEUTRAL, a FAIL dimension makes it FAIL).")
    lines.append("")
    lines.append(FRESHNESS_LINE)
    lines.append("")

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {out} (verdict {verdict}; Tier1 {tier1}, Tier2 {tier2}, Tier3 {tier3})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
