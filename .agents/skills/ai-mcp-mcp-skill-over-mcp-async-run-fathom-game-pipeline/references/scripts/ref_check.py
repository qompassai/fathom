#!/usr/bin/env python3
# Provenance: REBUILD, 2026-12-20 (Owner ruling 2026-12-20 13:10 PT,
# RE gap register G-05). The original ref_check.py was lost with its
# lane seat (primo ~/.local/share/pax/sprite-motion-leg4/, gone —
# a seat-custody loss of the G-26 class). This file is a fresh
# implementation from the preserved procedure, NOT a recovery of the
# original bytes. Spec of record:
#   - references/verification-and-reconciliation.md §4 (the procedure)
#   - OPENSPRITE-RE.md (hatch ~/workspace/full-re-animation-20261219/)
#     §1-2 (clip formulas) and §4 (guide formula), verified against
#     upstream src/motion.ts:43-77,138-153 and src/guide.ts:38-56.
# Gate basis (2026-12-20, hatch): the instances' data SURVIVES.
#   - Ruby.guide.json: two byte-identical copies (sha256 6343e93a...),
#     opensprite-adaptation-20261218 seat examples + core fixtures.
#   - Run preset: re-dumped via `dump-preset` from the surviving
#     landed binary sprite-motion 0.1.0 (hatch build tree, sha256
#     10751c6e...; a different build binary than primo's 3f6ab37e...
#     of record, same version and source lineage).
#   Gate run 2026-12-20 (hatch, this script, binary above): Run
#   instance reproduced at the recorded count -- 2,254 values, max
#   |diff| 0.0, matching the record exactly. Ruby instance
#   reproduced at the recorded count -- 779 points, max |diff| 0.0
#   on this grid; the original run recorded 5.7e-14, which its own
#   record attributes to JSON decimal printing precision ("the
#   underlying values agree") on its unrecorded grid -- the 0.0
#   here is this rebuild's measured figure, not a claim that the
#   original printed 0.0. The sampling grids are reconstructions:
#   the record pins the counts (7 progress points x every frame;
#   41 points per channel) but not the point placement; this script
#   uses progress = k/7 (k = 0..6) and, per guide channel, 41
#   points spanning its key range inclusive. Negative control: a
#   wrapper binary perturbing one channel by +0.25 was recovered
#   as max |diff| exactly 0.25 (exit 1 under --tol).
"""Independent-reference differential check (verification §4).

Samples a landed sprite-motion implementation through its real CLI
and compares value-by-value against an independent implementation
of ONLY the verified RE-2 formulas (between / frame / mix / cycle /
curveValue). Agreement is reported as max |diff| over N values.

Usage:
  ref_check.py clip  --bin BIN --clips FILE [--clip NAME]
                     [--progress-points 7] [--no-loop] [--tol T]
  ref_check.py guide --bin BIN --guide FILE [--points 41] [--tol T]

Exit codes: 0 = check ran (and max |diff| <= T if --tol given);
1 = max |diff| > T; 2 = refusal (bad input, shape mismatch,
non-finite value, CLI failure) -- a refusal is never a pass.
"""

import argparse
import json
import math
import subprocess
import sys
import tempfile

# Bounds (Tiger Style: every loop and call is bounded).
MAX_VALUES = 10_000_000          # total compared values per run
MAX_POINTS = 100_000              # sampling points per channel/frame set
CLI_TIMEOUT_S = 30                # per CLI invocation


class Refusal(Exception):
    """Input or counterpart violates the check's contract."""


# ------------------------------------------------------------------
# Independent reference: ONLY the verified formulas (RE-2 §1-2, §4).
# Transcribed from upstream motion.ts / guide.ts expression order so
# IEEE-754 double arithmetic matches bit-for-bit where the formulas
# agree.
# ------------------------------------------------------------------

def clamp(n, lo=0.0, hi=1.0):
    return max(lo, min(hi, n))


def wrap(x):
    return math.atan2(math.sin(x), math.cos(x))


def mix(a, b, t):
    out = []
    for i, v in enumerate(a):
        if len(a) == 24 and i == 23:
            out.append(v if t < 0.5 else b[i])
        elif i < 2:
            out.append(v + (b[i] - v) * t)
        else:
            out.append(v + wrap(b[i] - v) * t)
    return out


def frame(clip, i):
    n = clip["end"] - clip["start"] + 1
    i = int(clamp(i, 0, len(clip["frames"]) - 1))
    depth = min(clip["blend"], n // 2)
    t = clamp(1 - (clip["end"] - i + 1) / (depth + 1)) if (depth and i <= clip["end"]) else 0.0
    if not t:
        return list(clip["frames"][i])
    return mix(clip["frames"][i], clip["frames"][clip["start"]], t * t * (3 - 2 * t))


def _slope_fb(x, y):
    # Fritsch-Butland harmonic-mean tangent (RE-2 §1.2).
    return (2 * x * y) / (x + y) if x * y > 0 else 0.0


def between(clip, i, progress, loop):
    if len(clip["frames"][i]) == 24:
        return frame(clip, i)
    if (progress <= 0 or i < clip["start"] or i > clip["end"]
            or clip["start"] == clip["end"] or (i == clip["end"] and not loop)):
        return frame(clip, i)
    n = clip["end"] - clip["start"] + 1

    def at(j):
        if loop:
            return frame(clip, clip["start"] + ((j - clip["start"]) % n))
        return frame(clip, int(clamp(j, clip["start"], clip["end"])))

    a, b, d, e = at(i - 1), at(i), at(i + 1), at(i + 2)
    t = clamp(progress)
    out = []
    for k, v in enumerate(b):
        def delta(x, k=k):
            return x if k < 2 else wrap(x)
        gap = delta(d[k] - v)
        m0 = _slope_fb(delta(v - a[k]), gap)
        m1 = _slope_fb(gap, delta(e[k] - d[k]))
        out.append(v + t * t * (3 - 2 * t) * gap
                   + t * (1 - t) * ((1 - t) * m0 - t * m1))
    return out


def cycle(f, keys):
    # Periodic Hermite (RE-2 §1.3); part of the verified formula set,
    # not exercised by the two instances of record.
    n = len(keys)
    x = (f - math.floor(f)) * n
    i = math.floor(x)
    u = x - i
    a = keys[(i + n - 1) % n]
    b = keys[i]
    c = keys[(i + 1) % n]
    d = keys[(i + 2) % n]

    def slope(l, r):
        return 0.0 if l * r <= 0 else (2 * l * r) / (l + r)
    return (b + (c - b) * u * u * (3 - 2 * u)
            + u * (1 - u) * ((1 - u) * slope(b - a, c - b)
                             - u * slope(c - b, d - c)))


def curve_value(keys, t):
    nxt = next((idx for idx, row in enumerate(keys) if row[0] > t), -1)
    if nxt == -1:
        return keys[-1][1]
    if nxt == 0:
        return keys[0][1]
    k = nxt - 1
    a, b = keys[k], keys[k + 1]
    dur = b[0] - a[0]
    x = clamp((t - a[0]) / dur)

    def slope(j):
        if j < 1 or j == len(keys) - 1:
            return 0.0
        l = (keys[j][1] - keys[j - 1][1]) / (keys[j][0] - keys[j - 1][0])
        r = (keys[j + 1][1] - keys[j][1]) / (keys[j + 1][0] - keys[j][0])
        return (2 * l * r) / (l + r) if l * r > 0 else 0.0
    return (a[1] + (b[1] - a[1]) * x * x * (3 - 2 * x)
            + dur * x * (1 - x) * ((1 - x) * slope(k) - x * slope(k + 1)))


# ------------------------------------------------------------------
# CLI driver: the implementation is sampled through its real CLI
# (the consumer's actual launch path), never through its internals.
# ------------------------------------------------------------------

def run_cli(bin_path, args):
    try:
        proc = subprocess.run([bin_path, *args], capture_output=True,
                              text=True, timeout=CLI_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Refusal(f"CLI invocation failed: {args[0]}: {exc}") from exc
    if proc.returncode != 0:
        raise Refusal(f"CLI {args[0]} exited {proc.returncode}: "
                      f"{proc.stderr.strip()[:200]}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise Refusal(f"CLI {args[0]} output is not JSON: {exc}") from exc


def finite(value, where):
    if not isinstance(value, (int, float)) or not math.isfinite(value):
        raise Refusal(f"non-finite or non-numeric value at {where}: {value!r}")
    return float(value)


class Tally:
    def __init__(self):
        self.n = 0
        self.max_diff = 0.0
        self.worst = ""

    def compare(self, got, want, where):
        got = finite(got, where)
        want = finite(want, where)
        diff = abs(got - want)
        self.n += 1
        if self.n > MAX_VALUES:
            raise Refusal(f"value bound exceeded ({MAX_VALUES})")
        if diff > self.max_diff:
            self.max_diff = diff
            self.worst = where


def load_clips(path):
    try:
        data = json.load(open(path, encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise Refusal(f"cannot read clips file {path}: {exc}") from exc
    clips = data if isinstance(data, list) else [data]
    for c in clips:
        for field in ("name", "fps", "frames", "start", "end", "blend"):
            if field not in c:
                raise Refusal(f"clip in {path} missing field {field!r}")
    return clips


def check_clip(bin_path, clips_path, clip_name, progress_points, loop):
    if not 1 <= progress_points <= MAX_POINTS:
        raise Refusal(f"progress points out of bounds: {progress_points}")
    clips = load_clips(clips_path)
    if clip_name is not None:
        clips = [c for c in clips if c["name"] == clip_name]
        if len(clips) != 1:
            raise Refusal(f"clip {clip_name!r} not found exactly once")
    if len(clips) != 1:
        raise Refusal("clips file must hold exactly one clip "
                      "(or name one with --clip)")
    clip = clips[0]
    # Address the same single clip on both sides: hand the CLI a
    # one-clip file so its selection cannot differ from ours.
    with tempfile.NamedTemporaryFile("w", suffix=".json",
                                     delete=False) as tmp:
        json.dump(clips, tmp)
        tmp_path = tmp.name
    tally = Tally()
    try:
        for i in range(clip["start"], clip["end"] + 1):
            for k in range(progress_points):
                p = k / progress_points
                out = run_cli(bin_path, ["sample", tmp_path, "--frame", str(i),
                                         "--progress", repr(p)]
                              + ([] if loop else ["--no-loop"]))
                pose = out.get("pose")
                if not isinstance(pose, list):
                    raise Refusal(f"sample frame {i} progress {p}: no pose")
                want = between(clip, i, p, loop)
                if len(pose) != len(want):
                    raise Refusal(f"shape mismatch at frame {i} progress {p}: "
                                  f"CLI pose has {len(pose)} channels, "
                                  f"reference has {len(want)}")
                for ch, (got, exp) in enumerate(zip(pose, want)):
                    tally.compare(got, exp, f"frame {i} progress {p} ch {ch}")
    finally:
        import os
        os.unlink(tmp_path)
    return clip["name"], tally


def check_guide(bin_path, guide_path, points):
    if not 2 <= points <= MAX_POINTS:
        raise Refusal(f"points out of bounds: {points}")
    try:
        guide = json.load(open(guide_path, encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise Refusal(f"cannot read guide {guide_path}: {exc}") from exc
    channels = guide.get("channels")
    if not isinstance(channels, dict) or not channels:
        raise Refusal("guide has no channels")
    tally = Tally()
    for cid in sorted(channels, key=lambda s: int(s)):
        keys = channels[cid]["keys"]
        if len(keys) < 1:
            raise Refusal(f"guide channel {cid} has no keys")
        t0, t1 = keys[0][0], keys[-1][0]
        for j in range(points):
            t = t0 + (t1 - t0) * j / (points - 1)
            out = run_cli(bin_path, ["guide-eval", guide_path,
                                     "--channel", cid, "--t", repr(t)])
            if "value" not in out:
                raise Refusal(f"guide-eval ch {cid} t {t}: no value")
            tally.compare(out["value"], curve_value(keys, t),
                          f"ch {cid} t {t}")
    return guide_path, tally


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="mode", required=True)
    pc = sub.add_parser("clip")
    pc.add_argument("--bin", required=True)
    pc.add_argument("--clips", required=True)
    pc.add_argument("--clip")
    pc.add_argument("--progress-points", type=int, default=7)
    pc.add_argument("--no-loop", action="store_true")
    pc.add_argument("--tol", type=float)
    pg = sub.add_parser("guide")
    pg.add_argument("--bin", required=True)
    pg.add_argument("--guide", required=True)
    pg.add_argument("--points", type=int, default=41)
    pg.add_argument("--tol", type=float)
    args = ap.parse_args(argv)
    try:
        if args.mode == "clip":
            name, tally = check_clip(args.bin, args.clips, args.clip,
                                     args.progress_points, not args.no_loop)
            label = f"clip {name!r}"
        else:
            name, tally = check_guide(args.bin, args.guide, args.points)
            label = f"guide {name}"
    except Refusal as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    print(f"{label}: {tally.n} values, max |diff| = {tally.max_diff:.6g}"
          f" (worst: {tally.worst or 'none'})")
    if args.tol is not None and tally.max_diff > args.tol:
        print(f"FAIL: max |diff| exceeds tol {args.tol:.6g}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
