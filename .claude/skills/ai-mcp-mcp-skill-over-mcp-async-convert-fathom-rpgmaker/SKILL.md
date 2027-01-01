---
name: ai-mcp-mcp-skill-over-mcp-async-convert-fathom-rpgmaker
description: >-
  Convert an RPG Maker MV holding into runnable builds with fathom's conversion family: the audio transcode that produces the Android route's .rpgmvm tree, the NW.js desktop conversion, the Cordova/Android conversion with its AVD boot discipline, and the screenshot pixel-compare verification of a desktop build against the vendor build. Covers 4 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `convert_mv_android`, `convert_mv_desktop`, `transcode_mv_audio`, `verify_mv_desktop`. Use when an RPG Maker MV holding must become a runnable Linux desktop build or a booting Android build, its encrypted audio must be transcoded for the Android route, or a converted desktop build must be verified against the vendor build before it is called equivalent. Trigger keywords: convert_mv_android, convert_mv_desktop, transcode_mv_audio, verify_mv_desktop, RPG Maker MV conversion, NW.js build, rpgmvm, Android APK conversion, MV verify, build-manifest.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - convert_mv_android
    - convert_mv_desktop
    - transcode_mv_audio
    - verify_mv_desktop
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom RPG Maker MV conversion — transcode, desktop/Android conversion, desktop verification

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Conversion is a pipeline with an order, and the order is the skill: audio is transcoded BEFORE the Android conversion consumes it, a desktop conversion is only a claim until the verification leg pixel-compares it against the vendor build, and the holding itself is never modified or executed in place — cures land on copies. Two of the four tools are environment-bound in the eval sandbox (gradle unprovisioned for Android; no NW.js runtime fixture for verification), and their skills' honesty rule is the same as everywhere in this layer: a probed refusal is the contract, never a fabricated build or verdict.

## The workflow — how the family composes

1. **Desktop route — `convert_mv_desktop`** over the www/-layout holding: the NW.js runtime of the holding's own generation (version read from its lib/libnw.so unless overridden), payload copied beside it, cure-set applied to the copies only, build-manifest.json written. Root-layout MZ holdings are refused; the holding is never modified.
2. **Verify before claiming — `verify_mv_desktop`** on the conversion: converted and vendor builds both run under Xvfb (muted), title and first-map screenshots captured twice per build and pixel-compared (AE at 5% fuzz; PASS = title <= 0.1%, first-map <= 0.5%). A FAIL verdict fails the call. Conversion success without this leg is an unverified claim.
3. **Android route, step one — `transcode_mv_audio`** over the holding's www/ tree: every .rpgmvo decrypted with the holding's own System.json key (in memory only, never recorded), verified as OGG, transcoded to M4A/AAC, re-encrypted to .rpgmvm; the sampled audit (round-trip byte-identity, duration drift <= 0.15 s) must pass with every cue transcoded or the tool fails. Its output is the rpgmvm/ tree.
4. **Android route, step two — `convert_mv_android`** with that rpgmvm_dir: Cordova wrap, debug APK, install and cold boot on the seat-confined AVD, title-to-first-screen checkpoints, logcat swept for 'Failed to load: audio'; android-run-report.json in the seat is the result.

Routing and honesty: all four are Execute-class (default-deny until allowlist-named). Where the environment lacks the provider (gradle, an NW.js runtime), the tool refuses by name — report the refusal; never present a conversion or a verdict that no run produced. The System.json encryption key is never recorded by any leg.

## `convert_mv_android`

Convert an RPG Maker MV holding to a booting Android build: Cordova wrap with the audio tree transformed (.rpgmvo replaced by the .rpgmvm tree from transcode_mv_audio), debug APK build, install and cold boot on a seat-confined AVD (muted, -no-audio), the title-to-first-screen tap path with foreground checkpoints that fail the run loudly, and logcat swept for 'Failed to load: audio'. android-run-report.json is written into the seat (output_dir); the seat also holds the work tree, logs, screenshots, and AVD home

- Provider: `rpgmaker` · class: `execute` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `appid` | string | no | Optional Cordova application id (default ai.qompass.c12convert) |
| `gradle_dist` | string | no | Optional Gradle distribution directory (its bin/ leads PATH; primo's system gradle is a broken shim) |
| `output_dir` | string | yes | The seat directory, under a configured target root |
| `rpgmvm_dir` | string | yes | The rpgmvm/ tree from transcode_mv_audio, under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
convert_mv_android({
  "target": "<MV holding under a target root>",
  "rpgmvm_dir": "<the rpgmvm/ tree from transcode_mv_audio>",
  "output_dir": "<seat directory under a target root>"
})
```

Suite call args (contract eval convert_mv_android__contract-mv-tree): {"target": "@ref:rpgmaker-mv", "rpgmvm_dir": "@ref:rpgmaker-mv", "output_dir": "@work:out"} — a valid MV tree; gradle is not provisioned in the eval sandbox, so the graded behaviour is the refusal below, not a built APK.

### Output and verification

On success: a Cordova-wrapped Android build of the MV holding with the .rpgmvo audio tree replaced by the transcoded .rpgmvm tree, a debug APK built, installed and cold-booted on a seat-confined AVD (muted, -no-audio), the title-to-first-screen tap path checked at foreground checkpoints, logcat swept for 'Failed to load: audio', and android-run-report.json written into the seat (output_dir), which also holds the work tree, logs, screenshots, and AVD home. Execute-class: default-deny until allowlist-named.

Verify:
- Run transcode_mv_audio first and pass ITS rpgmvm/ tree as rpgmvm_dir — the Android route consumes the transcoded tree, never the raw .rpgmvo tree.
- Read android-run-report.json in the seat as the result; a boot that never reached the first screen fails loudly at its checkpoint, it is not a pass.
- Sweep outcome: any 'Failed to load: audio' in logcat is a failed conversion, whatever the APK build said.

### Near-miss neighbours — when NOT to use this tool

- **`transcode_mv_audio (this skill)`** — the audio pre-step: it PRODUCES the rpgmvm_dir this tool consumes. Converting without transcoding first ships the wrong audio tree.
- **`convert_mv_desktop (this skill)`** — the Linux/NW.js route for the same holding. Android APK + AVD boot is this tool; a runnable desktop build is that one.
- **`verify_mv_desktop (this skill)`** — pixel-compares a DESKTOP conversion against the vendor build. It verifies no Android artefact.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.
- CONTRACT-ONLY in the suite (environment-bound): gradle is not provisioned in the eval sandbox, so on a valid MV tree the probed behaviour is a provider_unavailable refusal — "cannot start gradle: No such file or directory (os error 2)". No APK, boot, or report is fabricated when the provider is absent.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). convert_mv_android 4/4 PASS: CONTRACT-ONLY coverage — no APK was built: the graded contract is the probed provider_unavailable refusal (gradle unprovisioned) on a valid MV tree, plus the missing-target, wrong-format, and malformed-args refusals. The conversion/boot happy path is unproven by this suite.

---
## `convert_mv_desktop`

Convert an RPG Maker MV holding (www/ layout) to a runnable Linux build: the NW.js runtime of the holding's own generation (version read from its lib/libnw.so; the tarball is fetched once, cached, and its SHA-256 recorded), the payload copied beside it, and the cure-set applied to the copies only (the exec bit on nw; the PT_GNU_STACK execute flag cleared on libnode.so, which modern glibc otherwise refuses to dlopen). Writes build-manifest.json. The holding is never modified or executed in place; root-layout MZ holdings are refused

- Provider: `rpgmaker` · class: `execute` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `cache_dir` | string | no | Optional runtime-tarball cache directory under a configured target root; default is an mv-convert-cache sibling of output_dir |
| `nw_version` | string | no | Optional NW.js version override (X.Y.Z); default is the version read from the holding's lib/libnw.so |
| `output_dir` | string | yes | Output directory under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
convert_mv_desktop({
  "target": "<MV holding (www/ layout) under a target root>",
  "output_dir": "<output directory under a target root>"
})
```

Suite call args (convert_mv_desktop__nw-version): {"target": "@ref:rpgmaker-mv", "output_dir": "@work:out", "nw_version": "0.82.0"} — the explicit version override; absent nw_version, the version is read from the holding's own lib/libnw.so.

### Output and verification

A runnable Linux build: the NW.js runtime of the holding's own generation fetched once, cached, and its SHA-256 recorded; the payload copied beside it; the cure-set applied to the COPIES only (exec bit on nw; PT_GNU_STACK execute flag cleared on libnode.so). Writes build-manifest.json. Findings kinds mv_desktop_convert + retention; on the suite fixture: status complete, nw_version 0.82.0, payload_files_copied >= 1. The holding is never modified or executed in place. Execute-class: default-deny until allowlist-named.

Verify:
- Read build-manifest.json: the NW.js version and the runtime tarball's recorded SHA-256 are the conversion's identity — cite them, not the directory name.
- Confirm the cure-set landed on the copies (nw exec bit, libnode.so stack flag cleared); the original holding must be byte-untouched.
- A converted build is not a verified build: route it to verify_mv_desktop for the pixel comparison before calling it equivalent.

### Near-miss neighbours — when NOT to use this tool

- **`verify_mv_desktop (this skill)`** — the verification leg for THIS tool's output (screenshot pixel-compare against the vendor build). Conversion produces; verification judges.
- **`convert_mv_android (this skill)`** — the Android route. A Linux desktop build is this tool.
- **`extract_rpgmaker_mv_data (sibling RPG Maker extraction skill)`** — restores a compressed-only data tree as plain JSON. A holding that needs its data restored is not yet a conversion target.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.
- Root-layout MZ holdings are refused — only the www/ layout converts; the refusal is the contract, not a prompt to rearrange the holding.
- The export_digest in the retention finding and the elapsed_s fact are run-specific (scrubbed in grading, per the suite's twin-run diagnosis) — never cite them as conversion identity.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). convert_mv_desktop 4/4 PASS: the NW-version conversion on the rpgmaker-mv fixture (status complete, mv_desktop_convert finding with nw_version 0.82.0 and payload copied), plus the missing-target, wrong-format, and malformed-args refusals.

---
## `transcode_mv_audio`

Transcode an MV holding's encrypted audio tree for the Android route: every audio/**/*.rpgmvo under the target www/ tree is decrypted with the holding's own System.json key (held in memory only, never recorded), verified as OGG, transcoded to M4A/AAC with ffmpeg, and re-encrypted to .rpgmvm. transcode-manifest.json carries per-file SHA-256s and durations; a deterministic sampled audit (round-trip byte-identity, duration drift <= 0.15 s) must pass with every cue transcoded, or the tool fails

- Provider: `rpgmaker` · class: `execute` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `bitrate` | string | no | Optional AAC bitrate (default 128k) |
| `output_dir` | string | yes | Output directory under a configured target root |
| `sample_audit` | integer | no | Optional audit sample size (default 12) |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
transcode_mv_audio({
  "target": "<the www/ tree of an MV holding under a target root>",
  "output_dir": "<output directory under a target root>"
})
```

Suite call args (transcode_mv_audio__www-root): {"target": "@ref:rpgmaker-mv/www", "output_dir": "@work:out"} — note the target is the www/ tree itself. On the fixture the tree carries zero .rpgmvo files, so the proven result is the honest zero (total_rpgmvo 0, transcoded_ok 0, status complete).

### Output and verification

The rpgmvm/ tree for the Android route: every audio/**/*.rpgmvo decrypted with the holding's own System.json key (held in memory only, never recorded), verified as OGG, transcoded to M4A/AAC with ffmpeg, and re-encrypted to .rpgmvm. transcode-manifest.json carries per-file SHA-256s and durations; a deterministic sampled audit (round-trip byte-identity, duration drift <= 0.15 s) must pass with every cue transcoded or the tool fails. Findings kinds mv_audio_transcode + retention. Execute-class: default-deny until allowlist-named.

Verify:
- Read transcode-manifest.json per file: SHA-256 and duration per cue, and the sampled-audit result — an audit failure is a failed transcode, not a warning.
- The System.json key must appear NOWHERE in the manifest or the report: key_source is recorded, the key never is.
- Hand the resulting rpgmvm/ tree to convert_mv_android as its rpgmvm_dir; do not re-transcode inside the conversion.

### Near-miss neighbours — when NOT to use this tool

- **`extract_rpgmaker_mv_audio (sibling RPG Maker extraction skill)`** — decrypts the same .rpgmvo/.rpgmvm files to PLAIN audio for study. Transcoding for the Android build (re-encrypted .rpgmvm) is this tool.
- **`convert_mv_android (this skill)`** — consumes this tool's output tree. Transcode is the pre-step, not part of the conversion call.
- **`census_audio_tree (games audio skill)`** — header census of an audio tree. It transcodes nothing.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.
- A cue that fails OGG verification after decryption, or any cue left untranscoded, fails the whole call — there is no partial rpgmvm tree to hand onward.
- The export_digest in the retention finding and elapsed_s are run-specific (scrubbed in grading) — never cite them.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). transcode_mv_audio 4/4 PASS: the www-root transcode contract on the rpgmaker-mv fixture (status complete, mv_audio_transcode finding; the fixture's zero-.rpgmvo tree yields the honest zero counts), plus the missing-target, wrong-format, and malformed-args refusals. The per-cue transcode/audit happy path over real .rpgmvo files is not exercised by this fixture.

---
## `verify_mv_desktop`

Verify a converted MV desktop build against the vendor build: both run under Xvfb, muted, and title and first-map screenshots are captured twice per build and pixel-compared (ImageMagick AE at 5% fuzz, minima over the capture pairs; PASS is title AE <= 0.1% and first-map AE <= 0.5% of pixels). Writes verify-report.json and fails on a FAIL verdict. Executes copies of the holding's payload, under the named-exception discipline of the C-12 probe

- Provider: `rpgmaker` · class: `execute` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `app_dir` | string | yes | The converted app directory (the runtime/app tree from convert_mv_desktop), under a configured target root |
| `build_dir` | string | yes | The converted runtime directory (the runtime/ tree from convert_mv_desktop), under a configured target root |
| `display` | string | no | Optional X display for Xvfb (default :98) |
| `newgame_x` | integer | no | Optional root-coordinate X of the New Game click (default 640, the 816x624 canvas centred in the 1280x800 display) |
| `newgame_y` | integer | no | Optional root-coordinate Y of the New Game click (default 463) |
| `output_dir` | string | yes | Output directory under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
verify_mv_desktop({
  "target": "<the vendor MV holding under a target root>",
  "build_dir": "<the runtime/ tree from convert_mv_desktop>",
  "app_dir": "<the runtime/app tree from convert_mv_desktop>",
  "output_dir": "<output directory under a target root>"
})
```

Suite call args (contract eval verify_mv_desktop__contract-mv-tree): {"target": "@ref:rpgmaker-mv", "build_dir": "@ref:rpgmaker-mv", "app_dir": "@ref:rpgmaker-mv", "output_dir": "@work:out"} — no built NW.js runtime exists in the fixture tree, so the graded behaviour is the spawn refusal below, not a pixel verdict.

### Output and verification

On a real conversion: both the converted build and the vendor build run under Xvfb, muted; title and first-map screenshots are captured twice per build and pixel-compared (ImageMagick AE at 5% fuzz, minima over the capture pairs). PASS is title AE <= 0.1% and first-map AE <= 0.5% of pixels. Writes verify-report.json and FAILS on a FAIL verdict. This tool executes copies of the holding's payload under the named-exception discipline of the C-12 probe. Execute-class: default-deny until allowlist-named.

Verify:
- Read verify-report.json and quote the AE percentages against the two thresholds (0.1% title, 0.5% first-map) — a verdict without its numbers is not the record.
- A FAIL verdict fails the call: report it as a failed verification, never as a completed conversion with notes.
- Both builds are compared from paired captures (minima over two captures each) — a single screenshot comparison is not this tool's method.

### Near-miss neighbours — when NOT to use this tool

- **`convert_mv_desktop (this skill)`** — produces the build this tool verifies. Conversion success is not verification.
- **`convert_mv_android (this skill)`** — has its own boot/checkpoint discipline on the AVD. Desktop pixel verification is this tool only.

### Failure modes

- A nonexistent target is a whole-call refusal coded target_unavailable — no result is fabricated for an input that could not be read.
- An empty argument object is refused invalid_request, naming the missing required argument ('target' is required and must be a string) — nothing is read, written, or fabricated.
- CONTRACT-ONLY in the suite (environment/fixture-bound): verification spawns the built NW.js runtime, which no fixture provides; the probed behaviour on a valid MV tree is a target_unavailable refusal — "cannot spawn <out>/vendor-scratch/nw: No such file or directory (os error 2)". No PASS/FAIL verdict is fabricated without a runtime to run.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). verify_mv_desktop 4/4 PASS: CONTRACT-ONLY coverage — no pixel verdict was produced: the graded contract is the probed target_unavailable spawn refusal on a valid MV tree, plus the missing-target, wrong-format, and malformed-args refusals. The AE-threshold PASS/FAIL path is unproven by this suite.

## Guardrails

- Preconditions: the RPG Maker MV holding is in hand and the target route (desktop, Android, audio transcode, or verify) is the one the task names; the Android route's AVD boot discipline is available for the Android conversion.
- Forbidden: calling a converted build equivalent before the screenshot pixel-compare against the vendor build passes; modifying the original holding — conversions read it, builds land elsewhere.
- Stop conditions: the pixel-compare disagrees with the vendor build, or the Android build does not boot under the AVD discipline — stop and name the disagreement; the build is not called converted on a failed verify.
- Owner-escalation acts: adopting a new conversion route or target platform stays an Owner / programme act.

## Outputs

- Artefacts: the runnable desktop (NW.js) and Android builds, the transcoded .rpgmvm audio tree, the build-manifest, and the verify result against the vendor build.
- Homes: the calling lane's record home / the target project's tree; the original holding is never written.
- Formats: the conversion tools' own build and manifest shapes; verify is a screenshot pixel-compare, reported with its numbers.
- Verification: a desktop build is verified by pixel-compare against the vendor build; an Android build is verified by booting under the AVD discipline.
- Failure output: the verify disagreement named with its numbers; no build is issued as equivalent on a failed verify.
