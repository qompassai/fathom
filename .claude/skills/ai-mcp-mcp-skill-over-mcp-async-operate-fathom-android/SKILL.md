---
name: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android
description: >-
  Operate an attached Android device and its artefacts with fathom: census the
  device over adb, statically inventory APK files, install and pull APKs,
  launch and force-stop packages, read bounded logcat, and observe web pages
  in headless Chromium. Covers 8 fathom tools, each with a full section (call
  shape, worked example, verification, near-miss neighbours, failure modes).
  Use when an Android device must be censused or operated through fathom, an
  APK must be inventoried, installed, or pulled, an app must be launched or
  force-stopped, a device's logcat must be read, or a web page's DOM must be
  observed. Trigger keywords: census_android_device, force_stop_android_app,
  inspect_android_apk, install_android_apk, launch_android_activity,
  observe_browser, pull_android_apk, read_android_logcat, adb, APK inventory,
  logcat, headless Chromium DOM.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - census_android_device
    - force_stop_android_app
    - inspect_android_apk
    - install_android_apk
    - launch_android_activity
    - observe_browser
    - pull_android_apk
    - read_android_logcat
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom Android operation — device census, APK handling, app control, logcat, and browser observation

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Device operation discipline governs this family: census the device before touching it, inspect the artefact before installing it, and read every refusal as the contract it is. Six of the eight tools need a live device over adb, and they fail closed with target_unavailable when none is attached — in the eval environment no device was attached (primo `adb devices` empty), so the device tools carry refusal-contract-only coverage and their on-device behaviour is stated from the schemas, not claimed as run-proven. The two device-free tools are fully proven: `inspect_android_apk` inventories an APK file statically, and `observe_browser` inventories a page's serialized DOM in headless Chromium (its positive is network-dependent and asserts only stable fields — finding OBS-F1). The execute-class members (install, launch, force-stop) are policy-gated by allow_tools on top of the device requirement.

## The workflow — how the family composes

1. **`census_android_device` first**: device facts (release, build id, SDK, ABI, boot state) plus a shell control-echo round-trip. Name the serial whenever more than one device could be attached — serial may be omitted only when exactly one device is attached, and a named-but-unattached serial refuses by name with target_unavailable. Every later device call is read against this census.
2. **`inspect_android_apk` before any install**: the static inventory (archive sha256 + size, ZIP entries, contents classes, decoded binary-XML manifest) is the identity of what would be installed. An archive with no AndroidManifest.xml answers status partial with the manifest as an unknown — never quote a package name for it. Non-ZIP and zero-byte targets refuse unsupported_target by name.
3. **Device mutations are execute-class and policy-gated**: `install_android_apk` validates the target path before any device work, then installs over adb; `launch_android_activity` takes the activity in the manifest's own form (from the inspection's component list, not a guess); `force_stop_android_app` stops exactly the named package. Without an allow_tools entry each refuses default-deny before any device work; with no device attached each fails closed target_unavailable. Confirm effects on the device (fresh census, launch state, logcat), not from the call's return alone.
4. **`pull_android_apk`** brings an installed package's APK(s) onto disk into a validated output dir under a target root, hashing the pulled bytes; reconcile the pulled file by running inspect_android_apk over it and matching the archive hash before citing the pull.
5. **`read_android_logcat`** reads bounded: max_lines 1..5000 and an optional substring filter. A filtered read proves only that matching lines exist in the window read — absence under a filter is not absence from the log; quote lines with the bound that produced them.
6. **`observe_browser`** is the family's device-free observer: headless Chromium over http(s) only (other schemes refuse invalid_request before Chromium launches; whitespace and empty URLs likewise). Assert only stable fields — the page's script inventory changed between probe runs, so dom_sha256 is volatile (OBS-F1) — and a 'chromium returned no DOM' answer is provider_unavailable, an observation failure, never an empty page.

No-device is a state, not an obstacle: when the census refuses target_unavailable, the device legs stop and only the file/page legs (inspect_android_apk, observe_browser) proceed.

## Jurisdiction — bacchetta ⇄ fathom-android (charter)

**Charter (Owner ruling, M-11 Pair 3 Option A,
2026-12-20):** bacchetta owns enrolled fleet devices —
provisioning, inventory, diagnostics, package
management and power over devices under management,
every mutation through its `decide()` gate with a named
operator approval. **Fathom-android owns artefacts and
unenrolled/attached devices under RE census**: static
APK inventory, device census as artefact evidence, and
install/launch/pull/logcat in service of an extraction
or verification gate. The discriminator is **enrolment
+ purpose**: a device bacchetta manages is bacchetta's
even when the question is diagnostic; a device attached
for a title/artefact investigation is fathom's even when
the verb is install. Both surfaces keep their own gates
— operator approval on bacchetta's side, RE-seat policy
(`allow_tools`) here — and neither gate substitutes for
the other. Caveat of record: this family's on-device
behaviour is refusal-contract-proven only (no device was
attached in the eval environment); revisit the line if
the first live-device fathom lane shows the two surfaces
contending for the same handset in practice.

## `census_android_device`

Live Android device census over adb: attached-device facts (release, build id, SDK, ABI, boot state) plus a shell control-echo round-trip; an absent or unready named device fails closed

- Provider: `android` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `detail` | string (enum: summary, complete) | no | Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result. |
| `page` | integer | no | Zero-based page of the findings array to return, with 'page_size'. |
| `page_size` | integer | no | Findings per page when 'page' or 'page_size' is given (default 50). |
| `serial` | string | no | Device serial; omit only when exactly one device is attached |

Worked example (from the tool's probe/eval fixtures):

```json
census_android_device({})
```

Suite call args (observe suite, RUN 2026-12-19): the empty call — with no device attached it proves the refusal contract below. The suite also ran the named-serial form {"serial": "bogus-serial-123"}.

### Output and verification

On an attached device: the device facts (release, build id, SDK, ABI, boot state) plus a shell control-echo round-trip, over adb. serial may be omitted only when exactly one device is attached. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Census the device before any other android tool in this family — its facts (and the serial it confirms) are what install/launch/logcat calls are read against.
- A target_unavailable answer is the fail-closed contract, not a partial census: no device facts may be quoted from it.

### Near-miss neighbours — when NOT to use this tool

- **`read_android_logcat (this skill)`** — reads the device's log output. The device census is this tool, and it comes first.
- **`inspect_android_apk (this skill)`** — statically inventories an APK file on disk — no device involved. The live device census is this tool.

### Failure modes

- No device attached: fails closed with target_unavailable rather than fabricating a census (probed).
- A named but unattached serial is refused by name with target_unavailable ("device 'bogus-serial-123' is not attached", probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). census_android_device 2/2 PASS: the no-device target_unavailable refusal, and the unattached-serial refusal naming the serial. REFUSAL-CONTRACT-ONLY coverage: no Android device was attached in the eval environment (verified: primo `adb devices` empty, 2026-12-19), so the suite proves the fail-closed target_unavailable refusal only — behaviour against a live device is unproven by this suite and is not claimed here.

---
## `force_stop_android_app`

Force-stop one package on an attached Android device over adb (execute class, policy-gated)

- Provider: `android` · class: `execute` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `package` | string | yes | — |
| `serial` | string | no | Device serial; omit only when exactly one device is attached |

Worked example (from the tool's probe/eval fixtures):

```json
force_stop_android_app({
  "package": "com.example.bogus"
})
```

Suite call args (observe suite, RUN 2026-12-19): a package name with no device attached — the call that proves the refusal contract below.

### Output and verification

Force-stops the one named package on the attached device over adb. No outputSchema is published on the wire. Class fact (live schema): execute-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Confirm the stop against the device state (a fresh census or a launch attempt), not from the call's success alone.
- Name the package exactly as installed — force-stop acts on the named package only.

### Near-miss neighbours — when NOT to use this tool

- **`launch_android_activity (this skill)`** — starts an activity. Stopping the package is this tool.
- **`install_android_apk (this skill)`** — installs an APK onto the device. Force-stopping an installed package is this tool.

### Failure modes

- With no device attached it fails closed with target_unavailable (probed, allow_tools set).
- Execute-class default-deny applies without an allow_tools entry, before any device work.

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). force_stop_android_app 1/1 PASS: the no-device target_unavailable refusal with allow_tools set. REFUSAL-CONTRACT-ONLY coverage: no Android device was attached in the eval environment (verified: primo `adb devices` empty, 2026-12-19), so the suite proves the fail-closed target_unavailable refusal only — behaviour against a live device is unproven by this suite and is not claimed here.

---
## `inspect_android_apk`

Static APK inventory: ZIP contents, contents classes, and the binary-XML manifest (package, permissions, components)

- Provider: `android` · class: `read` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
inspect_android_apk({
  "target": "<apk file under a target root>"
})
```

Suite call args (observe suite, RUN 2026-12-19) used the zip-known manifest fixture as the target: a 625-byte ZIP whose inventory the ground truth below cites exactly. No device is involved in this tool.

### Output and verification

A static APK inventory from the file alone: an apk_archive finding (sha256 + size), the apk_inventory of ZIP entries (names, sizes, methods), apk_contents classes (dex / resources.arsc / native libs / assets), and the binary-XML manifest decoded (package, permissions, components) — an absent manifest is reported as an android_manifest unknown and the status is partial, never silently complete. Read-class (live schema). No outputSchema is published on the wire.

Verify:
- Status partial with a manifest unknown means the archive carried no AndroidManifest.xml — do not quote a package name for such a target.
- The archive hash is the inventory's identity: cite it when handing the APK to install_android_apk.

### Near-miss neighbours — when NOT to use this tool

- **`pull_android_apk (this skill)`** — pulls an installed package's APK off a live device. Inventorying a file already on disk is this tool.
- **`inspect_firmware (firmware skill)`** — format/signature/entropy inspection of a firmware image. An APK's ZIP inventory + manifest decode is this tool.

### Failure modes

- A zero-byte target is refused unsupported_target: 'file is too small to be a ZIP archive' (probed).
- A non-ZIP target is refused unsupported_target naming the missing end-of-central-directory record (probed).
- An unresolvable target path is refused target_unavailable ('cannot be resolved', probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). inspect_android_apk 4/4 PASS — FULL positive coverage (one of the six fully exercised tools in this pack): the zip-known fixture inventories exactly (apk_archive sha256 of the 625-byte fixture, 3 entries — hello.txt stored, data.bin deflated 1024 B, sub/nested.txt — no dex/arsc/native libs, manifest honestly unknown, status partial), plus the empty-file, non-ZIP, and missing-file refusals.

---
## `install_android_apk`

Install an APK from a validated target path onto an attached Android device over adb (execute class, policy-gated)

- Provider: `android` · class: `execute` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `serial` | string | no | Device serial; omit only when exactly one device is attached |
| `target` | string | yes | APK file under a target root |

Worked example (from the tool's probe/eval fixtures):

```json
install_android_apk({
  "target": "<apk file under a target root>"
})
```

Suite call args (observe suite, RUN 2026-12-19) used the zip-known fixture as the target: the path resolves and validates, then the call proves the no-device refusal below.

### Output and verification

Installs the APK from the validated target path onto the attached device over adb. The target path is validated before any device work. No outputSchema is published on the wire. Class fact (live schema): execute-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Inspect before installing: inspect_android_apk's archive hash is the identity of what was installed — cite it in the install record.
- Verify the install on the device (census / launch), not from the call's return alone.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_android_apk (this skill)`** — inventories the file statically. Putting it on a device is this tool.
- **`pull_android_apk (this skill)`** — the reverse direction: device → disk. Installing is disk → device.

### Failure modes

- The target path validates first, then the call fails closed with target_unavailable because no device is attached (probed).
- A target path that does not resolve is refused target_unavailable naming the resolution failure, before any device work (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). install_android_apk 2/2 PASS: the validate-then-no-device target_unavailable refusal, and the unresolvable-target refusal firing before any device work. REFUSAL-CONTRACT-ONLY coverage: no Android device was attached in the eval environment (verified: primo `adb devices` empty, 2026-12-19), so the suite proves the fail-closed target_unavailable refusal only — behaviour against a live device is unproven by this suite and is not claimed here.

---
## `launch_android_activity`

Launch one activity (package/activity) on an attached Android device over adb (execute class, policy-gated)

- Provider: `android` · class: `execute` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `activity` | string | yes | — |
| `package` | string | yes | — |
| `serial` | string | no | Device serial; omit only when exactly one device is attached |

Worked example (from the tool's probe/eval fixtures):

```json
launch_android_activity({
  "package": "com.example.bogus",
  "activity": ".MainActivity"
})
```

Suite call args (observe suite, RUN 2026-12-19): a package/activity pair with no device attached — the call that proves the refusal contract below.

### Output and verification

Launches the one named activity (package/activity) on the attached device over adb. No outputSchema is published on the wire. Class fact (live schema): execute-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Read the result in read_android_logcat when the launch's effect is in question — a launch call is not evidence the activity stayed up.
- The activity string is the manifest's own form; take it from inspect_android_apk's component list rather than guessing.

### Near-miss neighbours — when NOT to use this tool

- **`force_stop_android_app (this skill)`** — stops the package. Launching one of its activities is this tool.
- **`observe_browser (this skill)`** — observes a web page in headless Chromium — no Android device involved. Launching an on-device activity is this tool.

### Failure modes

- With no device attached it fails closed with target_unavailable (probed).
- Execute-class default-deny applies without an allow_tools entry, before any device work.

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). launch_android_activity 1/1 PASS: the no-device target_unavailable refusal. REFUSAL-CONTRACT-ONLY coverage: no Android device was attached in the eval environment (verified: primo `adb devices` empty, 2026-12-19), so the suite proves the fail-closed target_unavailable refusal only — behaviour against a live device is unproven by this suite and is not claimed here.

---
## `observe_browser`

Chromium-headless page observation: title, meta, script, link, and form inventory from the serialized DOM

- Provider: `browser` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `url` | string | yes | — |

Worked example (from the tool's probe/eval fixtures):

```json
observe_browser({
  "url": "https://example.com/"
})
```

Suite call args verbatim (observe suite, RUN 2026-12-19). The positive eval is network-dependent — no local HTTP fixture server exists in the eval sandbox — and asserts only stable fields (finding OBS-F1).

### Output and verification

A browser_inventory from headless Chromium over the serialized DOM: title, requested_url echo, meta/script/link/form inventory, chromium exit_code, truncation state, and the DOM's size/hash. Only http:// and https:// URLs are observable. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Assert only stable fields across runs: the page's script inventory changed between the two 2026-12-19 probe runs, so dom_sha256 is volatile evidence (OBS-F1) — never grade or cite it as a page identity.
- A 'chromium returned no DOM' answer is provider_unavailable, not an empty page: report it as an observation failure.

### Near-miss neighbours — when NOT to use this tool

- **`read_android_logcat (this skill)`** — reads an Android device's log over adb. Observing a web page's DOM is this tool.
- **`capture_process (dissect skill)`** — captures an allowlisted local program's output. A web page observation is this tool.

### Failure modes

- Non-http(s) schemes are refused invalid_request before Chromium launches ('only http:// and https:// URLs are observable'; ftp:// and scheme-less inputs give the identical refusal, probed).
- An empty URL is refused invalid_request naming the length bound; a URL containing whitespace is refused invalid_request before any fetch (both probed).
- A syntactically valid URL on a closed loopback port surfaces provider_unavailable 'chromium returned no DOM' instead of an empty inventory (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). observe_browser 5/5 PASS — FULL positive coverage: https://example.com/ inventories as title 'Example Domain', requested_url echoing the input, chromium exit_code 0, no forms, DOM not truncated (dom_sha256 deliberately NOT asserted — OBS-F1 page-content volatility), plus the file-scheme, empty-URL, whitespace-URL, and unreachable-target refusals.

---
## `pull_android_apk`

Pull an installed package's APK(s) off an attached Android device over adb into a validated output directory, hashing the pulled bytes

- Provider: `android` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `output_dir` | string | yes | Output directory under a target root |
| `package` | string | yes | — |
| `serial` | string | no | Device serial; omit only when exactly one device is attached |

Worked example (from the tool's probe/eval fixtures):

```json
pull_android_apk({
  "package": "com.example.bogus",
  "output_dir": "<output directory under a target root>"
})
```

Suite call args (observe suite, RUN 2026-12-19) named package com.example.bogus and a sandbox output dir; with no device attached the call proves the refusal contract below.

### Output and verification

The installed package's APK(s) pulled off the attached device over adb into the validated output directory, with the pulled bytes hashed. No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- The pulled bytes' hash is the artefact's identity — run inspect_android_apk over the pulled file and reconcile its archive hash before citing the pull.
- output_dir must sit under a target root; the pull validates it before any device work.

### Near-miss neighbours — when NOT to use this tool

- **`install_android_apk (this skill)`** — the reverse direction: disk → device. Pulling is device → disk.
- **`inspect_android_apk (this skill)`** — inventories a file already on disk. Getting the package's APK onto disk is this tool.

### Failure modes

- With no device attached it fails closed with target_unavailable and writes nothing (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). pull_android_apk 1/1 PASS: the no-device target_unavailable refusal, with nothing written. REFUSAL-CONTRACT-ONLY coverage: no Android device was attached in the eval environment (verified: primo `adb devices` empty, 2026-12-19), so the suite proves the fail-closed target_unavailable refusal only — behaviour against a live device is unproven by this suite and is not claimed here.

---
## `read_android_logcat`

Read an attached Android device's logcat dump over adb, optionally substring-filtered, with bounded scan and return

- Provider: `android` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `filter` | string | no | Substring a returned line must contain |
| `max_lines` | integer | no | — |
| `serial` | string | no | Device serial; omit only when exactly one device is attached |

Worked example (from the tool's probe/eval fixtures):

```json
read_android_logcat({})
```

Suite call args (observe suite, RUN 2026-12-19): the empty call proves the no-device refusal below; the suite also ran {"serial": "bogus-serial-123", "max_lines": 5}. On a live device, max_lines (1..5000) and an optional substring filter bound the read — minimal schema-valid form shown (all arguments optional).

### Output and verification

The attached device's logcat dump over adb, optionally substring-filtered, with bounded scan and return (max_lines 1..5000). No outputSchema is published on the wire. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- A filtered read proves only that matching lines exist in the bounded window — absence under a filter is not absence from the log.
- Quote lines with their bound (max_lines / filter) so a later reader knows what was not read.

### Near-miss neighbours — when NOT to use this tool

- **`census_android_device (this skill)`** — censuses device facts and comes first. Reading the device's log is this tool.
- **`observe_browser (this skill)`** — observes a web page's DOM. A device's log stream is this tool.

### Failure modes

- With no device attached it fails closed with the same target_unavailable refusal as the census (probed).
- A named but unattached serial is refused by name before any logcat read (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). read_android_logcat 2/2 PASS: the no-device target_unavailable refusal, and the unattached-serial refusal firing before any logcat read. REFUSAL-CONTRACT-ONLY coverage: no Android device was attached in the eval environment (verified: primo `adb devices` empty, 2026-12-19), so the suite proves the fail-closed target_unavailable refusal only — behaviour against a live device is unproven by this suite and is not claimed here.

## Guardrails

- Preconditions: the Android device is attached and censused (census_android_device) before it is operated, and the package or APK in hand is the one the task names — jurisdiction against bacchetta follows this skill's charter section.
- Forbidden: installing or pulling an APK other than the one named, or launching a package the census did not report; reading logcat unbounded (reads are bounded by the call's limits); treating observe_browser's headless Chromium DOM as the device's own browser state.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: installing an APK onto a device, and any act bacchetta's charter reserves to it, stay with their named authorizations; this skill does not widen them.

## Outputs

- Artefacts: the Android readings and acts of record — the adb device census, static APK inventories, install and pull results, launch and force-stop results, bounded logcat reads, and headless-Chromium DOM observations.
- Homes: the calling lane's record home; this skill writes nothing of its own; pulled APKs land in the output directory named by the call, the device and its originals otherwise unmodified except by the named install/launch acts.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: the census reconciles against the device as attached; an install or pull is verified by the package's presence as the tools report it.
- Failure output: the tool's refusal verbatim, naming the target it failed on
