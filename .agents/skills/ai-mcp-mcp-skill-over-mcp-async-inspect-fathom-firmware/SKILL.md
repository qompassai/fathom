---
name: ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-firmware
description: >-
  Inspect firmware images and EVM bytecode with fathom: whole-image format/signature/entropy inspection, the header-validated region map, extraction of validated regions with a sha256 manifest, and offline EVM dispatcher/selector inference. Covers 4 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `extract_firmware_regions`, `inspect_evm_bytecode`, `inspect_firmware`, `list_firmware_regions`. Use when a firmware image must be inspected or its regions mapped or extracted, or a blob of EVM bytecode (inline hex or a file) must be scanned for its dispatcher and inferred function selectors. Trigger keywords: extract_firmware_regions, inspect_evm_bytecode, inspect_firmware, list_firmware_regions, firmware regions, entropy profile, EVM bytecode, function selectors, PUSH4 dispatcher.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - extract_firmware_regions
    - inspect_evm_bytecode
    - inspect_firmware
    - list_firmware_regions
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom firmware and EVM inspection — image inspection, region map, region extraction, bytecode selectors

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

The firmware flow is inspect → map → extract, and each step's honesty rule is the next step's safety: `inspect_firmware` is signature-level only (status partial by construction; filesystem contents stay an unknown), `list_firmware_regions` header-validates regions and names the rejected and unbounded candidates with reasons instead of dropping them, and only validated regions are extraction candidates for `extract_firmware_regions`. All four tools in this family — including `inspect_evm_bytecode`, the offline EVM leg — carry FULL positive coverage in the eval suite: this is the observe pack's fully exercised family. Two volatility facts bind citations: extract's manifest_sha256 binds the absolute output path (OBS-F3), and EVM argument inference is an unknown by design (SPEC 9.4 scaffold) — selectors are dispatcher candidates, never typed signatures.

## The workflow — how the family composes

1. **`inspect_firmware` first**: firmware_image (sha256 + size), firmware_format, embedded-signature hits with offsets, entropy profile. Status is partial by construction — no extraction is performed and filesystem_contents stays an unknown, so never present an inspect as evidence of contents. A zero-byte image is a valid target (size 0, empty-stream sha256, format 'unknown'); 'unknown' is the honest answer, not a failure to retry with a guessed format.
2. **`list_firmware_regions`** maps the image: header-validated regions (uImage, device tree, squashfs, ELF, TRX, tar, cpio, zip) with derived extents, plus rejected and unbounded candidates with their reasons. validated_bytes against the file size states how much of the image the map accounts for — quote both. A file with no validated regions answers successfully with regions_total 0; that is a successful empty answer, not an error.
3. **`extract_firmware_regions`** writes only the validated regions into an output dir under a target root (an outside-roots output refuses access_denied and nothing is written there), answering files_written / bytes_written / refused with a sha256 manifest in which refused candidates are named, never silently dropped. A zero-byte image extracts zero regions successfully. Reconcile the manifest against step 2's map: every validated region extracted or refused-by-name. OBS-F3: manifest_sha256 binds the absolute output path, so identical extractions into different directories hash differently — compare per-file hashes across directories, never manifest hashes.
4. **`inspect_evm_bytecode`** is the offline leg, independent of the image flow: exactly one input form (bytecode hex, optional 0x prefix, or a target file) — both or neither refuses invalid_request. The answer is size + sha256, the PUSH4 dispatcher sites, and selector candidates (selector, offset, followed_by_eq). Zero selectors on a creation stub is an honest empty inference (status partial). Argument inference stays an unknown by design: cite selectors as candidates with their offsets, never as typed function signatures.

Refusals in this family are named and specific (unsupported_target for empty/non-hex bytecode, target_unavailable for unresolvable paths) — read them as the contract, and do not route around them by re-encoding the input.

## `extract_firmware_regions`

Extract every header-validated region of a firmware image into an output directory under a target root, with a sha256 manifest; rejected and unbounded candidates are named in the manifest as refused, never written

- Provider: `firmware` · class: `observe` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `output_dir` | string | yes | Output directory under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
extract_firmware_regions({
  "target": "<firmware image under a target root>",
  "output_dir": "<output directory under a target root>"
})
```

Suite call args (observe suite, RUN 2026-12-19) used the zip-known fixture as target and a sandbox output dir; the ground truth below cites that run's exact counts.

### Output and verification

Writes every header-validated region of the image into the output dir, answering with files_written / bytes_written / refused counts and a sha256 manifest; rejected and unbounded candidates are named in the manifest as refused, never written. NOTE (OBS-F3): manifest_sha256 binds the absolute output path, so identical extractions into different directories hash differently — the value is path-volatile, only its presence is stable. Class fact (live schema): observe-class — default-deny without an allow_tools config entry naming the tool; the class check precedes argument validation, so an access_denied answer is a policy fact, not an argument error.

Verify:
- Reconcile the manifest against list_firmware_regions on the same image: every validated region extracted or refused-by-name, nothing unaccounted.
- Never compare manifest_sha256 across different output directories (OBS-F3); compare per-file hashes instead.

### Near-miss neighbours — when NOT to use this tool

- **`list_firmware_regions (this skill)`** — identifies and validates regions without writing. Extracting them is this tool.
- **`inspect_firmware (this skill)`** — format, signatures, entropy — no extraction. Region extraction is this tool.

### Failure modes

- An output_dir outside every configured target root is refused access_denied with the target-roots remediation, and nothing is written there (probed).
- A zero-byte image is NOT an error: it extracts zero regions successfully (files_written 0, bytes_written 0, regions_total 0, status complete, probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). extract_firmware_regions 3/3 PASS — FULL positive coverage: the zip-known fixture's one validated zip region written (files_written 1, bytes_written 625, refused 0, sha256 manifest present; manifest_sha256 normalized in-suite per OBS-F3), the zero-byte image's honest zero-region extraction, and the outside-roots output refusal.

---
## `inspect_evm_bytecode`

Offline EVM bytecode: dispatcher scan and inferred function selectors

- Provider: `evm` · class: `read` ·
  profile packs: `observe` (and `full`)
- Annotations: readOnlyHint=true,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `bytecode` | string | no | Hex bytecode, optional 0x prefix |
| `target` | string | no | Or a file under a target root |

Worked example (from the tool's probe/eval fixtures):

```json
inspect_evm_bytecode({
  "bytecode": "0x6080604052348015600e575f5ffd5b50600160002001"
})
```

Suite call args (observe suite, RUN 2026-12-19): this 22-byte creation stub is the suite's no-selectors positive, reproduced verbatim. The suite's dispatcher positive used a 226-byte inline runtime bytecode carried in the suite file itself (its digest excerpt truncates the hex, so it is not reproduced here). Exactly one of bytecode / target per call.

### Output and verification

An evm_bytecode finding: size and sha256 of the supplied bytecode, the PUSH4 dispatcher sites, and the inferred function selectors (selector, offset, followed_by_eq) — argument inference stays an unknown by design (SPEC 9.4 scaffold). The file form (target) reads the file's bytes as bytecode. Read-class (live schema). No outputSchema is published on the wire.

Verify:
- Selectors are dispatcher candidates with their PUSH4 offsets — cite them as candidates, and never quote inferred argument types: argument inference is an unknown by design.
- Zero selectors on a creation stub is an honest empty inference (status partial), not a failed scan.

### Near-miss neighbours — when NOT to use this tool

- **`inspect_firmware (this skill)`** — firmware image format/signatures/entropy. EVM bytecode dispatcher analysis is this tool.
- **`mono_enum (mono skill)`** — managed-runtime metadata census. Offline EVM selector inference is this tool.

### Failure modes

- Empty bytecode is refused unsupported_target 'bytecode is empty'; non-hex input is refused unsupported_target naming the well-formedness rule (an odd-length hex string gives the identical refusal) — both probed.
- Supplying both bytecode and target, or neither, is refused invalid_request: exactly one input form is allowed (probed).
- An unresolvable target file is refused target_unavailable (probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). inspect_evm_bytecode 8/8 PASS — FULL positive coverage (the deepest set in this pack): the 226-byte dispatcher yields exactly two candidates (0x06fdde03 name() at PUSH4 offset 33, 0x095ea7b3 approve(address,uint256) at offset 44, both followed_by_eq; size 226, sha256 cited in the suite), the no-selector creation stub's honest empty inference, the file-input form, and the empty / bad-hex / both-inputs / neither-input / missing-target refusals.

---
## `inspect_firmware`

Firmware inspection: header/format detection, embedded-filesystem signature scan, entropy profile (no extraction)

- Provider: `firmware` · class: `read` ·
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
inspect_firmware({
  "target": "<firmware image under a target root>"
})
```

Suite call args (observe suite, RUN 2026-12-19) used the zip-known fixture as target; the ground truth below cites that run's exact values.

### Output and verification

A signature-level inspection: firmware_image (sha256 + size), firmware_format, embedded-signature hits with offsets, and an entropy profile. No extraction is performed; filesystem_contents stays an unknown, hence status partial. A zero-byte image is a valid target: size 0, the empty-stream sha256, format 'unknown'. Read-class (live schema). No outputSchema is published on the wire.

Verify:
- Status is partial by construction — signature-level facts only; never present an inspect as evidence of filesystem contents.
- Format 'unknown' on an empty or unmatched image is the honest answer, not a failure to retry with a guessed format.

### Near-miss neighbours — when NOT to use this tool

- **`list_firmware_regions (this skill)`** — header-validates the image's regions with extents. Whole-image format/signatures/entropy is this tool.
- **`inspect_android_apk (android skill)`** — an APK's ZIP inventory + manifest. A firmware image's inspection is this tool.

### Failure modes

- An unresolvable target path is refused target_unavailable ('cannot be resolved', probed).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). inspect_firmware 3/3 PASS — FULL positive coverage: the zip-known fixture inspects as firmware_format 'zip' (625 bytes, exact sha256, zip signatures at offsets 0/53/373, entropy 6.2789 bits/byte, status partial), the zero-byte image's honest 'unknown' inspection, and the missing-file refusal.

---
## `list_firmware_regions`

Firmware region identification: header-validated regions (uImage, device tree, squashfs, ELF, TRX, tar, cpio, zip) with derived extents, plus rejected and unbounded candidates with reasons (no extraction)

- Provider: `firmware` · class: `read` ·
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
list_firmware_regions({
  "target": "<firmware image under a target root>"
})
```

Suite call args (observe suite, RUN 2026-12-19) used the zip-known fixture as target; the ground truth below cites that run's exact region.

### Output and verification

The image's header-validated regions (uImage, device tree, squashfs, ELF, TRX, tar, cpio, zip) with derived extents, plus rejected and unbounded candidates with reasons. No extraction. A file with no validated regions answers successfully with regions_total 0 and an empty list. Read-class (live schema). No outputSchema is published on the wire.

Verify:
- Only validated regions are extraction candidates for extract_firmware_regions — rejected/unbounded candidates carry their reasons and are not silently dropped.
- validated_bytes against the file size tells you how much of the image the region map accounts for; quote both.

### Near-miss neighbours — when NOT to use this tool

- **`extract_firmware_regions (this skill)`** — writes the validated regions out. Listing them is this tool, and it comes first.
- **`inspect_firmware (this skill)`** — whole-image format/signatures/entropy. The region map is this tool.

### Failure modes

- An unresolvable target path is refused target_unavailable (the family's shared resolution refusal; probed for the sibling firmware tools).

### Proof

Proof: fathom eval suite observe.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 82/82 PASS (primo mirror `evals/suites/observe.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-observe.json`). list_firmware_regions 2/2 PASS — FULL positive coverage: the zip-known fixture header-validates as exactly one zip region spanning the whole 625-byte file (offset 0, validated, 3-entry central directory; validated_bytes equals the file size), and a plain-text file's successful zero-region answer.

## Guardrails

- Preconditions: the firmware image or EVM blob is staged as data and inspected offline — nothing in this family executes target code.
- Forbidden: extracting a region the header validation did not validate — extraction follows the validated region map only; presenting an inferred EVM selector as a confirmed function identity (selectors are inferred from the PUSH4 dispatcher and named as inference); writing regions without the sha256 manifest.
- Stop conditions: the fathom surface is not live (fathom NOT-RUNNING is a fleet act, named, not worked around), or the target is not the artefact the task names — stop and name it
- Owner-escalation acts: none in the read path; writes or extraction beyond the census belong to their own skills and authorizations

## Outputs

- Artefacts: the firmware readings — whole-image format, signature, and entropy inspection; the header-validated region map; extracted validated regions with a sha256 manifest; and offline EVM dispatcher and selector inference.
- Homes: the calling lane's record home; this skill writes nothing of its own; extracted regions land in the output directory named by the call with their manifest.
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: every extracted region verifies against the manifest's sha256 and the region map's declared spans; the entropy and signature readings quote the image bytes as inspected.
- Failure output: the tool's refusal verbatim, naming the target it failed on
