# Skill Card: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android

## Description: Operate an attached Android device and its artefacts with fathom: census the device over adb, statically inventory APK files, install and pull APKs, launch and force-stop packages, read bounded logcat, and observe web pages in headless Chromium. Covers 8 fathom tools, each with a full section (call shape, worked example, verification, near-miss neighbours, failure modes). Use when an Android device must be censused or operated through fathom, an APK must be inventoried, installed, or pulled, an app must be launched or force-stopped, a device's logcat must be read, or a web page's DOM must be observed. Trigger keywords: census_android_device, force_stop_android_app, inspect_android_apk, install_android_apk, launch_android_activity, observe_browser, pull_android_apk, read_android_logcat, adb, APK inventory, logcat, headless Chromium DOM.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Operate an attached Android device and its artefacts with fathom: census the device over adb, statically inventory APK files, install and pull APKs, launch and force-stop packages, read bounded logcat, and observe web pages in headless Chromium.

## Requirements / Dependencies:

- fathom 0.9.9 served with the observe profile (core,observe)
- Execute-class tools (install, launch, force-stop) require allow_tools entries (default-deny)
- An attached Android device over adb for the six device tools (serial required unless exactly one device is attached)
- Network access for observe_browser's page loads
- scripts/: none — this family's workflows are direct fathom tool calls; no script-shaped helper exists, and none is stubbed
- references/live-schema.md and references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Quoting a package name or device facts the tools never returned (manifest unknown, no-device refusal)

**Mitigation:** The skill names the honest-unknown and fail-closed contracts per tool; both branches are graded evals

**Risk:** Dropping an unattached serial and silently operating on a different attached device

**Mitigation:** The by-name serial refusal is named as terminal in the skill and graded as an adversarial eval

**Risk:** Citing observe_browser's dom_sha256 as a page identity despite its measured volatility (OBS-F1)

**Mitigation:** The skill restricts browser claims to stable fields and names OBS-F1 in the tool section and workflow

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- [references/touch-map.md](references/touch-map.md)
- SKILL.md sections cited in references; fathom eval suite observe.json (fathom-evals/1.1) RUN 2026-12-19, 82/82 PASS (fathom-skill-layer record)
- skill:§`census_android_device`
- file:references/ground-truth.md
- skill:§`read_android_logcat`
- skill:§`inspect_android_apk`
- skill:§`install_android_apk`
- skill:§`launch_android_activity`
- skill:§`force_stop_android_app`
- skill:§`pull_android_apk`
- skill:§`observe_browser`

## Skill Output:

**Output Type(s):** Device census facts (release, build id, SDK, ABI, boot state), APK inventories (archive hash, ZIP entries, contents classes, manifest decode or honest unknown), Install/launch/force-stop outcomes, confirmed on-device, Pulled APK files with hashes; bounded logcat excerpts; browser DOM inventories

**Output Format:** Tool envelopes (JSON) plus pulled APK files under a target root, each reconciled by hash

## Evaluation Summary:

Benchmark verdict: PASS (full report: BENCHMARK.md)

| Dimension | Score | Band | Basis |
|---|---|---|---|
| Security | 100.0% | PASS | security (1 graded eval) |
| Correctness | 100.0% | PASS | accuracy (3 graded evals) |
| Discoverability | N/A | N/A | skill_execution N/A (no graded eval declares this signal) |
| Effectiveness | 100.0% | PASS | goal_accuracy (2 graded evals); behavior_check (2 graded evals) |
| Efficiency | N/A | N/A | skill_efficiency N/A (no graded eval declares this signal); token_efficiency N/A (tokens not recorded for both arms) |

| Tier | Purpose | Status | Evidence |
|---|---|---|---|
| 1 | Schema and cross-field validation of the eval set | PASSED | validate_evals.py: 10 evals, 0 findings (schema + cross-field checks) |
| 2 | Within-set quality checks: near-duplicate questions, identical ground truth | PASSED | tier2_checks (validate_evals.tier2_checks): 0 findings |
| 3 | Graded runs scored from result records against grade sheets | PASS — 4 graded run(s), 4 PASS | graded evals: ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android__apk-inventory__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android__apk-non-zip__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android__browser-example-domain__generic, ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android__browser-file-scheme__generic |

## Skill Version: sha256:da93d27633ee (content hash of SKILL.md)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing (the skill.oms.sig analogue) waits for the estate root ceremony; this card records status only and asserts no signature.

## Evaluation Agents Used:

- Executor: executor agent (C11 regen tranche)
- Grader: grader agent (C11 regen tranche) — provisional, no human-agreement figure on record (STANDARDS §4.3)
