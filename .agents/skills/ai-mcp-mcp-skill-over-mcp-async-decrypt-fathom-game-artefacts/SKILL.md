---
name: ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-game-artefacts
description: >-
  Decrypt protected game artefacts with fathom: census an IL2CPP crypto construction into an evidenced fathom-crypto-construction/1 spec, decrypt Rijndael blob sets under a confirmed spec, and decrypt repeating-XOR UnityFS sets with known-plaintext key recovery — every output mechanically verified before it lands. Covers 3 fathom tools with a full section each (call shape, worked example, verification, near-miss neighbours, failure modes): `census_il2cpp_crypto`, `decrypt_blob_set`, `decrypt_xor_unityfs_set`. Use when an IL2CPP title's asset encryption must be evidenced into a spec, a blob set must be decrypted under a confirmed spec, or a set of XOR-carried (.je-class) UnityFS bundles must be decrypted. Trigger keywords: census_il2cpp_crypto, decrypt_blob_set, decrypt_xor_unityfs_set, fathom-crypto-construction, IL2CPP crypto, Rijndael, XOR UnityFS, .je.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: fathom-skill-layer
  content_label: sfw
  covers_tools:
    - census_il2cpp_crypto
    - decrypt_blob_set
    - decrypt_xor_unityfs_set
  generated_from: live tools/list (fathom 0.9.9) + operator enrichment, 2026-12-19
---

# Fathom decryption — IL2CPP crypto constructions, spec-driven blob sets, XOR UnityFS sets

> Folded family skill (Owner ruling 2026-12-19: folding over
> proliferation). Coverage is per tool — every tool below carries its
> own full section, and the layer's coverage index maps each tool to
> this skill. Generated from the tools' live schemas (fathom 0.9.9,
> tools/list of 2026-12-19) plus reviewed operator enrichment. Where
> this file and the live server disagree, the live server wins —
> re-derive with `session_info` and a fresh tools/list.

Decryption here is a two-door system and the doors are not interchangeable. Door one: census_il2cpp_crypto evidences a construction and emits a spec — complete=true only when every element is evidenced, otherwise the spec is a REPORT with a missing list, and it decrypts nothing. decrypt_blob_set consumes only a confirmed spec, validates it before touching any file, and verifies every output against the UnityFS classifier. Door two: decrypt_xor_unityfs_set needs no spec — its key is recovered from the bundles' own known plaintext and verified the same mechanical way. In both doors a file failing verification is refused by name and written nowhere; the deterministic manifest at the output root is the evidence.

## The workflow — how the family composes

1. **Spec before decryption, always**: run `census_il2cpp_crypto` over the title's il2cpp-index with the GameAssembly binary, global-metadata, and Resources-carrying assets file supplied as evidence inputs. Read the emitted spec's `complete` flag and missing list: complete=false means the construction is NOT evidenced — the spec is a report, and step 2 is forbidden for it.
2. **`decrypt_blob_set`** only under a confirmed (complete) spec: the tool validates the spec before resolving or touching the target (an incomplete/malformed spec is a whole-call refusal naming the failing element), assembles key/IV from the spec's ordered parts, decrypts Rijndael-CBC/PKCS7, and lands each output at the mirrored path with a .bundle suffix ONLY when the UnityFS verification passes (magic at 0, declared size == decrypted length). Read decryption-manifest.json as the result.
3. **`decrypt_xor_unityfs_set`** for the XOR carrier class: key recovered per set from known plaintext (UnityFS signature, format-word zero bytes, player-version anchor; periods up to 18), or supplied via key_hex to skip recovery; plain files carry through byte-identical; unrecoverable or unverifiable files are refused by name in xor-decryption-manifest.json.
4. **Originals are never modified** by either verb; all writes are the mirrored outputs plus the manifest.

Routing: an encrypted_looking file from the asset census is not automatically either class — the IL2CPP construction census (door one) or the XOR carrier evidence decides which door, and guessing a door is how unverified bytes get landed.

## `census_il2cpp_crypto`

IL2CPP crypto-construction census over a title's indexed IL2CPP artefacts (an il2cpp-index JSON target): locates non-framework types holding a cipher object (RijndaelManaged/Aes-class field) together with const string fragments, then, with the GameAssembly binary, global-metadata and a Resources-carrying assets file supplied, evidences the full construction: cipher parameter setters proven by solving the metadata vtable slots against the native virtual-call offsets, key/IV string assembly (Resources.Load + String.Concat over a MonoBehaviour's serialized strings and the consts) closed by length arithmetic and a unique serialized string pair. Emits a fathom-crypto-construction/1 spec; any element it cannot fully evidence is named in the spec's missing list with complete=false, and the spec is then a report, not a decrypt input. Decrypts nothing

- Provider: `game` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `assets` | string | no | Optional loose serialized assets file carrying Resources payloads, under a configured target root |
| `binary` | string | no | Optional GameAssembly PE under a configured target root, for the bounded native-body scan |
| `detail` | string (enum: summary, complete) | no | Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result. |
| `metadata` | string | no | Optional global-metadata.dat under a configured target root, for vtable slot attribution |
| `page` | integer | no | Zero-based page of the findings array to return, with 'page_size'. |
| `page_size` | integer | no | Findings per page when 'page' or 'page_size' is given (default 50). |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
census_il2cpp_crypto({
  "target": "<il2cpp-index JSON under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no indexed IL2CPP artefact set with a crypto construction exists in the fixture tree; the graded leg (target the unity-data-dir Fixture_Data) grades the tool's contract behaviour on an unindexed target. The construction-evidencing shape is the live schema's contract. Example args are the minimal schema-valid form; binary/metadata/assets are the optional evidence inputs the schema names.

### Output and verification

IL2CPP crypto-construction census over a title's indexed IL2CPP artefacts: locates non-framework types holding a cipher object (RijndaelManaged/Aes-class field) with const string fragments, then — with GameAssembly binary, global-metadata, and a Resources-carrying assets file supplied — evidences the full construction (cipher parameter setters proven via metadata vtable slots against native virtual-call offsets; key/IV assembly via Resources.Load + String.Concat closed by length arithmetic and a unique serialized string pair). Emits a fathom-crypto-construction/1 spec; any element not fully evidenced is named in the spec's missing list with complete=false — then the spec is a report, not a decrypt input. Decrypts nothing.

Verify:
- Read complete and the missing list before using a spec anywhere: they are the census's verdict on its own evidence.
- Check the length arithmetic closure (key/IV lengths at the spec's sizes) — an unclosed construction is named missing, not assumed.

### Near-miss neighbours — when NOT to use this tool

- **`decrypt_blob_set`** — decrypts a blob set under a CONFIRMED (complete) spec. This census produces and evidences the spec; it decrypts nothing.
- **`decrypt_xor_unityfs_set`** — the repeating-XOR carrier class, key recovered from known plaintext — no IL2CPP construction involved. Rijndael constructions are this tool's spec + decrypt_blob_set.

### Failure modes

- A spec with complete=false is a report, never a decrypt input: feeding it to decrypt_blob_set is refused there and must not be routed around here.
- Without the binary/metadata/assets evidence inputs, setters and key assembly cannot be evidenced — the missing list names them rather than the census guessing the construction.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). census_il2cpp_crypto 4/4 PASS: the contract leg on the unindexed target, plus the missing-target, wrong-format, and malformed-args legs. Contract-only coverage: no IL2CPP crypto fixture (indexed artefacts + GameAssembly + metadata + assets) exists; only contract behaviour was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `decrypt_blob_set`

Decrypt a whole blob set (a tree, or one file) under a CONFIRMED fathom-crypto-construction/1 spec supplied as the spec argument: Rijndael CBC with PKCS7 padding at the spec's key/block sizes, key and IV assembled from the spec's ordered parts. The spec is validated before any file is touched: an incomplete or malformed spec is a whole-call refusal naming the failing element. Every output is verified mechanically (UnityFS magic at offset 0 and the header's declared bundle size equal to the decrypted length exactly, via the census classifier); a file failing decryption or verification is refused by name, written nowhere, and named in the deterministic decryption-manifest.json at the output root (per-file action, declared size, output SHA-256), which is also the verb's evidence finding. Outputs are written to the mirrored relative path with a .bundle suffix; originals are never modified; the spec (key material) is never copied into the output tree

- Provider: `game` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `output_dir` | string | yes | Output directory under a configured target root |
| `spec` | object | yes | A complete fathom-crypto-construction/1 construction spec object |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
decrypt_blob_set({
  "output_dir": "<output dir under a target root>",
  "spec": "<confirmed fathom-crypto-construction/1 spec object>",
  "target": "<blob file or tree under a target root>"
})
```

Suite contract eval (games-remainder, RUN 2026-12-19): no crypto spec+blob-set fixture exists; the graded legs are the contract — an empty spec {} against the unity-nonbundle stand-in refuses on spec validation, and the spec-before-target leg proves validation precedes target resolution. Example spec is the suite's own {} (the refusal case); a real call carries a complete spec from census_il2cpp_crypto.

### Output and verification

Decryption of a whole blob set (tree or one file) under a CONFIRMED fathom-crypto-construction/1 spec: Rijndael CBC with PKCS7 at the spec's key/block sizes, key and IV assembled from the spec's ordered parts. Every output is verified mechanically (UnityFS magic at offset 0 and the header's declared bundle size equal to the decrypted length exactly, via the census classifier). Outputs land at the mirrored relative path with a .bundle suffix; the deterministic decryption-manifest.json at the output root is the evidence finding. Originals are never modified.

Verify:
- Reconcile the manifest per file: decrypted+verified with output SHA-256, or refused by name — the decrypted count alone is not the result.
- Verify each landed .bundle classes plain_unityfs (magic at 0, declared size == length) before routing it to bundle tools.

### Near-miss neighbours — when NOT to use this tool

- **`census_il2cpp_crypto`** — evidences and emits the spec (complete=true required). Decryption under the spec is this tool.
- **`decrypt_xor_unityfs_set`** — repeating-XOR UnityFS sets with key recovery. A Rijndael construction with a confirmed spec is this tool.

### Failure modes

- An incomplete or malformed spec is a whole-call refusal naming the failing element, raised BEFORE any file is touched — there is no partial decryption under a bad spec.
- A file failing decryption or the UnityFS verification is refused by name, written nowhere, and named in the manifest — never landed unverified.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). decrypt_blob_set 4/4 PASS: the spec-validation contract (incomplete/malformed spec refused by name, validated before the target is resolved), plus the wrong-format and malformed-args legs. Contract-only coverage: no confirmed-spec + blob-set fixture exists; only the spec-validation contract was graded — this proof claims the graded refusal/availability contract only, not a positive run.

---
## `decrypt_xor_unityfs_set`

Decrypt a whole repeating-XOR UnityFS bundle set (the .je carrier class): the key is recovered per set from the bundles' own known plaintext  --  the UnityFS signature, the format word's zero high bytes and the player-version string anchor every key slot for periods up to 18  --  and every candidate is verified mechanically (revision string printable and NUL-terminated, flags inside the documented ArchiveFlags space, and the decrypted bytes classing plain_unityfs: magic at offset 0 and the header's declared bundle size equal to the decrypted length exactly). An operator-supplied key_hex skips recovery. Files already classing plain_unityfs are carried through byte-identical; a file whose key cannot be recovered or whose decryption fails verification is refused by name, written nowhere, and named in the deterministic xor-decryption-manifest.json at the output root (per-file action, key period, recovered-key SHA-256, declared size, output SHA-256), which is also the verb's evidence finding. Outputs are written to the mirrored relative path with a .bundle suffix; originals are never modified; the recovered key itself is never written to the output tree (its SHA-256 and period only). The AssetBundle container map is never consulted for this title family  --  it spins indefinitely on the proving title, and the family's asset paths are censused from the title's FileLogs/DependLogs listings instead

- Provider: `game` · class: `observe` ·
  profile packs: `games` (and `full`)
- Annotations: readOnlyHint=false,
  destructiveHint=false,
  openWorldHint=false — hints, not
  guarantees; the failure modes below are the contract.

### Call

| Argument | Type | Required | Description |
|---|---|---|---|
| `key_hex` | string | no | Optional explicit repeating-XOR key as hex; skips known-plaintext recovery |
| `max_period` | integer | no | Optional recovery bound for the key period (default 18, the anchor-covered span; longer periods need key_hex) |
| `output_dir` | string | yes | Output directory under a configured target root |
| `target` | string | yes | Path under a configured target root |

Worked example (from the tool's probe/eval fixtures):

```json
decrypt_xor_unityfs_set({
  "output_dir": "<output dir under a target root>",
  "target": "<XOR-carried UnityFS bundle file or tree under a target root>"
})
```

Eval fixture (games-remainder, RUN 2026-12-19): the primary leg runs the set decryption over the unity-nonbundle stand-in target and grades the honest per-file outcome (no key recoverable from non-bundle bytes — refused by name in the manifest, nothing written); key recovery itself is anchored on real UnityFS known plaintext per the schema contract.

### Output and verification

Decryption of a whole repeating-XOR UnityFS bundle set (the .je carrier class): the key is recovered per set from the bundles' own known plaintext (UnityFS signature, the format word's zero high bytes, the player-version string anchor every key slot, periods up to 18; max_period and key_hex are the operator overrides — a supplied key_hex skips recovery) and every candidate is verified mechanically (revision printable and NUL-terminated, flags inside the documented ArchiveFlags space, decrypted bytes classing plain_unityfs with declared size == length exactly). Plain files carry through byte-identical; failures are refused by name, written nowhere, and named in the deterministic xor-decryption-manifest.json. Originals are never modified.

Verify:
- Read the manifest's per-file action and the key period used; a carried-through plain file must hash byte-identical to its source.
- Confirm every decrypted output classes plain_unityfs before bundle work — the manifest's verification is the gate.

### Near-miss neighbours — when NOT to use this tool

- **`decrypt_blob_set`** — Rijndael-CBC sets under a confirmed crypto-construction spec. Repeating-XOR carriers are this tool.
- **`census_asset_tree (games census skill)`** — classes files incl. encrypted_looking. Classing is not decrypting; the XOR set decryption is this tool.

### Failure modes

- A file whose key cannot be recovered, or whose decryption fails verification, is refused by name and written nowhere — a guessed key is never landed.
- A candidate key passing some anchors but failing the plain_unityfs classification is rejected; partial anchor agreement is not a decryption.

### Proof

Proof: fathom eval suite games-remainder.json (fathom-evals/1.1), RUN 2026-12-19 against fathom 0.9.9 — 408/408 PASS (primo mirror `evals/suites/games-remainder.json`, branch `pax/fathom-evals-20261219`; results `evals/results/2026-12-19-0.9.9-games-remainder.json`). decrypt_xor_unityfs_set 4/4 PASS: the primary leg's honest manifest outcome on the stand-in target, the honest wrong-format answer, and the missing/malformed legs.

## Guardrails

- Preconditions: the artefact set is in hand and, for blob-set decryption, the fathom-crypto-construction/1 spec is confirmed from this title's own census evidence before any decryption runs.
- Forbidden: decrypting under an assumed or carried-over spec — the construction is censused into evidence first; recovering an XOR key from fewer known-plaintext bytes than the key length the set requires; landing any output that has not been mechanically verified.
- Stop conditions: the spec does not confirm, the key does not verify, or a decrypted output fails its mechanical check — stop and name it; unverified plaintext is never landed.
- Owner-escalation acts: censusing a new crypto construction class beyond the evidenced families stays a separate RE act under its own authorization.

## Outputs

- Artefacts: the evidenced crypto-construction spec (fathom-crypto-construction/1), the decrypted Rijndael blob sets, and the decrypted XOR UnityFS sets.
- Homes: the calling lane's record home; this skill writes nothing of its own
- Formats: the fathom tools' own result shapes, with counts, addresses and hashes quoted exactly as returned
- Verification: every decrypted output is mechanically verified before it lands (format identities and known-plaintext checks quoted with the result).
- Failure output: the tool's refusal verbatim, naming the target it failed on
