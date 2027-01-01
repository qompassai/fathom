# Hypnosis Master blocks (reference annex)

Moved verbatim from SKILL.md (2026-12-24, maintenance-suite SKILL_TOO_LONG cure). The section below is the original text, unedited.
## Hypnosis Master blocks (2026-12-19 fold-back)

**(a) XOR-obfuscated UnityFS bundles (`.je` family).**
Census asset paths from the title's FileLogs/DependLogs;
**never call `env.container`** on this family. Decrypt
with fathom's `decrypt_xor_unityfs_set` (known-plaintext
recovery; supply `key_hex` only when a key of record
exists). Non-bundle files in the target tree are refused
by name — that refusal is the classifier working, not a
failure. Reconcile on two numbers and do not conflate
them: the rung's UnityFS declared-size verification per
file, and the parse-side object count from the extraction
driver (Hypnosis Master: 7,608/7,608 decrypted; 120,783
objects/holding by driver parse).

**(b) Typetree export naming.** Name typetree exports
(bundle + serialized-file index + path_id). A bundle may
carry multiple SerializedFiles whose path_id spaces
overlap; (bundle + path_id) filenames collide and
silently overwrite. Proven on Hypnosis Master: exactly 9
duplicate path_ids in 1 bundle cost 9 of 11,687 typetree
JSONs — files lost, objects and bundle grain intact.
Verify a shortfall's cause before re-running anything:
the count delta was filename collision, not parse loss.

**(c) Holdings re-census + archive-carrier rule.**
Re-census the holdings at stage start; an archive is a
source only after hash-equivalence. Holdings change
between screen and extraction. If a loose tree is gone
and an archive carrier survives, sift-list it and prove
it file-for-file hash-identical to a surviving holding
before extracting from it (Hypnosis Master A267: 3,835
common, 0 diffs vs B510). Files that existed only in the
lost tree are named shortfalls in the stage record —
never silently dropped, never reconstructed by guess.
(Hypnosis Master shortfall of record: the A267-only
player saves `Slot1.es3` / `BaseConf.es3`, in no surviving
carrier, unrecoverable; nil consequence for game data.)

**(d) Dependency-closure caution.** A dependency list
proves closure, not binding. Shared-pool controller
templates make dependency lists identical across
characters and inclusive of other characters' assets
(Hypnosis Master: the four Student controllers' closures
include other characters' SX animations). Participation,
binding, or §3-relevant claims require direct field/graph
evidence; a closure line is never that evidence.

**(e) TextAsset payloads are exported verbatim — never
through a text decode.** The extraction driver's `.txt`
export of `m_Script` as UTF-8 with replacement is lossy
for binary TextAssets and it bit twice on this title:
the `HotUpdateScripts` hot-update blob (1,518,096 B) had
to be re-dumped raw from the bundles before it could be
decrypted and decompiled, and the S5 Localization table
(1,371 rows) had to be rebuilt from raw bundle bytes
because the seat's `.txt` export was byte-corrupt. Cure
of record for every future driver: export binary
`m_Script` / TextAsset payloads verbatim (raw bytes, or a
`.bin` beside any text rendering); a payload that is not
provably text is never written through a lossy decode.
This cure is also filed as a scoped brief in the
Hypnosis Master consolidation manifest.

