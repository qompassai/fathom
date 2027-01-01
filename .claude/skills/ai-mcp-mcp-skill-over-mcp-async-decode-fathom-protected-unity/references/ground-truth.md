# Ground truth — protected Unity family (games-remainder)

- Fathom eval suite (fathom-evals/1.1), games-remainder suite RUN
  2026-12-19 against fathom 0.9.9 (primo mirror
  `evals/suites/games-remainder.json`, branch
  `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-games-remainder.json`): 408 evals,
  408/408 PASS. Per tool: decode_mhy1_container 4/4,
  decode_mhy1_payload 4/4, decode_protected_metadata 4/4,
  extract_unity_media_objects 4/4, inspect_mhy1_container 4/4,
  inspect_protected_bundle 4/4.
- Happy-path proven: extract_unity_media_objects on the harvested
  Fixture_Data directory (status complete, unity_media_extract
  finding, coverage examined 2 / total 2, exhaustive false as
  probed) — AudioClip bytes verbatim, AnimationClip curves as
  JSON, Texture2Ds census-only.
- CONTRACT-ONLY (stated plainly): the mhy1 trio
  (inspect_mhy1_container, decode_mhy1_container,
  decode_mhy1_payload), inspect_protected_bundle, and
  decode_protected_metadata have NO fixture in the suite — no
  .blk, no MPAB1/MPSC1 bundle, and no repacked metadata exists —
  so their proven coverage is the refusal contracts only
  (unsupported_target '.blk target' / magic refusal naming
  706c61696e; the 'literal chain' stage refusal with no partial
  output). Their happy paths are unproven and this skill does not
  claim them.
- Decoder provenance of record: decode_mhy1_container routes
  through the operator-configured ooz decoder;
  decode_mhy1_payload decodes in-process with the estate Kraken
  decoder and consults nothing external.
