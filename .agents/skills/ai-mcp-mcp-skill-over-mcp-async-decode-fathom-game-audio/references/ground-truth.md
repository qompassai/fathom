# Ground truth — game audio family

- Fathom eval suite (fathom-evals/1.1), games suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/games.json`;
  results `evals/results/2026-12-19-0.9.9-games.json`): 36 evals,
  twin-run 36/36 PASS. Per tool: census_audio_tree 2/2,
  analyze_audio_file 3/3, census_fsb5_container 3/3, decode_fsb5
  2/2, extract_fsb5_audio 2/2.
- The WAV measurements were graded against the F4 ground truth
  computed independently of the tool (seed battery T2): peak
  0.499969, RMS 0.353529, crest 1.414225, DC 0.0, ZCR 879/s.
- Paired-leg identity: decode_fsb5's WAV and extract_fsb5_audio's
  WAV for the same PCM bank carry the identical sha256 (2f4b7a0b...)
  — the native and extraction routes agree byte-for-byte on PCM.
- extract_fsb5_audio is environment-conditioned BY DESIGN
  (GAMES-SLICE F2): its eval asserts the branch the sandbox records
  (vgmstream not allowlisted -> decode_status not_attempted with the
  external-decode unknown), never a decode that did not run.
- Note: analyze_audio_file lives in the games pack (provider
  audio), not the media pack — a suite-census correction of record.
- Extension (2026-12-19): `census_bink_audio` folds into this
  skill from the games-remainder suite (fathom-evals/1.1, RUN
  2026-12-19, 408/408 PASS): 4/4 PASS — HONEST-PARTIAL primary:
  the probed run on the FSB5 fixture returned status 'partial'
  with coverage examined 0 / total 0 (no Bink segments present),
  so the segment-positive path is schema-stated, not run-proven;
  the missing-target refusal, the wrong-format honest answer, and
  the malformed-args refusal are run-proven.
- Bit-parity verdict (2026-12-20): decode_fsb5's Vorbis PCM is
  at parity ≤1 LSB with the libvorbis/vgmstream oracle across
  the full corpus, and the sweep's 120-stream 2-LSB class is
  cured at cause. Mechanism: lewton's i16 conversion was
  trunc(32768·f); the oracle converts trunc(32767·f) — the
  synthesis floats agree to 0.035 LSB, so the scale difference
  alone produced the 2-LSB tail. Cure: branch
  `pax/fsb5-bitparity-cure-20261219` @ `ea7672d`
  (fsb5_decode.rs decodes f32 packets and converts with the
  oracle's trunc(32767·f), clamped) — committed and gated
  (workspace 2218/0, theodolite clean), **not yet landed or
  installed: /opt still serves 0.9.10 without the cure**, and
  the twin cards regenerate from the installed surface when
  the branch lands. Re-verification against the cured binary
  (sha256 075c9f37…): the 120 named streams — max delta 2→1
  on all 120, samples at |Δ|=2: 404→0, exact samples
  486,990,380→603,188,534 of 604,170,970 (99.84%); full
  corpus 25,072/25,072 — max delta 0 on 1,322 streams, 1 on
  23,750, 2 on none; 15,359,542,193 of 15,367,183,737 samples
  exact (99.950%), every differing sample at exactly |Δ|=1,
  twins 250/250. Residual: max delta 1 LSB is the float
  pipelines' difference — ≤1-LSB parity, not bit-parity.
  Records: hatch `fathom-fsb5-decode-20261219/SWEEP-20261219.md`
  (follow-on closeout) and primo seat
  `~/.local/share/pax/fsb5-bitparity-20261219/` (CURE.md).
