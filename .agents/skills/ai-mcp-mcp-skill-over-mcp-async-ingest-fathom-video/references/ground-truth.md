# Ground truth — video ingest family

- Fathom eval suite (fathom-evals/1.1), media suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/media.json`,
  branch `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-media.json`): 60 evals, 60/60 PASS
  suite-wide. Per tool in this skill: capture_danbooru_media 8/8,
  read_video_ingest 9/9, delete_video_ingest 6/6,
  observe_captured_media 5/5, ingest_youtube_video 6/6.
- Seeded-store discipline: the retained ingest, capture record, and
  census artefacts are digest-bound fixtures (gen_media.py computes
  the servers' own digest rules); every load recomputes its digest,
  which is what the tamper legs prove.
- ingest_youtube_video's coverage is REFUSAL-CONTRACT ONLY: the
  happy path is EXEMPT-WITH-REASON (yt-dlp not installed on primo
  at the 0.9.9 baseline; the fetch needs network egress). The 6/6
  PASS are the provider_unavailable contract on a grammar-valid URL
  plus five URL-grammar/default-deny refusal legs. No end-to-end
  YouTube ingest is proven, and this skill claims none.
- capture_danbooru_media's cleared leg is the suite's one
  live-network eval (fetcher reached danbooru.donmai.us, post
  12345, 2026-12-19); all fetched-content identity is normalized
  away — only the screen gate and capture contract are asserted.
  Its seven refusal legs are offline and deterministic.
- observe_captured_media is graded over the seeded capture only:
  capture identity is timestamp-derived, so an in-suite
  capture→observe chain cannot name its capture id.
