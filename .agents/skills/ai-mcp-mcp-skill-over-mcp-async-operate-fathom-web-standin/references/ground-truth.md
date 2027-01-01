# Ground truth — web pack (operate-fathom-web-standin)

- Fathom eval suite (fathom-evals/1.1), web suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/web.json`, branch
  `pax/fathom-evals-20261219`; results
  `evals/results/2026-12-19-0.9.9-web.json`): 31/31 PASS.
  Per tool: inspect_web_capture 4/4, web_notion_tree 6/6,
  web_standin_record 8/8, web_standin_start 5/5, web_standin_stop 3/3,
  web_standin_verify 4/4 (the 31st eval is the session_info roster
  leg).
- Ground truth probed live on primo against fathom 0.9.9 (probe-web,
  probe-web2, probe-web3, 2026-12-19) under the Owner approval renewed
  2026-12-19 15:45 PT.
- EXEMPTIONS / limits: web_notion_tree has NO positive eval — a
  positive run needs live egress to a public Notion page whose
  content is not hash-pinnable; its 6 PASS evals are pre-fetch
  refusal contracts only. web_standin_record's positive evals are
  environment-bound to the deterministic loopback origin on
  127.0.0.1:18741. Replay served/refused counts above 0 are NOT
  graded (the runner has no in-eval HTTP client step); start/stop
  counts are graded at 0.
